/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_session_ticket_wire.cpp
 * @author GPT
 * @desc   TLS 1.2 EMS and SessionTicket extension wire/handshake negotiation.
 */

#include <algorithm>
#include <chrono>
#include <memory>
#include <vector>

#include "testcase_gpt_common.hpp"

void test_tls12_extended_master_secret_extension_wire_validation() {
    // Scenario under test: RFC 7627 EMS extension wire shape and handshake context.
    // Action: parse valid empty ClientHello/ServerHello extensions and malformed variants.
    // Expected: accept only the empty extension in its two permitted TLS 1.2 handshake messages.

    _test_case.begin("TLS 1.2 Extended Master Secret extension wire validation");

    const binary_t ems_extension{0x00, 0x17, 0x00, 0x00};

    tls_session client_session;
    client_session.set_type(session_type_t::tls);
    client_session.get_tls_protection().set_tls_version(tls1_2);
    tls_handshake_client_hello client_hello(&client_session);
    return_t ret = client_hello.get_extensions().read(&client_hello, from_client, ems_extension);
    _test_case.test(ret, __FUNCTION__, "accept an empty EMS extension in ClientHello");

    tls_session server_session;
    server_session.set_type(session_type_t::tls);
    server_session.get_tls_protection().set_tls_version(tls1_2);
    tls_handshake_server_hello server_hello(&server_session);
    ret = server_hello.get_extensions().read(&server_hello, from_server, ems_extension);
    _test_case.test(ret, __FUNCTION__, "accept an empty EMS extension in ServerHello");

    tls_session client_write_session;
    client_write_session.set_type(session_type_t::tls);
    client_write_session.get_tls_protection().set_tls_version(tls1_2);
    tls_handshake_client_hello outgoing_client_hello(&client_write_session);
    outgoing_client_hello.get_extensions().add(tls_extension_type_t::extended_master_secret, from_client, &outgoing_client_hello);
    binary_t client_wire;
    ret = outgoing_client_hello.get_extensions().write(from_client, client_wire);
    _test_case.test(ret, __FUNCTION__, "serialize an empty EMS extension in ClientHello");
    _test_case.assert(ems_extension == client_wire, __FUNCTION__, "encode the exact RFC 7627 EMS extension bytes");

    tls_session server_write_session;
    server_write_session.set_type(session_type_t::tls);
    server_write_session.get_tls_protection().set_tls_version(tls1_2);
    tls_handshake_server_hello outgoing_server_hello(&server_write_session);
    outgoing_server_hello.get_extensions().add(tls_extension_type_t::extended_master_secret, from_server, &outgoing_server_hello);
    binary_t server_wire;
    ret = outgoing_server_hello.get_extensions().write(from_server, server_wire);
    _test_case.test(ret, __FUNCTION__, "serialize an empty EMS extension in ServerHello");
    _test_case.assert(ems_extension == server_wire, __FUNCTION__, "encode the exact RFC 7627 EMS acknowledgement bytes");

    tls_session malformed_session;
    malformed_session.set_type(session_type_t::tls);
    malformed_session.get_tls_protection().set_tls_version(tls1_2);
    tls_handshake_client_hello malformed_client_hello(&malformed_session);
    const binary_t non_empty_ems_extension{0x00, 0x17, 0x00, 0x01, 0x00};
    ret = malformed_client_hello.get_extensions().read(&malformed_client_hello, from_client, non_empty_ems_extension);
    _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject non-empty EMS extension_data");
    size_t decode_error_count = test_count_fatal_alert(malformed_session, from_client, tls_alertdesc_t::decode_error);
    _test_case.assert(1 == decode_error_count, __FUNCTION__, "queue exactly one fatal decode_error for non-empty EMS extension_data");

    tls_session context_session;
    context_session.set_type(session_type_t::tls);
    context_session.get_tls_protection().set_tls_version(tls1_2);
    tls_handshake_client_key_exchange client_key_exchange(&context_session);
    ret = client_key_exchange.get_extensions().read(&client_key_exchange, from_client, ems_extension);
    _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject EMS in ClientKeyExchange");
    size_t illegal_parameter_count = test_count_fatal_alert(context_session, from_client, tls_alertdesc_t::illegal_parameter);
    _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "queue exactly one fatal illegal_parameter for EMS in an invalid handshake context");

    tls_session write_session;
    write_session.set_type(session_type_t::tls);
    write_session.get_tls_protection().set_tls_version(tls1_2);
    tls_handshake_client_key_exchange invalid_write(&write_session);
    invalid_write.get_extensions().add(tls_extension_type_t::extended_master_secret, from_client, &invalid_write);
    binary_t invalid_wire;
    ret = invalid_write.get_extensions().write(from_client, invalid_wire);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse to serialize EMS outside ClientHello or ServerHello");
    _test_case.assert(invalid_wire.empty(), __FUNCTION__, "do not emit bytes for an EMS extension in an invalid context");
}

void test_tls12_client_key_exchange_postprocess_failure() {
    // Scenario under test: TLS 1.2 ClientKeyExchange key-schedule failure.
    // Action: process a structurally valid ClientKeyExchange without the negotiated
    //         key-exchange keys required to derive the pre-master secret.
    // Expected: propagate the calculation error, send fatal internal_error, and
    //           do not advance the handshake state.

    class testable_client_key_exchange : public tls_handshake_client_key_exchange {
       public:
        using tls_handshake_client_key_exchange::tls_handshake_client_key_exchange;

        return_t prepare_header(const byte_t* stream, size_t size) {
            size_t pos = 0;
            return do_read_header(from_client, stream, size, pos);
        }

        return_t run_postprocess(const byte_t* stream, size_t size) { return do_postprocess(from_client, tls_io_operation_t::read, stream, size); }
    };

    _test_case.begin("TLS 1.2 ClientKeyExchange postprocess failure");

    // A transcript hash cannot be created before a cipher suite selects its hash.
    // The protection API must report that condition instead of silently succeeding.
    tls_session no_suite_session;
    no_suite_session.set_type(session_type_t::tls);
    no_suite_session.get_tls_protection().set_tls_version(tls1_2);
    const byte_t transcript_probe[] = {static_cast<byte_t>(tls_handshake_type_t::client_hello)};
    return_t transcript_ret = no_suite_session.get_tls_protection().update_transcript_hash(&no_suite_session, transcript_probe, sizeof(transcript_probe));
    _test_case.assert(errorcode_t::not_supported == transcript_ret, __FUNCTION__, "report unavailable transcript hash when no cipher suite is selected");
    binary_t transcript_digest;
    transcript_ret = no_suite_session.get_tls_protection().calc_transcript_hash(&no_suite_session, transcript_probe, sizeof(transcript_probe), transcript_digest);
    _test_case.assert(errorcode_t::not_supported == transcript_ret, __FUNCTION__, "propagate transcript update failure from calc_transcript_hash");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_2);
    protection.set_cipher_suite(0xc02f);  // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    session.update_session_status(session_status_server_hello_done);

    const binary_t client_key_exchange_message{
        static_cast<byte_t>(tls_handshake_type_t::client_key_exchange),
        0x00,
        0x00,
        0x00,
    };
    testable_client_key_exchange client_key_exchange(&session);
    return_t ret = client_key_exchange.prepare_header(client_key_exchange_message.data(), client_key_exchange_message.size());
    _test_case.test(ret, __FUNCTION__, "parse the ClientKeyExchange handshake header");

    ret = client_key_exchange.run_postprocess(client_key_exchange_message.data(), client_key_exchange_message.size());
    _test_case.assert(errorcode_t::not_found == ret, __FUNCTION__, "propagate missing key-exchange material instead of reporting success");
    _test_case.assert(0 == session.get_session_status(), __FUNCTION__, "do not advance ClientKeyExchange status after key-schedule failure");

    size_t internal_error_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::internal_error);
    _test_case.assert(1 == internal_error_count, __FUNCTION__, "queue exactly one fatal internal_error for local key-schedule failure");
}

void test_tls12_session_ticket_extension_wire_behavior() {
    // Scenario under test: TLS 1.2 SessionTicket extension offer and acknowledgement.
    // Action: encode and parse opaque ticket identities and empty extension acknowledgements.
    // Expected: distinguish ticket offers from server acknowledgement without confusing either with rejection.

    // RFC 5077: ClientHello carries an opaque ticket (or an empty request);
    // ServerHello acknowledges issuance with an empty SessionTicket extension.
    _test_case.begin("TLS 1.2 SessionTicket extension wire behavior");

    const binary_t ticket{0x10, 0x20, 0x30, 0x40};

    tls_session client_session;
    client_session.set_type(session_type_t::tls);
    client_session.get_tls_protection().set_tls_version(tls1_2);

    tls_handshake_client_hello client_hello(&client_session);
    client_hello.get_extensions().add(tls_extension_type_t::session_ticket, from_client, &client_hello, [&](tls_extension* extension) -> return_t {
        static_cast<tls_extension_session_ticket*>(extension)->set_ticket(ticket);
        return errorcode_t::success;
    });

    binary_t client_hello_extensions;
    return_t ret = client_hello.get_extensions().write(from_client, client_hello_extensions);
    const binary_t expected_client_hello{0x00, 0x23, 0x00, 0x04, 0x10, 0x20, 0x30, 0x40};
    _test_case.test(ret, __FUNCTION__, "serialize a non-empty ClientHello SessionTicket offer");
    _test_case.assert(expected_client_hello == client_hello_extensions, __FUNCTION__, "encode the opaque ticket as extension_data");

    tls_session server_session;
    server_session.set_type(session_type_t::tls);
    server_session.get_tls_protection().set_tls_version(tls1_2);
    tls_handshake_client_hello received_client_hello(&server_session);
    ret = received_client_hello.get_extensions().read(&received_client_hello, from_client, client_hello_extensions);
    _test_case.test(ret, __FUNCTION__, "parse a non-empty ClientHello SessionTicket offer");
    auto received_ticket = static_cast<tls_extension_session_ticket*>(received_client_hello.get_extensions().get(tls_extension_type_t::session_ticket));
    _test_case.assert((nullptr != received_ticket) && (ticket == received_ticket->get_ticket()), __FUNCTION__, "retain the opaque ticket bytes");

    // Exercise SessionTicket through the complete ClientHello serializer and
    // handshake factory/parser, rather than only through tls_extensions.
    tls_session client_wire_session;
    client_wire_session.set_type(session_type_t::tls);
    client_wire_session.get_tls_protection().set_tls_version(tls1_2);
    tls_handshake_client_hello client_wire_hello(&client_wire_session);
    ret = client_wire_hello.add_ciphersuite(0xc02f);  // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    _test_case.test(ret, __FUNCTION__, "configure a TLS 1.2 ClientHello cipher suite");
    client_wire_hello.get_extensions().add(tls_extension_type_t::session_ticket, from_client, &client_wire_hello, [&](tls_extension* extension) -> return_t {
        static_cast<tls_extension_session_ticket*>(extension)->set_ticket(ticket);
        return errorcode_t::success;
    });
    binary_t client_hello_wire;
    ret = client_wire_hello.write(from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "serialize a TLS 1.2 ClientHello carrying SessionTicket");

    tls_session parsed_client_wire_session;
    parsed_client_wire_session.set_type(session_type_t::tls);
    parsed_client_wire_session.get_tls_protection().set_tls_version(tls1_2);
    size_t client_hello_pos = 0;
    tls_handshake* parsed_client_hello =
        tls_handshake::read(&parsed_client_wire_session, from_client, client_hello_wire.data(), client_hello_wire.size(), client_hello_pos);
    _test_case.assert(nullptr != parsed_client_hello, __FUNCTION__, "parse a TLS 1.2 ClientHello through the handshake factory");
    if (parsed_client_hello) {
        _test_case.assert(tls_handshake_type_t::client_hello == parsed_client_hello->get_type(), __FUNCTION__, "dispatch the ClientHello message");
        auto parsed_session_ticket = static_cast<tls_extension_session_ticket*>(parsed_client_hello->get_extensions().get(tls_extension_type_t::session_ticket));
        _test_case.assert((nullptr != parsed_session_ticket) && (ticket == parsed_session_ticket->get_ticket()), __FUNCTION__,
                          "recover the opaque ticket from the parsed ClientHello");
        _test_case.assert(client_hello_wire.size() == client_hello_pos, __FUNCTION__, "consume the complete ClientHello message");
        parsed_client_hello->release();
    }

    tls_handshake_client_hello ticket_request(&client_session);
    ticket_request.get_extensions().add(tls_extension_type_t::session_ticket, from_client, &ticket_request);
    binary_t ticket_request_wire;
    ret = ticket_request.get_extensions().write(from_client, ticket_request_wire);
    const binary_t expected_ticket_request{0x00, 0x23, 0x00, 0x00};
    _test_case.test(ret, __FUNCTION__, "serialize an empty ClientHello ticket request");
    _test_case.assert(expected_ticket_request == ticket_request_wire, __FUNCTION__, "encode an empty SessionTicket request");

    tls_handshake_server_hello server_hello(&server_session);
    server_hello.get_extensions().add(tls_extension_type_t::session_ticket, from_server, &server_hello);
    binary_t server_hello_extensions;
    ret = server_hello.get_extensions().write(from_server, server_hello_extensions);
    _test_case.test(ret, __FUNCTION__, "serialize an empty ServerHello SessionTicket acknowledgement");
    _test_case.assert(expected_ticket_request == server_hello_extensions, __FUNCTION__, "ServerHello acknowledgement has an empty body");

    tls_handshake_server_hello received_server_hello(&client_session);
    ret = received_server_hello.get_extensions().read(&received_server_hello, from_server, server_hello_extensions);
    _test_case.test(ret, __FUNCTION__, "parse an empty ServerHello SessionTicket acknowledgement");
    auto acknowledgement = static_cast<tls_extension_session_ticket*>(received_server_hello.get_extensions().get(tls_extension_type_t::session_ticket));
    _test_case.assert((nullptr != acknowledgement) && acknowledgement->get_ticket().empty(), __FUNCTION__, "retain an empty acknowledgement");

    tls_session malformed_session;
    malformed_session.set_type(session_type_t::tls);
    malformed_session.get_tls_protection().set_tls_version(tls1_2);
    tls_handshake_server_hello malformed_server_hello(&malformed_session);
    const binary_t malformed_acknowledgement{0x00, 0x23, 0x00, 0x01, 0xaa};
    ret = malformed_server_hello.get_extensions().read(&malformed_server_hello, from_server, malformed_acknowledgement);
    _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject a non-empty ServerHello acknowledgement");

    size_t illegal_parameter_count = test_count_fatal_alert(malformed_session, from_server, tls_alertdesc_t::illegal_parameter);
    _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "queue one fatal illegal_parameter for a non-empty ServerHello acknowledgement");
}

// Keep this trace local to the negotiation test so asynchronous logger timestamps
// are not needed to associate an event with its scenario or handshake phase.
using tls12_session_ticket_keyvalue_t = t_key_value<uint16, uint16>;

struct tls12_session_ticket_trace_entry {
    const char* phase;
    unsigned operation;
    uint16 key;
    bool before_exists;
    uint16 before_value;
    bool after_exists;
    uint16 after_value;
};

struct tls12_session_ticket_trace_context {
    const char* scenario;
    const char* endpoint;
    const char* phase;
    tls12_session_ticket_keyvalue_t* keyvalue;
    const void* owner;
    std::vector<tls12_session_ticket_trace_entry> events;

    ~tls12_session_ticket_trace_context() {
        if (nullptr != keyvalue) {
            keyvalue->clear_hook();
        }
        for (const auto& event : events) {
            _logger->writeln("[tls12-session-ticket-kv] scenario=%s endpoint=%s phase=%s op=%u key=0x%04x before=(%u,%u) after=(%u,%u)", scenario, endpoint, event.phase,
                             event.operation, static_cast<unsigned>(event.key), event.before_exists ? 1u : 0u, static_cast<unsigned>(event.before_value),
                             event.after_exists ? 1u : 0u, static_cast<unsigned>(event.after_value));
        }
    }
};

static void trace_tls12_session_ticket_keyvalue(const tls12_session_ticket_keyvalue_t::hook_event_t& event, void* parameter) {
    auto context = static_cast<tls12_session_ticket_trace_context*>(parameter);
    if ((nullptr == context) || (event.owner != context->owner)) {
        return;
    }
    if ((session_client_session_ticket_offered != event.key) && (session_client_session_ticket_offer_observed != event.key)) {
        return;
    }

    tls12_session_ticket_trace_entry entry = {
        context->phase,
        static_cast<unsigned>(event.operation),
        event.key,
        event.before_exists,
        event.before_exists ? *event.before_value : uint16(0),
        event.after_exists,
        event.after_exists ? *event.after_value : uint16(0),
    };
    context->events.push_back(entry);
}

void test_tls12_session_ticket_handshake_negotiation() {
    // Scenario under test: TLS 1.2 SessionTicket negotiation across handshake records.
    // Action: vary the client offer and server acknowledgement while processing the handshake.
    // Expected: keep resumption and acknowledgement state consistent with the negotiated extension.

    // Exercise the offer/acknowledgement state through complete TLS records.
    _test_case.begin("TLS 1.2 SessionTicket offer and ServerHello acknowledgement negotiation");

    auto run_case = [](bool offer_ticket, bool force_acknowledgement, bool expect_success, bool expect_acknowledgement) -> void {
        tls_session client;
        tls_session server;
        client.set_type(session_type_t::tls);
        server.set_type(session_type_t::tls);
        client.get_tls_protection().set_tls_version(tls1_2);
        server.get_tls_protection().set_tls_version(tls1_2);
        if (offer_ticket) {
            server.get_tls_protection().get_secrets().assign(tls_secret_t::new_session_ticket, binary_t{0xaa});
        }

        const char* scenario = offer_ticket ? "offer-auto-ack" : (force_acknowledgement ? "no-offer-forced-ack" : "no-offer-no-ack");
        tls12_session_ticket_trace_context client_trace = {scenario, "client", "setup", &client.get_keyvalue(), &client.get_keyvalue(), {}};
        tls12_session_ticket_trace_context server_trace = {scenario, "server", "setup", &server.get_keyvalue(), &server.get_keyvalue(), {}};
        client.get_keyvalue().set_hook(trace_tls12_session_ticket_keyvalue, &client_trace);
        server.get_keyvalue().set_hook(trace_tls12_session_ticket_keyvalue, &server_trace);

        auto client_hello = new tls_handshake_client_hello(&client);
        return_t ret = client_hello->add_ciphersuite(0xc02f);
        _test_case.test(ret, __FUNCTION__, "configure the TLS 1.2 ClientHello cipher suite");
        if (errorcode_t::success != ret) {
            client_hello->release();
            return;
        }
        if (offer_ticket) {
            client_hello->get_extensions().add(tls_extension_type_t::session_ticket, from_client, client_hello);
        }
        // ClientHello parsing in this implementation requires a non-empty
        // extension vector. Keep a valid, unrelated empty extension in every
        // scenario so the negative cases reach SessionTicket negotiation.
        client_hello->get_extensions().add(tls_extension_type_t::encrypt_then_mac, from_client, client_hello);

        tls_record_handshake client_record(&client);
        client_record << client_hello;
        binary_t client_wire;
        client_trace.phase = "ClientHello write";
        ret = client_record.write(from_client, client_wire);
        _test_case.test(ret, __FUNCTION__, "write the TLS 1.2 ClientHello record");
        if (errorcode_t::success != ret) {
            return;
        }

        tls_record_handshake received_client_record(&server);
        size_t client_pos = 0;
        server_trace.phase = "ClientHello read";
        ret = received_client_record.read(from_client, client_wire.data(), client_wire.size(), client_pos);
        _test_case.test(ret, __FUNCTION__, "server reads the TLS 1.2 ClientHello record");
        if (errorcode_t::success != ret) {
            return;
        }
        _test_case.assert(client_wire.size() == client_pos, __FUNCTION__, "consume the complete ClientHello record");

        // Match the server-side handshake cursor used by the ordinary
        // ClientHello -> ServerHello construction path.
        server.get_session_info(from_server).set_status(tls_handshake_type_t::client_hello);
        auto server_hello = new tls_handshake_server_hello(&server);
        server_hello->set_version(tls1_2);
        ret = server_hello->set_cipher_suite(0xc02f);
        _test_case.test(ret, __FUNCTION__, "select the TLS 1.2 cipher suite");
        if (errorcode_t::success != ret) {
            server_hello->release();
            return;
        }
        server_hello->set_random(binary_t(32, 0x5a));
        if (force_acknowledgement) {
            server_hello->get_extensions().add(tls_extension_type_t::session_ticket, from_server, server_hello);
        }

        tls_record_handshake server_record(&server);
        server_record << server_hello;
        binary_t server_wire;
        server_trace.phase = "ServerHello write";
        ret = server_record.write(from_server, server_wire);
        _test_case.test(ret, __FUNCTION__, "write the TLS 1.2 ServerHello record");
        if (errorcode_t::success != ret) {
            return;
        }

        tls_record_handshake received_server_record(&client);
        size_t server_pos = 0;
        client_trace.phase = "ServerHello read";
        ret = received_server_record.read(from_server, server_wire.data(), server_wire.size(), server_pos);
        _test_case.assert(expect_success ? (errorcode_t::success == ret) : (errorcode_t::handshake_failure == ret), __FUNCTION__,
                          expect_success ? "accept a valid TLS 1.2 ServerHello acknowledgement" : "reject a SessionTicket acknowledgement that was not offered");
        if (expect_success) {
            _test_case.assert(server_wire.size() == server_pos, __FUNCTION__, "consume the complete ServerHello record");
            _test_case.assert(1 == received_server_record.get_handshakes().size(), __FUNCTION__, "parse one ServerHello handshake");
            if (1 == received_server_record.get_handshakes().size()) {
                auto parsed = received_server_record.get_handshakes().getat(0);
                auto acknowledgement = static_cast<tls_extension_session_ticket*>(parsed->get_extensions().get(tls_extension_type_t::session_ticket));
                _test_case.assert(expect_acknowledgement == (nullptr != acknowledgement), __FUNCTION__,
                                  expect_acknowledgement ? "acknowledge an observed SessionTicket offer" : "do not acknowledge when SessionTicket was not offered");
                if (acknowledgement) {
                    _test_case.assert(acknowledgement->get_ticket().empty(), __FUNCTION__, "emit an empty ServerHello acknowledgement");
                }
            }
        } else {
            size_t unsupported_extension_count = test_count_fatal_alert(client, from_server, tls_alertdesc_t::unsupported_extension);
            _test_case.assert(1 == unsupported_extension_count, __FUNCTION__, "queue one fatal unsupported_extension alert");
        }
    };

    // The server acknowledges an observed offer.
    run_case(true, false, true, true);
    // A ClientHello without the extension does not trigger an automatic acknowledgement.
    run_case(false, false, true, false);
    // A peer that acknowledges an extension absent from the observed ClientHello is rejected.
    run_case(false, true, false, false);
}
