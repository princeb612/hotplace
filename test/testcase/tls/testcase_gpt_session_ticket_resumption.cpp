/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_session_ticket_resumption.cpp
 * @author GPT
 * @desc   TLS 1.2 abbreviated SessionTicket resumption and renewal lifecycle tests.
 */

#include <algorithm>
#include <chrono>
#include <memory>
#include <vector>

#include "testcase_gpt_common.hpp"

struct tls12_abbreviated_ticket_test_context {
    std::shared_ptr<tls1_2_resumption_ticket_store> client_store;
    std::shared_ptr<tls1_2_resumption_ticket_store> server_store;
    tls1_2_resumption_ticket ticket;
    binary_t renewal_identity;
    tls1_2_resumption_ticket client_renewal;
};

static bool test_tls12_abbreviated_ticket_initial_handshake(const char* function_name, tls12_abbreviated_ticket_test_context& context) {
    // Scenario under test: initial TLS 1.2 ticket resumption and renewal.
    // Action: resume with a cached ticket and exchange Finished messages.
    // Expected: authenticate both Finished messages before publishing renewed tickets.
    tls_session first_time_client;
    first_time_client.set_type(session_type_t::tls);
    first_time_client.get_tls_protection().set_tls_version(tls1_2);
    first_time_client.get_keyvalue().set(session_client_session_ticket_offer_enabled, 1);
    auto first_time_client_hello = new tls_handshake_client_hello(&first_time_client);
    return_t ret = first_time_client_hello->add_ciphersuite(0xc02f);
    _test_case.test(ret, function_name, "configure a first-time TLS 1.2 client");
    tls_record_handshake first_time_client_record(&first_time_client);
    first_time_client_record << first_time_client_hello;
    binary_t first_time_client_wire;
    ret = first_time_client_record.write(from_client, first_time_client_wire);
    _test_case.test(ret, function_name, "write a first-time ClientHello with an empty SessionTicket extension");
    if (errorcode_t::success != ret) {
        return false;
    }
    auto empty_ticket_offer = static_cast<tls_extension_session_ticket*>(first_time_client_hello->get_extensions().get(tls_extension_type_t::session_ticket));
    _test_case.assert((nullptr != empty_ticket_offer) && empty_ticket_offer->get_ticket().empty(), function_name,
                      "request ticket issuance when the client has no cached identity");

    context.client_store = std::make_shared<tls1_2_resumption_ticket_store>();
    auto& client_store = context.client_store;
    context.server_store = std::make_shared<tls1_2_resumption_ticket_store>();
    auto& server_store = context.server_store;
    auto& ticket = context.ticket;
    ticket.identity = binary_t{0x91, 0x92, 0x93, 0x94};
    ticket.master_secret = binary_t(48, 0x5a);
    ticket.lifetime = 3600;
    ticket.timestamp = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    ticket.version = static_cast<uint16>(tls1_2);
    ticket.cipher_suite = 0xc02f;
    ticket.extended_master_secret = true;

    tls_session client;
    tls_session server;
    client.set_type(session_type_t::tls);
    server.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_2);
    server.get_tls_protection().set_tls_version(tls1_2);
    client.set_tls1_2_resumption_ticket_store(client_store);
    server.set_tls1_2_resumption_ticket_store(server_store);
    client.stage_tls1_2_resumption_ticket(ticket);
    server.stage_tls1_2_resumption_ticket(ticket);
    bool client_ticket_confirmed = client.confirm_tls1_2_resumption_ticket(ticket.identity);
    _test_case.assert(client_ticket_confirmed, function_name, "activate the client-side cached ticket");
    bool server_ticket_confirmed = server.confirm_tls1_2_resumption_ticket(ticket.identity);
    _test_case.assert(server_ticket_confirmed, function_name, "activate the server-side cached ticket");

    auto client_hello = new tls_handshake_client_hello(&client);
    client_hello->get_extensions().add(tls_extension_type_t::extended_master_secret, from_client, client_hello, nullptr);
    client_hello->get_extensions().add(tls_extension_type_t::encrypt_then_mac, from_client, client_hello, nullptr);
    ret = client_hello->add_ciphersuite(ticket.cipher_suite);
    _test_case.test(ret, function_name, "configure the ticket's TLS 1.2 cipher suite");
    tls_record_handshake outgoing_client_hello(&client);
    outgoing_client_hello << client_hello;
    binary_t client_hello_wire;
    ret = outgoing_client_hello.write(from_client, client_hello_wire);
    _test_case.test(ret, function_name, "write ClientHello with the cached TLS 1.2 ticket");
    if (errorcode_t::success != ret) {
        return false;
    }
    auto offered_ticket = static_cast<tls_extension_session_ticket*>(client_hello->get_extensions().get(tls_extension_type_t::session_ticket));
    _test_case.assert((nullptr != offered_ticket) && (ticket.identity == offered_ticket->get_ticket()), function_name,
                      "automatically offer the cached opaque ticket identity");
    _test_case.assert((false == client_hello->get_session_id().empty()), function_name, "generate a non-empty Session ID for RFC 5077 resumption");
    _test_case.assert(1 == client.get_keyvalue().get(session_tls1_2_ticket_candidate), function_name, "retain the local ticket candidate");

    tls_record_handshake incoming_client_hello(&server);
    size_t client_hello_pos = 0;
    ret = incoming_client_hello.read(from_client, client_hello_wire.data(), client_hello_wire.size(), client_hello_pos);
    _test_case.test(ret, function_name, "read ClientHello and find the ticket in the server cache");
    if (errorcode_t::success != ret) {
        return false;
    }
    _test_case.assert(client_hello_wire.size() == client_hello_pos, function_name, "consume the complete ticket-bearing ClientHello");
    server.get_session_info(from_server).set_status(tls_handshake_type_t::client_hello);
    _test_case.assert(1 == server.get_keyvalue().get(session_tls1_2_ticket_candidate), function_name, "validate the server-side ticket candidate");
    _test_case.assert(ticket.master_secret == server.get_tls_protection().get_secrets().get(tls_secret_t::master), function_name,
                      "restore the cached Master Secret on the server");

    context.renewal_identity = binary_t{0xa1, 0xa2, 0xa3, 0xa4};
    const auto& renewal_identity = context.renewal_identity;
    server.get_tls_protection().get_secrets().assign(tls_secret_t::new_session_ticket, renewal_identity);
    server.get_session_info(from_server).get_keyvalue().set(session_ticket_lifetime, 1800);
    auto server_hello = new tls_handshake_server_hello(&server);
    server_hello->set_version(tls1_2);
    ret = server_hello->set_cipher_suite(ticket.cipher_suite);
    _test_case.test(ret, function_name, "select the ticket's original cipher suite");
    server_hello->set_random(binary_t(32, 0x6a));
    tls_record_handshake outgoing_server_hello(&server);
    outgoing_server_hello << server_hello;
    binary_t server_hello_wire;
    ret = outgoing_server_hello.write(from_server, server_hello_wire);
    _test_case.test(ret, function_name, "write ServerHello echoing the accepted ticket Session ID");
    if (errorcode_t::success != ret) {
        return false;
    }

    tls_record_handshake incoming_server_hello(&client);
    size_t server_hello_pos = 0;
    ret = incoming_server_hello.read(from_server, server_hello_wire.data(), server_hello_wire.size(), server_hello_pos);
    _test_case.test(ret, function_name, "read ServerHello and confirm ticket resumption by Session ID echo");
    if (errorcode_t::success != ret) {
        return false;
    }
    _test_case.assert(server_hello_wire.size() == server_hello_pos, function_name, "consume the complete ServerHello");
    _test_case.assert(1 == client.get_keyvalue().get(session_tls1_2_ticket_resumed), function_name, "recognize the abbreviated handshake on the client");
    _test_case.assert(1 == server.get_keyvalue().get(session_tls1_2_ticket_resumed), function_name, "commit ticket acceptance on the server");
    _test_case.assert(1 == client.get_keyvalue().get(session_tls1_2_ticket_acknowledged), function_name, "observe the separate ticket-issuance acknowledgement");
    _test_case.assert(1 == server.get_keyvalue().get(session_tls1_2_ticket_acknowledged), function_name, "record the ticket-issuance acknowledgement on the server");
    _test_case.assert(ticket.master_secret == client.get_tls_protection().get_secrets().get(tls_secret_t::master), function_name,
                      "retain the cached Master Secret on the client");
    _test_case.assert(client.get_tls_protection().get_secrets().get(tls_secret_t::client_key) == server.get_tls_protection().get_secrets().get(tls_secret_t::client_key),
                      function_name, "derive matching client write keys from the ticket Master Secret");
    _test_case.assert(client.get_tls_protection().get_secrets().get(tls_secret_t::server_key) == server.get_tls_protection().get_secrets().get(tls_secret_t::server_key),
                      function_name, "derive matching server write keys from the ticket Master Secret");

    tls_handshake_new_session_ticket outgoing_ticket(&server);
    binary_t ticket_wire;
    ret = outgoing_ticket.write(from_server, ticket_wire);
    _test_case.test(ret, function_name, "write a replacement ticket before Server Finished");
    if (errorcode_t::success != ret) {
        return false;
    }
    _test_case.assert(1 == server.get_pending_tls1_2_resumption_tickets().size(), function_name, "keep the server's replacement ticket pending");

    tls_handshake_new_session_ticket incoming_ticket(&client);
    size_t ticket_pos = 0;
    ret = incoming_ticket.read(from_server, ticket_wire.data(), ticket_wire.size(), ticket_pos);
    _test_case.test(ret, function_name, "accept replacement ticket before Client Finished in abbreviated flow");
    if (errorcode_t::success != ret) {
        return false;
    }
    _test_case.assert(renewal_identity == client.get_tls_protection().get_secrets().get(tls_secret_t::new_session_ticket_pending), function_name,
                      "keep the replacement ticket pending until Server Finished authentication");
    tls1_2_resumption_ticket client_ticket_before_finished;
    bool client_ticket_before_finished_found_at_2055 = client.find_tls1_2_resumption_ticket(renewal_identity, client_ticket_before_finished);
    _test_case.assert(false == client_ticket_before_finished_found_at_2055, function_name,
                      "do not expose the client's replacement ticket before Server Finished authentication");

    tls_record_change_cipher_spec server_ccs(&server);
    binary_t server_ccs_wire;
    ret = server_ccs.write(from_server, server_ccs_wire);
    _test_case.test(ret, function_name, "write server CCS before Client Finished");
    if (errorcode_t::success != ret) {
        return false;
    }
    tls_records incoming_server_ccs;
    ret = incoming_server_ccs.read(&client, from_server, server_ccs_wire);
    _test_case.test(ret, function_name, "read server CCS before Client Finished");
    if (errorcode_t::success != ret) {
        return false;
    }

    tls_record_handshake outgoing_server_finished(&server);
    outgoing_server_finished << new tls_handshake_finished(&server);
    binary_t server_finished_wire;
    ret = outgoing_server_finished.write(from_server, server_finished_wire);
    _test_case.test(ret, function_name, "write Server Finished first in the abbreviated handshake");
    if (errorcode_t::success != ret) {
        return false;
    }
    tls1_2_resumption_ticket not_yet_confirmed;
    _test_case.assert(1 == server.get_pending_tls1_2_resumption_tickets().size(), function_name, "keep the server's renewed ticket pending after its own Finished");
    bool not_yet_confirmed_found_at_2082 = server.find_tls1_2_resumption_ticket(renewal_identity, not_yet_confirmed);
    _test_case.assert(false == not_yet_confirmed_found_at_2082, function_name, "do not expose the server's renewed ticket before Client Finished authentication");
    tls_records incoming_server_finished;
    ret = incoming_server_finished.read(&client, from_server, server_finished_wire);
    _test_case.test(ret, function_name, "verify Server Finished before the client sends Finished");
    if (errorcode_t::success != ret) {
        return false;
    }
    _test_case.assert(0 != (client.get_session_status() & session_status_server_finished), function_name, "record authenticated Server Finished");
    _test_case.assert(renewal_identity == client.get_tls_protection().get_secrets().get(tls_secret_t::new_session_ticket), function_name,
                      "activate the replacement ticket after Server Finished authentication");
    _test_case.assert(client.get_tls_protection().get_secrets().get(tls_secret_t::new_session_ticket_pending).empty(), function_name,
                      "clear pending replacement ticket bytes");
    auto& client_renewal = context.client_renewal;
    bool client_renewal_found_at_2096 = client.find_tls1_2_resumption_ticket(renewal_identity, client_renewal);
    _test_case.assert(client_renewal_found_at_2096, function_name, "publish the replacement ticket in the client cache after Server Finished");

    tls_record_change_cipher_spec client_ccs(&client);
    binary_t client_ccs_wire;
    ret = client_ccs.write(from_client, client_ccs_wire);
    _test_case.test(ret, function_name, "write client CCS after Server Finished");
    if (errorcode_t::success != ret) {
        return false;
    }
    tls_records incoming_client_ccs;
    ret = incoming_client_ccs.read(&server, from_client, client_ccs_wire);
    _test_case.test(ret, function_name, "read client CCS after Server Finished");
    if (errorcode_t::success != ret) {
        return false;
    }

    tls_record_handshake outgoing_client_finished(&client);
    outgoing_client_finished << new tls_handshake_finished(&client);
    binary_t client_finished_wire;
    ret = outgoing_client_finished.write(from_client, client_finished_wire);
    _test_case.test(ret, function_name, "write Client Finished after Server Finished");
    if (errorcode_t::success != ret) {
        return false;
    }
    tls_records incoming_client_finished;
    ret = incoming_client_finished.read(&server, from_client, client_finished_wire);
    _test_case.test(ret, function_name, "verify Client Finished last in the abbreviated handshake");
    if (errorcode_t::success != ret) {
        return false;
    }
    _test_case.assert(0 == server.get_pending_tls1_2_resumption_tickets().size(), function_name,
                      "activate the server's replacement ticket after Client Finished authentication");
    tls1_2_resumption_ticket cached_renewal;
    bool cached_renewal_found_at_2130 = server.find_tls1_2_resumption_ticket(renewal_identity, cached_renewal);
    _test_case.assert(cached_renewal_found_at_2130, function_name, "publish the replacement ticket in the shared server cache");

    return true;
}

static bool test_tls12_abbreviated_ticket_renewed_resumption(const char* function_name, tls12_abbreviated_ticket_test_context& context) {
    // Scenario under test: reuse of a ticket renewed by an abbreviated handshake.
    // Action: establish a subsequent connection with the renewed ticket identity.
    // Expected: accept the renewed identity and restore the original Master Secret.
    return_t ret = errorcode_t::success;
    auto& client_renewal = context.client_renewal;
    const auto& renewal_identity = context.renewal_identity;
    auto& server_store = context.server_store;
    // Reuse the renewed identity from a separate connection. The client-side
    // cache was populated by authenticated Server Finished above; the server
    // cache was populated only after authenticated Client Finished.
    auto renewed_client_store = std::make_shared<tls1_2_resumption_ticket_store>();
    renewed_client_store->store(client_renewal);
    tls_session renewed_client;
    tls_session renewed_server;
    renewed_client.set_type(session_type_t::tls);
    renewed_server.set_type(session_type_t::tls);
    renewed_client.get_tls_protection().set_tls_version(tls1_2);
    renewed_server.get_tls_protection().set_tls_version(tls1_2);
    renewed_client.set_tls1_2_resumption_ticket_store(renewed_client_store);
    renewed_server.set_tls1_2_resumption_ticket_store(server_store);
    renewed_client.get_keyvalue().set(session_client_session_ticket_offer_enabled, 1);

    auto renewed_client_hello = new tls_handshake_client_hello(&renewed_client);
    renewed_client_hello->get_extensions().add(tls_extension_type_t::extended_master_secret, from_client, renewed_client_hello, nullptr);
    ret = renewed_client_hello->add_ciphersuite(client_renewal.cipher_suite);
    _test_case.test(ret, function_name, "configure a new connection for the renewed ticket");
    tls_record_handshake renewed_outgoing_client_hello(&renewed_client);
    renewed_outgoing_client_hello << renewed_client_hello;
    binary_t renewed_client_hello_wire;
    ret = renewed_outgoing_client_hello.write(from_client, renewed_client_hello_wire);
    _test_case.test(ret, function_name, "offer the renewed ticket on a subsequent connection");
    if (errorcode_t::success != ret) {
        return false;
    }
    auto renewed_offer = static_cast<tls_extension_session_ticket*>(renewed_client_hello->get_extensions().get(tls_extension_type_t::session_ticket));
    _test_case.assert((nullptr != renewed_offer) && (renewal_identity == renewed_offer->get_ticket()), function_name,
                      "select the renewed identity from the client cache");

    tls_record_handshake renewed_incoming_client_hello(&renewed_server);
    size_t renewed_client_hello_pos = 0;
    ret = renewed_incoming_client_hello.read(from_client, renewed_client_hello_wire.data(), renewed_client_hello_wire.size(), renewed_client_hello_pos);
    _test_case.test(ret, function_name, "look up the renewed identity in the server cache on a new connection");
    if (errorcode_t::success != ret) {
        return false;
    }
    renewed_server.get_session_info(from_server).set_status(tls_handshake_type_t::client_hello);
    _test_case.assert(1 == renewed_server.get_keyvalue().get(session_tls1_2_ticket_candidate), function_name, "accept the renewed ticket from the shared server cache");
    _test_case.assert(client_renewal.master_secret == renewed_server.get_tls_protection().get_secrets().get(tls_secret_t::master), function_name,
                      "restore the renewed ticket's original Master Secret");

    auto renewed_server_hello = new tls_handshake_server_hello(&renewed_server);
    renewed_server_hello->set_version(tls1_2);
    ret = renewed_server_hello->set_cipher_suite(client_renewal.cipher_suite);
    _test_case.test(ret, function_name, "select the renewed ticket's original cipher suite");
    renewed_server_hello->set_random(binary_t(32, 0x7b));
    tls_record_handshake renewed_outgoing_server_hello(&renewed_server);
    renewed_outgoing_server_hello << renewed_server_hello;
    binary_t renewed_server_hello_wire;
    ret = renewed_outgoing_server_hello.write(from_server, renewed_server_hello_wire);
    _test_case.test(ret, function_name, "write ServerHello for renewed-ticket resumption");
    if (errorcode_t::success != ret) {
        return false;
    }

    tls_record_handshake renewed_incoming_server_hello(&renewed_client);
    size_t renewed_server_hello_pos = 0;
    ret = renewed_incoming_server_hello.read(from_server, renewed_server_hello_wire.data(), renewed_server_hello_wire.size(), renewed_server_hello_pos);
    _test_case.test(ret, function_name, "accept ServerHello for renewed-ticket resumption");
    if (errorcode_t::success != ret) {
        return false;
    }
    _test_case.assert(1 == renewed_client.get_keyvalue().get(session_tls1_2_ticket_resumed), function_name, "resume the subsequent connection with the renewed identity");
    _test_case.assert(client_renewal.master_secret == renewed_client.get_tls_protection().get_secrets().get(tls_secret_t::master), function_name,
                      "restore the renewed Master Secret on the client");
    _test_case.assert(renewed_client.get_tls_protection().get_secrets().get(tls_secret_t::client_key) ==
                          renewed_server.get_tls_protection().get_secrets().get(tls_secret_t::client_key),
                      function_name, "derive matching client write keys from the renewed ticket");
    _test_case.assert(renewed_client.get_tls_protection().get_secrets().get(tls_secret_t::server_key) ==
                          renewed_server.get_tls_protection().get_secrets().get(tls_secret_t::server_key),
                      function_name, "derive matching server write keys from the renewed ticket");

    return true;
}

static bool test_tls12_abbreviated_ticket_unknown_identity_fallback(const char* function_name, tls12_abbreviated_ticket_test_context& context) {
    // Scenario under test: a server receives a ticket identity absent from its cache.
    // Action: offer a locally cached identity to a server without the matching entry.
    // Expected: decline resumption and continue with the full-handshake path.
    return_t ret = errorcode_t::success;
    auto& client_store = context.client_store;
    auto& ticket = context.ticket;
    // A client may offer a cached identity that this server no longer has.
    // The server must decline resumption by not echoing the Session ID.
    tls_session fallback_client;
    tls_session fallback_server;
    fallback_client.set_type(session_type_t::tls);
    fallback_server.set_type(session_type_t::tls);
    fallback_client.get_tls_protection().set_tls_version(tls1_2);
    fallback_server.get_tls_protection().set_tls_version(tls1_2);
    fallback_client.set_tls1_2_resumption_ticket_store(client_store);

    auto fallback_client_hello = new tls_handshake_client_hello(&fallback_client);
    fallback_client_hello->get_extensions().add(tls_extension_type_t::extended_master_secret, from_client, fallback_client_hello, nullptr);
    ret = fallback_client_hello->add_ciphersuite(ticket.cipher_suite);
    _test_case.test(ret, function_name, "configure a TLS 1.2 ClientHello for an unknown-ticket fallback");
    tls_record_handshake fallback_outgoing_client_hello(&fallback_client);
    fallback_outgoing_client_hello << fallback_client_hello;
    binary_t fallback_client_hello_wire;
    ret = fallback_outgoing_client_hello.write(from_client, fallback_client_hello_wire);
    _test_case.test(ret, function_name, "offer a locally cached ticket to a server without that ticket");
    if (errorcode_t::success != ret) {
        return false;
    }

    tls_record_handshake fallback_incoming_client_hello(&fallback_server);
    size_t fallback_client_hello_pos = 0;
    ret = fallback_incoming_client_hello.read(from_client, fallback_client_hello_wire.data(), fallback_client_hello_wire.size(), fallback_client_hello_pos);
    _test_case.test(ret, function_name, "read the unknown ticket identity on the server");
    if (errorcode_t::success != ret) {
        return false;
    }
    fallback_server.get_session_info(from_server).set_status(tls_handshake_type_t::client_hello);
    _test_case.assert(0 == fallback_server.get_keyvalue().get(session_tls1_2_ticket_candidate), function_name, "decline a ticket identity absent from the server cache");

    auto fallback_server_hello = new tls_handshake_server_hello(&fallback_server);
    fallback_server_hello->set_version(tls1_2);
    ret = fallback_server_hello->set_cipher_suite(ticket.cipher_suite);
    _test_case.test(ret, function_name, "select the TLS 1.2 cipher suite for full-handshake fallback");
    fallback_server_hello->set_random(binary_t(32, 0x7a));
    tls_record_handshake fallback_outgoing_server_hello(&fallback_server);
    fallback_outgoing_server_hello << fallback_server_hello;
    binary_t fallback_server_hello_wire;
    ret = fallback_outgoing_server_hello.write(from_server, fallback_server_hello_wire);
    _test_case.test(ret, function_name, "write ServerHello without echoing a rejected ticket Session ID");
    if (errorcode_t::success != ret) {
        return false;
    }
    _test_case.assert(fallback_server_hello->get_session_id().empty(), function_name, "do not echo the Session ID for an unknown ticket");

    tls_record_handshake fallback_incoming_server_hello(&fallback_client);
    size_t fallback_server_hello_pos = 0;
    ret = fallback_incoming_server_hello.read(from_server, fallback_server_hello_wire.data(), fallback_server_hello_wire.size(), fallback_server_hello_pos);
    _test_case.test(ret, function_name, "read ServerHello and fall back from the unknown ticket");
    _test_case.assert(0 == fallback_client.get_keyvalue().get(session_tls1_2_ticket_resumed), function_name,
                      "keep the client on the full-handshake path after ticket rejection");
    _test_case.assert(0 == fallback_client.get_keyvalue().get(session_tls1_2_ticket_acknowledged), function_name,
                      "do not mistake ticket rejection for a ticket-issuance acknowledgement");
    _test_case.assert(fallback_client.get_tls_protection().get_secrets().get(tls_secret_t::master).empty(), function_name,
                      "discard the cached Master Secret after ticket rejection");

    return true;
}

static bool test_tls12_abbreviated_ticket_expired_server_identity(const char* function_name, tls12_abbreviated_ticket_test_context& context) {
    // Scenario under test: a server receives an expired cached TLS 1.2 ticket.
    // Action: offer a still-cached client identity whose server-side copy has expired.
    // Expected: reject and evict the expired server-side ticket.
    return_t ret = errorcode_t::success;
    auto& client_store = context.client_store;
    auto& ticket = context.ticket;
    tls1_2_resumption_ticket expired_ticket = ticket;
    expired_ticket.timestamp = 1;
    expired_ticket.lifetime = 1;
    auto expired_server_store = std::make_shared<tls1_2_resumption_ticket_store>();
    expired_server_store->store(expired_ticket);

    tls_session expired_client;
    tls_session expired_server;
    expired_client.set_type(session_type_t::tls);
    expired_server.set_type(session_type_t::tls);
    expired_client.get_tls_protection().set_tls_version(tls1_2);
    expired_server.get_tls_protection().set_tls_version(tls1_2);
    expired_client.set_tls1_2_resumption_ticket_store(client_store);
    expired_client.get_keyvalue().set(session_client_session_ticket_offer_enabled, 1);
    expired_server.set_tls1_2_resumption_ticket_store(expired_server_store);

    auto expired_client_hello = new tls_handshake_client_hello(&expired_client);
    expired_client_hello->get_extensions().add(tls_extension_type_t::extended_master_secret, from_client, expired_client_hello, nullptr);
    ret = expired_client_hello->add_ciphersuite(ticket.cipher_suite);
    _test_case.test(ret, function_name, "configure ClientHello for an expired server-side ticket");
    tls_record_handshake expired_outgoing_client_hello(&expired_client);
    expired_outgoing_client_hello << expired_client_hello;
    binary_t expired_client_hello_wire;
    ret = expired_outgoing_client_hello.write(from_client, expired_client_hello_wire);
    _test_case.test(ret, function_name, "offer the still-cached client identity to a server with an expired copy");
    if (errorcode_t::success != ret) {
        return false;
    }

    tls_record_handshake expired_incoming_client_hello(&expired_server);
    size_t expired_client_hello_pos = 0;
    ret = expired_incoming_client_hello.read(from_client, expired_client_hello_wire.data(), expired_client_hello_wire.size(), expired_client_hello_pos);
    _test_case.test(ret, function_name, "read ClientHello and reject the expired server-side ticket");
    if (errorcode_t::success != ret) {
        return false;
    }
    _test_case.assert(0 == expired_server.get_keyvalue().get(session_tls1_2_ticket_candidate), function_name, "decline an expired TLS 1.2 ticket");
    tls1_2_resumption_ticket evicted_ticket;
    bool evicted_ticket_found_at_2302 = expired_server.find_tls1_2_resumption_ticket(expired_ticket.identity, evicted_ticket);
    _test_case.assert(false == evicted_ticket_found_at_2302, function_name, "evict an expired TLS 1.2 ticket from the shared server-side store");

    return true;
}

static void test_tls12_abbreviated_ticket_handshake() {
    // RFC 5077: a cached ticket and echoed Session ID select the abbreviated
    // handshake. The server Finished precedes the client Finished.
    // Scenario under test: abbreviated TLS 1.2 SessionTicket handshake.
    // Action: resume, renew, reuse, and reject ticket identities across connections.
    // Expected: enforce ticket acceptance and Finished-authenticated renewal transitions.
    _test_case.begin("TLS 1.2 abbreviated SessionTicket handshake");

    tls12_abbreviated_ticket_test_context context;
    if (false == test_tls12_abbreviated_ticket_initial_handshake(__FUNCTION__, context)) {
        return;
    }
    if (false == test_tls12_abbreviated_ticket_renewed_resumption(__FUNCTION__, context)) {
        return;
    }
    if (false == test_tls12_abbreviated_ticket_unknown_identity_fallback(__FUNCTION__, context)) {
        return;
    }
    if (false == test_tls12_abbreviated_ticket_expired_server_identity(__FUNCTION__, context)) {
        return;
    }
}

static void test_tls12_composer_abbreviated_handshake_records() {
    // Scenario under test: TLS 1.2 composer record ordering for abbreviated SessionTicket handshakes.
    // Action: compose abbreviated flights with no renewal, an acknowledged renewal, and a deferred renewal.
    // Expected: emit ServerHello first, then the optional ticket, CCS, and protected Server Finished without duplication.

    // Exercise the actual server composer path for RFC 5077 abbreviated handshakes.
    // Expected: ServerHello is emitted first, followed by an optional renewal
    // ticket, CCS, and protected Server Finished. A later Client Finished
    // notification must not cause a second Server Finished.
    _test_case.begin("TLS 1.2 composer emits abbreviated SessionTicket record sequence");

    auto run_case = [](bool issue_ticket, bool defer_ticket_until_after_server_hello, bool fail_first_send) -> void {
        auto client_store = std::make_shared<tls1_2_resumption_ticket_store>();
        auto server_store = std::make_shared<tls1_2_resumption_ticket_store>();

        tls1_2_resumption_ticket ticket;
        ticket.identity = binary_t{0x91, 0x92, 0x93, 0x94};
        ticket.master_secret = binary_t(48, 0x5a);
        ticket.lifetime = 3600;
        ticket.timestamp = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
        ticket.version = static_cast<uint16>(tls1_2);
        ticket.cipher_suite = 0xc02f;
        ticket.extended_master_secret = true;

        tls_session client;
        tls_session server;
        client.set_type(session_type_t::tls);
        server.set_type(session_type_t::tls);
        client.get_tls_protection().set_tls_version(tls1_2);
        server.get_tls_protection().set_tls_version(tls1_2);
        client.set_tls1_2_resumption_ticket_store(client_store);
        server.set_tls1_2_resumption_ticket_store(server_store);
        client.get_keyvalue().set(session_client_session_ticket_offer_enabled, 1);
        client.stage_tls1_2_resumption_ticket(ticket);
        server.stage_tls1_2_resumption_ticket(ticket);
        bool client_ticket_confirmed = client.confirm_tls1_2_resumption_ticket(ticket.identity);
        _test_case.assert(client_ticket_confirmed, __FUNCTION__, "activate the client-side ticket for composer coverage");
        bool server_ticket_confirmed = server.confirm_tls1_2_resumption_ticket(ticket.identity);
        _test_case.assert(server_ticket_confirmed, __FUNCTION__, "activate the server-side ticket for composer coverage");

        auto client_hello = new tls_handshake_client_hello(&client);
        client_hello->get_extensions().add(tls_extension_type_t::extended_master_secret, from_client, client_hello, nullptr);
        // RFC 9155: a TLS 1.2 ClientHello includes signature_algorithms and avoids SHA-1/MD5.
        auto signature_algorithms = new tls_extension_signature_algorithms(client_hello);
        signature_algorithms->add(tls_sigscheme_t::rsa_pkcs1_sha256).add(tls_sigscheme_t::rsa_pss_rsae_sha256);
        client_hello->get_extensions().add(signature_algorithms);
        auto supported_groups = new tls_extension_supported_groups(client_hello);
        supported_groups->add("secp256r1");
        client_hello->get_extensions().add(supported_groups);
        return_t ret = client_hello->add_ciphersuite(ticket.cipher_suite);
        _test_case.test(ret, __FUNCTION__, "configure the abbreviated-handshake ClientHello cipher suite");
        if (errorcode_t::success != ret) {
            return;
        }
        tls_record_handshake outgoing_client_hello(&client);
        outgoing_client_hello << client_hello;
        binary_t client_hello_wire;
        ret = outgoing_client_hello.write(from_client, client_hello_wire);
        _test_case.test(ret, __FUNCTION__, "serialize the ticket-bearing ClientHello for the composer");
        if (errorcode_t::success != ret) {
            return;
        }

        tls_records incoming_client_hello;
        ret = incoming_client_hello.read(&server, from_client, client_hello_wire);
        _test_case.test(ret, __FUNCTION__, "parse ClientHello and recover the server-side ticket candidate");
        if (errorcode_t::success != ret) {
            return;
        }
        server.get_session_info(from_server).set_status(tls_handshake_type_t::client_hello);
        _test_case.assert(1 == server.get_keyvalue().get(session_tls1_2_ticket_candidate), __FUNCTION__,
                          "retain the validated ticket candidate before composer negotiation");
        const auto& server_secrets = server.get_tls_protection().get_secrets();
        const auto& server_ticket_state = server.get_keyvalue();
        _test_case.assert(1 == server_ticket_state.get(session_tls1_2_ticket_identity_present), __FUNCTION__, "retain the non-empty ticket identity from ClientHello");
        _test_case.assert(false == server_secrets.get(tls_secret_t::session_id).empty(), __FUNCTION__,
                          "retain the non-empty ClientHello Session ID required for RFC 5077 resumption");
        _test_case.assert(ticket.cipher_suite == server_ticket_state.get(session_tls1_2_ticket_cipher_suite), __FUNCTION__,
                          "retain the ticket cipher suite for ServerHello negotiation");
        _test_case.assert(server_secrets.get(tls_secret_t::tls1_2_resumption_alpn) == server_secrets.get(tls_secret_t::alpn), __FUNCTION__,
                          "match the ticket ALPN state against the negotiated ALPN state");
        _test_case.assert(ticket.extended_master_secret == (0 != server_ticket_state.get(session_tls1_2_ticket_ems)), __FUNCTION__,
                          "retain the ticket Extended Master Secret setting");
        _test_case.assert(ticket.encrypt_then_mac == (0 != server_ticket_state.get(session_tls1_2_ticket_etm)), __FUNCTION__,
                          "retain the ticket Encrypt-then-MAC setting");
        if (issue_ticket && (false == defer_ticket_until_after_server_hello)) {
            server.get_tls_protection().get_secrets().assign(tls_secret_t::new_session_ticket, binary_t{0xa1, 0xa2, 0xa3, 0xa4});
            server.get_session_info(from_server).get_keyvalue().set(session_ticket_lifetime, 1800);
        }

        tls_composer composer(&server);
        composer.set_minver(tls1_2);
        composer.set_maxver(tls1_2);

        std::vector<binary_t> chunks;
        auto capture = [&](tls_session*, binary_t& wire) -> return_t {
            chunks.push_back(wire);
            // A ticket made available only after ServerHello cannot be
            // acknowledged in that ServerHello. The composer must therefore
            // omit it from the abbreviated flight.
            if (defer_ticket_until_after_server_hello && (1 == chunks.size())) {
                server.get_tls_protection().get_secrets().assign(tls_secret_t::new_session_ticket, binary_t{0xa1, 0xa2, 0xa3, 0xa4});
                server.get_session_info(from_server).get_keyvalue().set(session_ticket_lifetime, 1800);
            }
            if (fail_first_send && (1 == chunks.size())) {
                return errorcode_t::send_failure;
            }
            return errorcode_t::success;
        };

        ret = composer.session_status_changed(session_status_client_hello, from_server, 0, capture);
        if (fail_first_send) {
            _test_case.assert(errorcode_t::send_failure == ret, __FUNCTION__, "propagate a failed ServerHello transport callback");
            _test_case.assert(1 == chunks.size(), __FUNCTION__, "do not append the remaining server flight after a failed first send");
            return;
        }
        _test_case.test(ret, __FUNCTION__, "compose the ServerHello and abbreviated server flight");
        if (errorcode_t::success != ret) {
            _test_case.assert(0 != chunks.size(), __FUNCTION__, "capture the ServerHello callback before the composer failure");
            _test_case.assert(0 == server.get_keyvalue().get(session_tls1_2_ticket_resumed), __FUNCTION__,
                              "identify whether ticket resumption was rejected before the composer failure");
            // The composer drains queued fatal alerts while serializing the
            // alert record, so querying the session alert queue here is too late.
            return;
        }
        _test_case.assert(1 == server.get_keyvalue().get(session_tls1_2_ticket_resumed), __FUNCTION__, "select abbreviated resumption in the composed ServerHello");
        _test_case.assert(2 == chunks.size(), __FUNCTION__, "emit ServerHello and the remaining abbreviated flight separately");
        if (2 != chunks.size()) {
            return;
        }

        auto parse_record_types = [](const binary_t& wire, std::vector<uint8>& types, std::vector<size_t>& offsets, std::vector<uint16>& fragment_sizes) -> bool {
            size_t pos = 0;
            while (pos < wire.size()) {
                if (wire.size() - pos < 5) {
                    return false;
                }
                uint16 fragment_size = test_read_u16(wire, pos + 3);
                size_t record_size = static_cast<size_t>(5) + fragment_size;
                if (record_size > wire.size() - pos) {
                    return false;
                }
                types.push_back(wire[pos]);
                offsets.push_back(pos);
                fragment_sizes.push_back(fragment_size);
                pos += record_size;
            }
            return pos == wire.size();
        };

        std::vector<uint8> server_hello_types;
        std::vector<size_t> server_hello_offsets;
        std::vector<uint16> server_hello_fragment_sizes;
        bool server_hello_records_valid = parse_record_types(chunks[0], server_hello_types, server_hello_offsets, server_hello_fragment_sizes);
        _test_case.assert(server_hello_records_valid, __FUNCTION__, "parse complete TLS record boundaries in the ServerHello callback");
        _test_case.assert((server_hello_types == std::vector<uint8>{0x16}) && (server_hello_offsets.size() == 1) && (server_hello_fragment_sizes.size() == 1) &&
                              (server_hello_fragment_sizes[0] >= 4) && (0x02 == chunks[0][server_hello_offsets[0] + 5]),
                          __FUNCTION__, "emit exactly one plaintext ServerHello handshake record first");
        if (server_hello_records_valid && (server_hello_fragment_sizes.size() == 1) && (server_hello_fragment_sizes[0] >= 4)) {
            _test_case.assert(4 + test_read_u24(chunks[0], server_hello_offsets[0] + 6) == server_hello_fragment_sizes[0], __FUNCTION__,
                              "match the ServerHello handshake length to its TLS record fragment");
        }

        std::vector<uint8> flight_types;
        std::vector<size_t> flight_offsets;
        std::vector<uint16> flight_fragment_sizes;
        bool flight_records_valid = parse_record_types(chunks[1], flight_types, flight_offsets, flight_fragment_sizes);
        _test_case.assert(flight_records_valid, __FUNCTION__, "parse complete TLS record boundaries in the abbreviated server flight");

        bool expect_ticket = issue_ticket && (false == defer_ticket_until_after_server_hello);
        _test_case.assert((expect_ticket ? 1 : 0) == server.get_keyvalue().get(session_tls1_2_ticket_acknowledged), __FUNCTION__,
                          "record whether ServerHello acknowledged the SessionTicket extension");
        const std::vector<uint8> expected_types = expect_ticket ? std::vector<uint8>{0x16, 0x14, 0x16} : std::vector<uint8>{0x14, 0x16};
        _test_case.assert(expected_types == flight_types, __FUNCTION__, "emit optional NewSessionTicket before CCS and protected Server Finished");
        if (flight_records_valid && (flight_offsets.size() == expected_types.size()) && (flight_fragment_sizes.size() == expected_types.size())) {
            const size_t ccs_index = expect_ticket ? 1 : 0;
            const size_t finished_index = expect_ticket ? 2 : 1;
            const size_t ccs_offset = flight_offsets[ccs_index];

            _test_case.assert((1 == flight_fragment_sizes[ccs_index]) && (0x01 == chunks[1][ccs_offset + 5]), __FUNCTION__,
                              "encode ChangeCipherSpec as the single-byte value 0x01");
            _test_case.assert(0 != flight_fragment_sizes[finished_index], __FUNCTION__, "emit a non-empty protected Server Finished record");

            if (expect_ticket) {
                const size_t ticket_offset = flight_offsets[0];
                const uint16 ticket_fragment_size = flight_fragment_sizes[0];
                _test_case.assert((ticket_fragment_size >= 4) && (0x04 == chunks[1][ticket_offset + 5]), __FUNCTION__,
                                  "place NewSessionTicket as the first handshake message in the abbreviated flight");
                if (ticket_fragment_size >= 4) {
                    _test_case.assert(4 + test_read_u24(chunks[1], ticket_offset + 6) == ticket_fragment_size, __FUNCTION__,
                                      "match the NewSessionTicket handshake length to its TLS record fragment");
                }
            }
        }

        size_t callback_count = chunks.size();
        ret = composer.session_status_changed(session_status_client_finished, from_server, 0, capture);
        _test_case.test(ret, __FUNCTION__, "process Client Finished after the abbreviated server flight");
        _test_case.assert(callback_count == chunks.size(), __FUNCTION__, "do not compose a duplicate Server Finished after Client Finished in abbreviated resumption");
    };

    run_case(false, false, false);  // no renewal ticket configured
    run_case(true, false, false);   // renewal ticket acknowledged
    run_case(true, true, false);    // renewal ticket appears after ServerHello and was not acknowledged
    run_case(false, false, true);   // first ServerHello transport callback fails
}

class tls12_invalid_finished_handshake : public tls_handshake {
   public:
    explicit tls12_invalid_finished_handshake(tls_session* session) : tls_handshake(tls_handshake_type_t::finished, session) {}

   protected:
    return_t do_write_body(tls_direction_t, binary_t& bin) override {
        // Emit a structurally valid TLS 1.2 Finished body with invalid verify_data.
        bin.assign(12, 0x00);
        return errorcode_t::success;
    }
};

static void test_tls12_abbreviated_ticket_discards_renewal_on_invalid_server_finished() {
    // Scenario under test: client discards an abbreviated-handshake ticket after invalid Server Finished.
    // Action: receive a replacement ticket and then fail Server Finished authentication.
    // Expected: discard the pending renewal instead of publishing it to the client cache.

    // A replacement ticket received in the abbreviated server flight must
    // remain pending until Server Finished has been authenticated.
    _test_case.begin("TLS 1.2 abbreviated renewal is discarded after invalid Server Finished");

    auto client_store = std::make_shared<tls1_2_resumption_ticket_store>();
    auto server_store = std::make_shared<tls1_2_resumption_ticket_store>();

    tls1_2_resumption_ticket original_ticket;
    original_ticket.identity = binary_t{0x91, 0x92, 0x93, 0x94};
    original_ticket.master_secret = binary_t(48, 0x5a);
    original_ticket.lifetime = 3600;
    original_ticket.timestamp = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    original_ticket.version = static_cast<uint16>(tls1_2);
    original_ticket.cipher_suite = 0xc02f;
    original_ticket.extended_master_secret = true;

    tls_session client;
    tls_session server;
    client.set_type(session_type_t::tls);
    server.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_2);
    server.get_tls_protection().set_tls_version(tls1_2);
    client.set_tls1_2_resumption_ticket_store(client_store);
    server.set_tls1_2_resumption_ticket_store(server_store);
    client.stage_tls1_2_resumption_ticket(original_ticket);
    server.stage_tls1_2_resumption_ticket(original_ticket);
    bool client_original_ticket_confirmed = client.confirm_tls1_2_resumption_ticket(original_ticket.identity);
    _test_case.assert(client_original_ticket_confirmed, __FUNCTION__, "activate the client's original ticket");
    bool server_original_ticket_confirmed = server.confirm_tls1_2_resumption_ticket(original_ticket.identity);
    _test_case.assert(server_original_ticket_confirmed, __FUNCTION__, "activate the server's original ticket");

    client.get_keyvalue().set(session_client_session_ticket_offer_enabled, 1);
    auto client_hello = new tls_handshake_client_hello(&client);
    client_hello->get_extensions().add(tls_extension_type_t::extended_master_secret, from_client, client_hello, nullptr);
    return_t ret = client_hello->add_ciphersuite(original_ticket.cipher_suite);
    _test_case.test(ret, __FUNCTION__, "configure the abbreviated ClientHello");
    if (errorcode_t::success != ret) {
        client_hello->release();
        return;
    }

    tls_record_handshake outgoing_client_hello(&client);
    outgoing_client_hello << client_hello;
    binary_t client_hello_wire;
    ret = outgoing_client_hello.write(from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "write ClientHello with the confirmed ticket");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_handshake incoming_client_hello(&server);
    size_t client_hello_pos = 0;
    ret = incoming_client_hello.read(from_client, client_hello_wire.data(), client_hello_wire.size(), client_hello_pos);
    _test_case.test(ret, __FUNCTION__, "accept the original ticket on the server");
    if (errorcode_t::success != ret) {
        return;
    }
    server.get_session_info(from_server).set_status(tls_handshake_type_t::client_hello);
    _test_case.assert(1 == server.get_keyvalue().get(session_tls1_2_ticket_candidate), __FUNCTION__, "select the original ticket for abbreviated resumption");

    auto server_hello = new tls_handshake_server_hello(&server);
    server_hello->set_version(tls1_2);
    ret = server_hello->set_cipher_suite(original_ticket.cipher_suite);
    _test_case.test(ret, __FUNCTION__, "select the original cipher suite");
    server_hello->set_random(binary_t(32, 0x6a));
    tls_record_handshake outgoing_server_hello(&server);
    outgoing_server_hello << server_hello;
    binary_t server_hello_wire;
    ret = outgoing_server_hello.write(from_server, server_hello_wire);
    _test_case.test(ret, __FUNCTION__, "write ServerHello for abbreviated resumption");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_handshake incoming_server_hello(&client);
    size_t server_hello_pos = 0;
    ret = incoming_server_hello.read(from_server, server_hello_wire.data(), server_hello_wire.size(), server_hello_pos);
    _test_case.test(ret, __FUNCTION__, "accept ServerHello and confirm abbreviated resumption");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == client.get_keyvalue().get(session_tls1_2_ticket_resumed), __FUNCTION__, "recognize abbreviated resumption on the client");

    const binary_t renewal_identity{0xa1, 0xa2, 0xa3, 0xa4};
    server.get_tls_protection().get_secrets().assign(tls_secret_t::new_session_ticket, renewal_identity);
    server.get_session_info(from_server).get_keyvalue().set(session_ticket_lifetime, 1800);
    tls_handshake_new_session_ticket outgoing_ticket(&server);
    binary_t ticket_wire;
    ret = outgoing_ticket.write(from_server, ticket_wire);
    _test_case.test(ret, __FUNCTION__, "write a replacement ticket before Server Finished");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_handshake_new_session_ticket incoming_ticket(&client);
    size_t ticket_pos = 0;
    ret = incoming_ticket.read(from_server, ticket_wire.data(), ticket_wire.size(), ticket_pos);
    _test_case.test(ret, __FUNCTION__, "receive the replacement ticket in the abbreviated flight");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(renewal_identity == client.get_tls_protection().get_secrets().get(tls_secret_t::new_session_ticket_pending), __FUNCTION__,
                      "keep the replacement ticket pending before Server Finished");

    tls_record_change_cipher_spec server_ccs(&server);
    binary_t server_ccs_wire;
    ret = server_ccs.write(from_server, server_ccs_wire);
    _test_case.test(ret, __FUNCTION__, "write server CCS");
    if (errorcode_t::success != ret) {
        return;
    }
    tls_records incoming_server_ccs;
    ret = incoming_server_ccs.read(&client, from_server, server_ccs_wire);
    _test_case.test(ret, __FUNCTION__, "read server CCS");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_handshake outgoing_invalid_server_finished(&server);
    outgoing_invalid_server_finished << new tls12_invalid_finished_handshake(&server);
    binary_t invalid_server_finished_wire;
    ret = outgoing_invalid_server_finished.write(from_server, invalid_server_finished_wire);
    _test_case.test(ret, __FUNCTION__, "write a protected Server Finished with invalid verify_data");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records incoming_invalid_server_finished;
    ret = incoming_invalid_server_finished.read(&client, from_server, invalid_server_finished_wire);
    _test_case.assert(errorcode_t::verification_failure == ret, __FUNCTION__, "reject Server Finished whose verify_data does not authenticate the abbreviated handshake");

    const auto& client_secrets = client.get_tls_protection().get_secrets();
    const auto& pending_state = client.get_session_info(from_server).get_keyvalue();
    _test_case.assert(client_secrets.get(tls_secret_t::new_session_ticket_pending).empty(), __FUNCTION__,
                      "discard pending replacement ticket bytes after Server Finished authentication fails");
    _test_case.assert(0 == pending_state.get(session_ticket_pending), __FUNCTION__,
                      "clear the pending replacement ticket flag after Server Finished authentication fails");
    _test_case.assert(0 == pending_state.get(session_ticket_pending_lifetime), __FUNCTION__,
                      "clear pending replacement lifetime after Server Finished authentication fails");
    _test_case.assert(0 == pending_state.get(session_ticket_pending_timestamp), __FUNCTION__,
                      "clear pending replacement timestamp after Server Finished authentication fails");
    tls1_2_resumption_ticket unconfirmed_renewal;
    bool unconfirmed_renewal_found_at_2650 = client.find_tls1_2_resumption_ticket(renewal_identity, unconfirmed_renewal);
    _test_case.assert(false == unconfirmed_renewal_found_at_2650, __FUNCTION__, "do not publish the unauthenticated replacement ticket");
    tls1_2_resumption_ticket retained_original;
    bool retained_original_found_at_2653 = client.find_tls1_2_resumption_ticket(original_ticket.identity, retained_original);
    _test_case.assert(retained_original_found_at_2653, __FUNCTION__, "preserve the previously confirmed client ticket");
    if (retained_original_found_at_2653) {
        _test_case.assert(original_ticket.master_secret == retained_original.master_secret, __FUNCTION__,
                          "preserve the original Master Secret after failed replacement authentication");
    }

    size_t handshake_failure_count = test_count_fatal_alert(client, from_server, tls_alertdesc_t::handshake_failure);
    _test_case.assert(1 == handshake_failure_count, __FUNCTION__, "queue exactly one fatal handshake_failure for invalid Server Finished");
}

static void test_tls12_abbreviated_ticket_discards_renewal_on_invalid_client_finished() {
    // Scenario under test: server discards an abbreviated-handshake renewal after invalid Client Finished.
    // Action: stage a replacement ticket and then fail Client Finished authentication.
    // Expected: keep the renewal unpublished and discard it after authentication failure.

    // RFC 5077: a server-side renewal remains pending until the abbreviated
    // handshake's Client Finished has been authenticated.
    _test_case.begin("TLS 1.2 abbreviated renewal is discarded after invalid Client Finished");

    auto client_store = std::make_shared<tls1_2_resumption_ticket_store>();
    auto server_store = std::make_shared<tls1_2_resumption_ticket_store>();

    tls1_2_resumption_ticket original_ticket;
    original_ticket.identity = binary_t{0x91, 0x92, 0x93, 0x94};
    original_ticket.master_secret = binary_t(48, 0x5a);
    original_ticket.lifetime = 3600;
    original_ticket.timestamp = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    original_ticket.version = static_cast<uint16>(tls1_2);
    original_ticket.cipher_suite = 0xc02f;
    original_ticket.extended_master_secret = true;

    tls_session client;
    tls_session server;
    client.set_type(session_type_t::tls);
    server.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_2);
    server.get_tls_protection().set_tls_version(tls1_2);
    client.set_tls1_2_resumption_ticket_store(client_store);
    server.set_tls1_2_resumption_ticket_store(server_store);
    client.stage_tls1_2_resumption_ticket(original_ticket);
    server.stage_tls1_2_resumption_ticket(original_ticket);
    bool client_original_ticket_confirmed = client.confirm_tls1_2_resumption_ticket(original_ticket.identity);
    _test_case.assert(client_original_ticket_confirmed, __FUNCTION__, "activate the client's original ticket");
    bool server_original_ticket_confirmed = server.confirm_tls1_2_resumption_ticket(original_ticket.identity);
    _test_case.assert(server_original_ticket_confirmed, __FUNCTION__, "retain the server's original confirmed ticket");

    client.get_keyvalue().set(session_client_session_ticket_offer_enabled, 1);
    auto client_hello = new tls_handshake_client_hello(&client);
    client_hello->get_extensions().add(tls_extension_type_t::extended_master_secret, from_client, client_hello, nullptr);
    return_t ret = client_hello->add_ciphersuite(original_ticket.cipher_suite);
    _test_case.test(ret, __FUNCTION__, "configure the abbreviated-resumption ClientHello");
    tls_record_handshake outgoing_client_hello(&client);
    outgoing_client_hello << client_hello;
    binary_t client_hello_wire;
    ret = outgoing_client_hello.write(from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "write ClientHello with the confirmed ticket");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_handshake incoming_client_hello(&server);
    size_t client_hello_pos = 0;
    ret = incoming_client_hello.read(from_client, client_hello_wire.data(), client_hello_wire.size(), client_hello_pos);
    _test_case.test(ret, __FUNCTION__, "accept the original ticket on the server");
    if (errorcode_t::success != ret) {
        return;
    }
    server.get_session_info(from_server).set_status(tls_handshake_type_t::client_hello);
    _test_case.assert(1 == server.get_keyvalue().get(session_tls1_2_ticket_candidate), __FUNCTION__, "select the original ticket for abbreviated resumption");

    const binary_t renewal_identity{0xa1, 0xa2, 0xa3, 0xa4};
    server.get_tls_protection().get_secrets().assign(tls_secret_t::new_session_ticket, renewal_identity);
    server.get_session_info(from_server).get_keyvalue().set(session_ticket_lifetime, 1800);

    auto server_hello = new tls_handshake_server_hello(&server);
    server_hello->set_version(tls1_2);
    ret = server_hello->set_cipher_suite(original_ticket.cipher_suite);
    _test_case.test(ret, __FUNCTION__, "select the original cipher suite");
    server_hello->set_random(binary_t(32, 0x6a));
    tls_record_handshake outgoing_server_hello(&server);
    outgoing_server_hello << server_hello;
    binary_t server_hello_wire;
    ret = outgoing_server_hello.write(from_server, server_hello_wire);
    _test_case.test(ret, __FUNCTION__, "write ServerHello for abbreviated resumption");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_handshake incoming_server_hello(&client);
    size_t server_hello_pos = 0;
    ret = incoming_server_hello.read(from_server, server_hello_wire.data(), server_hello_wire.size(), server_hello_pos);
    _test_case.test(ret, __FUNCTION__, "accept ServerHello and confirm abbreviated resumption");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == client.get_keyvalue().get(session_tls1_2_ticket_resumed), __FUNCTION__, "recognize abbreviated resumption on the client");

    tls_handshake_new_session_ticket outgoing_ticket(&server);
    binary_t ticket_wire;
    ret = outgoing_ticket.write(from_server, ticket_wire);
    _test_case.test(ret, __FUNCTION__, "write a replacement ticket before Server Finished");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == server.get_pending_tls1_2_resumption_tickets().size(), __FUNCTION__, "keep the server's replacement ticket pending");

    tls_handshake_new_session_ticket incoming_ticket(&client);
    size_t ticket_pos = 0;
    ret = incoming_ticket.read(from_server, ticket_wire.data(), ticket_wire.size(), ticket_pos);
    _test_case.test(ret, __FUNCTION__, "receive the replacement ticket in the abbreviated flight");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_change_cipher_spec server_ccs(&server);
    binary_t server_ccs_wire;
    ret = server_ccs.write(from_server, server_ccs_wire);
    _test_case.test(ret, __FUNCTION__, "write server CCS");
    if (errorcode_t::success != ret) {
        return;
    }
    tls_records incoming_server_ccs;
    ret = incoming_server_ccs.read(&client, from_server, server_ccs_wire);
    _test_case.test(ret, __FUNCTION__, "read server CCS");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_handshake outgoing_server_finished(&server);
    outgoing_server_finished << new tls_handshake_finished(&server);
    binary_t server_finished_wire;
    ret = outgoing_server_finished.write(from_server, server_finished_wire);
    _test_case.test(ret, __FUNCTION__, "write Server Finished before Client Finished");
    if (errorcode_t::success != ret) {
        return;
    }
    tls_records incoming_server_finished;
    ret = incoming_server_finished.read(&client, from_server, server_finished_wire);
    _test_case.test(ret, __FUNCTION__, "authenticate Server Finished");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == server.get_pending_tls1_2_resumption_tickets().size(), __FUNCTION__, "keep the server's replacement pending after its own Finished");
    tls1_2_resumption_ticket unconfirmed_renewal;
    bool unconfirmed_renewal_found_at_2793 = server.find_tls1_2_resumption_ticket(renewal_identity, unconfirmed_renewal);
    _test_case.assert(false == unconfirmed_renewal_found_at_2793, __FUNCTION__, "do not expose the replacement before Client Finished authentication");

    tls_record_change_cipher_spec client_ccs(&client);
    binary_t client_ccs_wire;
    ret = client_ccs.write(from_client, client_ccs_wire);
    _test_case.test(ret, __FUNCTION__, "write client CCS");
    if (errorcode_t::success != ret) {
        return;
    }
    tls_records incoming_client_ccs;
    ret = incoming_client_ccs.read(&server, from_client, client_ccs_wire);
    _test_case.test(ret, __FUNCTION__, "read client CCS");
    if (errorcode_t::success != ret) {
        return;
    }

    // The custom message preserves the Finished handshake framing and record
    // protection, but deliberately sends an invalid 12-byte verify_data value.
    tls_record_handshake outgoing_invalid_client_finished(&client);
    outgoing_invalid_client_finished << new tls12_invalid_finished_handshake(&client);
    binary_t invalid_client_finished_wire;
    ret = outgoing_invalid_client_finished.write(from_client, invalid_client_finished_wire);
    _test_case.test(ret, __FUNCTION__, "write a protected Client Finished with invalid verify_data");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records incoming_invalid_client_finished;
    ret = incoming_invalid_client_finished.read(&server, from_client, invalid_client_finished_wire);
    _test_case.assert(errorcode_t::verification_failure == ret, __FUNCTION__, "reject Client Finished whose verify_data does not authenticate the abbreviated handshake");

    _test_case.assert(server.get_pending_tls1_2_resumption_tickets().empty(), __FUNCTION__,
                      "discard the unconfirmed renewal immediately after Client Finished authentication fails");
    bool unconfirmed_renewal_found_at_2827 = server.find_tls1_2_resumption_ticket(renewal_identity, unconfirmed_renewal);
    _test_case.assert(false == unconfirmed_renewal_found_at_2827, __FUNCTION__, "keep the failed renewal out of the active server ticket store");
    tls1_2_resumption_ticket retained_original;
    bool retained_original_found_at_2830 = server.find_tls1_2_resumption_ticket(original_ticket.identity, retained_original);
    _test_case.assert(retained_original_found_at_2830, __FUNCTION__, "preserve the previously confirmed ticket after failed renewal");
    if (retained_original_found_at_2830) {
        _test_case.assert(original_ticket.master_secret == retained_original.master_secret, __FUNCTION__,
                          "preserve the original ticket's master secret after failed renewal");
    }
    _test_case.assert(0 == server.get_session_status(), __FUNCTION__, "reset handshake status after invalid Client Finished");

    size_t handshake_failure_count = test_count_fatal_alert(server, from_client, tls_alertdesc_t::handshake_failure);
    _test_case.assert(1 == handshake_failure_count, __FUNCTION__, "queue exactly one fatal handshake_failure for invalid Client Finished");
}

void testcase_gpt_session_ticket_resumption() {
    test_tls12_abbreviated_ticket_handshake();
    test_tls12_composer_abbreviated_handshake_records();
    test_tls12_abbreviated_ticket_discards_renewal_on_invalid_server_finished();
    test_tls12_abbreviated_ticket_discards_renewal_on_invalid_client_finished();
}
