/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_session_ticket_policy.cpp
 * @author GPT
 * @desc   TLS 1.2 ticket eligibility, cached-context/EMS policy, and Session ID boundaries.
 */

#include <algorithm>
#include <chrono>
#include <memory>
#include <vector>

#include "testcase_gpt_common.hpp"

void test_tls12_client_does_not_offer_non_ems_ticket() {
    // Scenario under test: TLS 1.2 client eligibility for a ticket without Extended Master Secret.
    // Action: build ClientHello from a cached non-EMS ticket.
    // Expected: decline ticket resumption rather than offer an incompatible identity.

    _test_case.begin("TLS 1.2 client declines non-EMS ticket resumption");

    auto store = std::make_shared<tls12_resumption_ticket_store>();
    tls12_resumption_ticket ticket;
    ticket.identity = binary_t{0x31, 0x32, 0x33, 0x34};
    ticket.master_secret = binary_t(48, 0x5a);
    ticket.lifetime = 3600;
    ticket.timestamp = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    ticket.version = static_cast<uint16>(tls1_2);
    ticket.cipher_suite = 0xc02f;
    store->store(ticket);

    tls_session client;
    client.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_2);
    client.set_tls1_2_resumption_ticket_store(store);
    client.get_keyvalue().set(session_client_session_ticket_offer_enabled, 1);

    auto client_hello = new tls_handshake_client_hello(&client);
    return_t ret = client_hello->add_ciphersuite(ticket.cipher_suite);
    _test_case.test(ret, __FUNCTION__, "configure a TLS 1.2 ClientHello for a non-EMS ticket");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_handshake outgoing_client_hello(&client);
    outgoing_client_hello << client_hello;
    binary_t client_hello_wire;
    ret = outgoing_client_hello.write(from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "write ClientHello without offering the non-EMS ticket identity");
    if (errorcode_t::success != ret) {
        return;
    }

    auto ticket_extension = static_cast<tls_extension_session_ticket*>(client_hello->get_extensions().get(tls_extension_type_t::session_ticket));
    _test_case.assert(nullptr != ticket_extension, __FUNCTION__, "request a fresh ticket when no resumable EMS ticket is available");
    if (nullptr != ticket_extension) {
        _test_case.assert(ticket_extension->get_ticket().empty(), __FUNCTION__, "send an empty ticket request instead of the non-EMS identity");
    }
    _test_case.assert(0 == client.get_keyvalue().get(session_tls1_2_ticket_candidate), __FUNCTION__, "do not mark a non-EMS ticket as a resumption candidate");
    _test_case.assert(client.get_tls_protection().get_secrets().get(tls_secret_t::master).empty(), __FUNCTION__, "do not restore the non-EMS ticket Master Secret");
    _test_case.assert(client_hello->get_session_id().empty(), __FUNCTION__, "do not generate a resumption Session ID");
}

void test_tls12_client_suppresses_ticket_identity_in_mixed_version_offer() {
    // Scenario under test: TLS 1.2 ticket identity in a mixed-version ClientHello.
    // Action: offer a cached TLS 1.2 ticket while negotiating multiple protocol versions.
    // Expected: suppress the TLS 1.2 identity when the offer is not safely eligible.

    _test_case.begin("TLS 1.2 client suppresses cached ticket identity in mixed-version ClientHello");

    auto store = std::make_shared<tls12_resumption_ticket_store>();
    tls12_resumption_ticket ticket;
    ticket.identity = binary_t{0x41, 0x42, 0x43, 0x44};
    ticket.master_secret = binary_t(48, 0x6b);
    ticket.lifetime = 3600;
    ticket.timestamp = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    ticket.version = static_cast<uint16>(tls1_2);
    ticket.cipher_suite = 0xc02f;
    ticket.extended_master_secret = true;
    store->store(ticket);

    tls_session client;
    client.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_2);
    client.set_tls1_2_resumption_ticket_store(store);
    client.get_keyvalue().set(session_client_session_ticket_offer_enabled, 1);

    auto client_hello = new tls_handshake_client_hello(&client);
    return_t ret = client_hello->add_ciphersuite(ticket.cipher_suite);
    _test_case.test(ret, __FUNCTION__, "configure a mixed-version ClientHello cipher suite");
    if (errorcode_t::success != ret) {
        client_hello->release();
        return;
    }

    auto supported_versions = new tls_extension_client_supported_versions(client_hello);
    supported_versions->add(tls1_2);
    supported_versions->add(tls1_3);
    client_hello->get_extensions().add(supported_versions);
    client_hello->get_extensions().add(tls_extension_type_t::extended_master_secret, from_client, client_hello, nullptr);
    client_hello->get_extensions().add(tls_extension_type_t::session_ticket, from_client, client_hello, [&](tls_extension* extension) -> return_t {
        static_cast<tls_extension_session_ticket*>(extension)->set_ticket(ticket.identity);
        return errorcode_t::success;
    });

    binary_t client_hello_wire;
    ret = client_hello->write(from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "serialize the mixed TLS 1.2/TLS 1.3 ClientHello");
    if (errorcode_t::success != ret) {
        client_hello->release();
        return;
    }

    auto ticket_extension = static_cast<tls_extension_session_ticket*>(client_hello->get_extensions().get(tls_extension_type_t::session_ticket));
    _test_case.assert((nullptr != ticket_extension) && ticket_extension->get_ticket().empty(), __FUNCTION__,
                      "clear a preconfigured TLS 1.2 ticket identity from the mixed-version offer");
    _test_case.assert(0 == client.get_keyvalue().get(session_tls1_2_ticket_candidate), __FUNCTION__, "do not select a TLS 1.2 ticket for a mixed-version offer");
    _test_case.assert(client.get_tls_protection().get_secrets().get(tls_secret_t::master).empty(), __FUNCTION__,
                      "do not restore the TLS 1.2 Master Secret for a mixed-version offer");

    tls_session parsed_session;
    parsed_session.set_type(session_type_t::tls);
    parsed_session.get_tls_protection().set_tls_version(tls1_2);
    size_t pos = 0;
    tls_handshake* parsed = tls_handshake::read(&parsed_session, from_client, client_hello_wire.data(), client_hello_wire.size(), pos);
    _test_case.assert(nullptr != parsed, __FUNCTION__, "parse the serialized mixed-version ClientHello");
    if (parsed) {
        auto parsed_ticket = static_cast<tls_extension_session_ticket*>(parsed->get_extensions().get(tls_extension_type_t::session_ticket));
        _test_case.assert((nullptr != parsed_ticket) && parsed_ticket->get_ticket().empty(), __FUNCTION__,
                          "transmit only an empty SessionTicket request, never the cached TLS 1.2 identity");
        parsed->release();
    }
    _test_case.assert(client_hello_wire.size() == pos, __FUNCTION__, "consume the complete mixed-version ClientHello");
    client_hello->release();
}

void test_tls12_ticket_context_binding() {
    // Scenario under test: TLS 1.2 resumption ticket is bound to its original session context.
    // Action: vary SNI, ALPN, cipher suite, and Encrypt-then-MAC context during ticket lookup.
    // Expected: decline resumption when the cached context does not match the current offer.

    _test_case.begin("TLS 1.2 ticket resumption enforces cached session context");

    auto run_case = [](bool mismatch_sni, bool mismatch_alpn, bool mismatch_cipher, bool ticket_etm, bool offered_etm, uint16 ticket_cipher_suite, bool expect_candidate,
                       const char* description) {
        auto store = std::make_shared<tls12_resumption_ticket_store>();
        tls12_resumption_ticket ticket;
        ticket.identity = binary_t{0x71, 0x72, 0x73, 0x74};
        ticket.master_secret = binary_t(48, 0x5a);
        ticket.server_name = {'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm'};
        ticket.alpn = {0x02, 'h', '2'};
        ticket.lifetime = 3600;
        ticket.timestamp = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
        ticket.version = static_cast<uint16>(tls1_2);
        ticket.cipher_suite = ticket_cipher_suite;
        ticket.extended_master_secret = true;
        ticket.encrypt_then_mac = ticket_etm;
        store->store(ticket);

        tls_session client;
        tls_session server;
        client.set_type(session_type_t::tls);
        server.set_type(session_type_t::tls);
        // This fixture validates cached TLS 1.2 ticket bindings, including ALPN.
        // Keep the ALPN mismatch observable to ticket lookup rather than rejecting
        // the ClientHello at the independent server ALPN-selection policy.
        server.get_keyvalue().set(session_conf_no_strict_alpn, 1);
        client.get_tls_protection().set_tls_version(tls1_2);
        server.get_tls_protection().set_tls_version(tls1_2);
        server.set_tls1_2_resumption_ticket_store(store);

        auto client_hello = new tls_handshake_client_hello(&client);
        client_hello->set_session_id(binary_t(32, 0x44));
        return_t ret = client_hello->add_ciphersuite(mismatch_cipher ? ((ticket.cipher_suite == 0xc027) ? 0xc02f : 0xc030) : ticket.cipher_suite);
        _test_case.test(ret, __FUNCTION__, "configure the ClientHello cipher-suite offer");
        if (errorcode_t::success != ret) {
            client_hello->release();
            return;
        }

        client_hello->get_extensions().add(tls_extension_type_t::session_ticket, from_client, client_hello, [&](tls_extension* extension) -> return_t {
            static_cast<tls_extension_session_ticket*>(extension)->set_ticket(ticket.identity);
            return errorcode_t::success;
        });
        client_hello->get_extensions().add(tls_extension_type_t::extended_master_secret, from_client, client_hello, nullptr);
        if (offered_etm) {
            client_hello->get_extensions().add(tls_extension_type_t::encrypt_then_mac, from_client, client_hello, nullptr);
        }

        auto sni = new tls_extension_sni(client_hello);
        sni->set_hostname(mismatch_sni ? "other.example.com" : "example.com");
        client_hello->get_extensions().add(sni);

        auto alpn = new tls_extension_alpn(client_hello);
        alpn->set_protocols(mismatch_alpn ? binary_t{0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'} : ticket.alpn);
        client_hello->get_extensions().add(alpn);

        tls_record_handshake outgoing_client_hello(&client);
        outgoing_client_hello << client_hello;
        binary_t client_hello_wire;
        ret = outgoing_client_hello.write(from_client, client_hello_wire);
        _test_case.test(ret, __FUNCTION__, "serialize ClientHello with the cached ticket identity");
        if (errorcode_t::success != ret) {
            return;
        }

        tls_record_handshake incoming_client_hello(&server);
        size_t client_hello_pos = 0;
        ret = incoming_client_hello.read(from_client, client_hello_wire.data(), client_hello_wire.size(), client_hello_pos);
        _test_case.test(ret, __FUNCTION__, description);
        if (errorcode_t::success != ret) {
            return;
        }

        _test_case.assert(expect_candidate == (1 == server.get_keyvalue().get(session_tls1_2_ticket_candidate)), __FUNCTION__,
                          "accept a TLS 1.2 ticket only when all cached session bindings match");
        if (expect_candidate) {
            _test_case.assert(ticket.master_secret == server.get_tls_protection().get_secrets().get(tls_secret_t::master), __FUNCTION__,
                              "restore the original Master Secret for a context-matched ticket");
        } else {
            _test_case.assert(server.get_tls_protection().get_secrets().get(tls_secret_t::master).empty(), __FUNCTION__,
                              "do not restore the Master Secret for a context-mismatched ticket");

            // A rejected ticket must also be declined on the wire: the
            // ServerHello must not echo the Session ID that signals resumption.
            server.get_session_info(from_server).set_status(tls_handshake_type_t::client_hello);
            auto server_hello = new tls_handshake_server_hello(&server);
            server_hello->set_version(tls1_2);
            ret = server_hello->set_cipher_suite(mismatch_cipher ? 0xc030 : ticket.cipher_suite);
            _test_case.test(ret, __FUNCTION__, "select an offered cipher suite for the full-handshake fallback");
            if (errorcode_t::success == ret) {
                server_hello->set_random(binary_t(32, 0x6a));
                tls_record_handshake outgoing_server_hello(&server);
                outgoing_server_hello << server_hello;
                binary_t server_hello_wire;
                ret = outgoing_server_hello.write(from_server, server_hello_wire);
                _test_case.test(ret, __FUNCTION__, "write ServerHello after rejecting a context-mismatched ticket");
                if (errorcode_t::success == ret) {
                    _test_case.assert(server_hello->get_session_id().empty(), __FUNCTION__, "do not echo the offered Session ID when cached session context differs");
                    _test_case.assert(0 == server.get_keyvalue().get(session_tls1_2_ticket_resumed), __FUNCTION__,
                                      "keep the server on the full-handshake path after declining the ticket");
                }
            }
        }
    };

    run_case(false, false, false, false, false, 0xc02f, true, "accept a ticket when SNI, ALPN, and AEAD cipher suite match");
    run_case(true, false, false, false, false, 0xc02f, false, "decline a ticket when the ClientHello SNI differs from the cached SNI");
    run_case(false, true, false, false, false, 0xc02f, false, "decline a ticket when the ClientHello ALPN differs from the cached ALPN");
    run_case(false, false, false, true, false, 0xc027, false, "decline a CBC EtM ticket when ClientHello omits encrypt_then_mac");
    run_case(false, false, true, false, false, 0xc02f, false, "decline a ticket when its cipher suite is absent from ClientHello");
    run_case(false, false, false, true, true, 0xc027, true, "accept a CBC ticket when both sessions negotiate EtM");
    run_case(false, false, false, false, true, 0xc027, false, "preserve a CBC ticket's MAC-then-encrypt state during resumption");
    run_case(false, false, false, false, true, 0xc02f, true, "ignore an EtM offer when the ticket uses an AEAD cipher suite");
}

void test_tls12_server_enforces_ticket_ems_transitions() {
    // Scenario under test: TLS 1.2 server enforces Extended Master Secret ticket transitions.
    // Action: vary the ticket's EMS state and the client's EMS offer.
    // Expected: accept only transitions consistent with the cached ticket's EMS state.

    _test_case.begin("TLS 1.2 server enforces SessionTicket EMS transitions");

    auto run_case = [](bool original_ems, bool offered_ems, bool expect_abort, bool expect_candidate, const char* description) {
        auto store = std::make_shared<tls12_resumption_ticket_store>();
        tls12_resumption_ticket ticket;
        ticket.identity = binary_t{0x61, 0x62, 0x63, static_cast<byte_t>(original_ems ? 0x01 : 0x00)};
        ticket.master_secret = binary_t(48, 0x5a);
        ticket.lifetime = 3600;
        ticket.timestamp = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
        ticket.version = static_cast<uint16>(tls1_2);
        ticket.cipher_suite = 0xc02f;
        ticket.extended_master_secret = original_ems;
        store->store(ticket);

        tls_session client;
        tls_session server;
        client.set_type(session_type_t::tls);
        server.set_type(session_type_t::tls);
        client.get_tls_protection().set_tls_version(tls1_2);
        server.get_tls_protection().set_tls_version(tls1_2);
        server.set_tls1_2_resumption_ticket_store(store);

        auto client_hello = new tls_handshake_client_hello(&client);
        client_hello->set_session_id(binary_t(32, 0x44));
        return_t ret = client_hello->add_ciphersuite(ticket.cipher_suite);
        _test_case.test(ret, __FUNCTION__, "configure the TLS 1.2 ClientHello cipher suite");
        if (errorcode_t::success != ret) {
            client_hello->release();
            return;
        }
        client_hello->get_extensions().add(tls_extension_type_t::session_ticket, from_client, client_hello, [&](tls_extension* extension) -> return_t {
            static_cast<tls_extension_session_ticket*>(extension)->set_ticket(ticket.identity);
            return errorcode_t::success;
        });
        if (offered_ems) {
            client_hello->get_extensions().add(tls_extension_type_t::extended_master_secret, from_client, client_hello, nullptr);
        }

        tls_record_handshake outgoing_client_hello(&client);
        outgoing_client_hello << client_hello;
        binary_t client_hello_wire;
        ret = outgoing_client_hello.write(from_client, client_hello_wire);
        _test_case.test(ret, __FUNCTION__, "serialize a ClientHello carrying the cached ticket identity");
        if (errorcode_t::success != ret) {
            return;
        }

        tls_record_handshake incoming_client_hello(&server);
        size_t client_hello_pos = 0;
        ret = incoming_client_hello.read(from_client, client_hello_wire.data(), client_hello_wire.size(), client_hello_pos);
        if (expect_abort) {
            _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, description);
        } else {
            _test_case.test(ret, __FUNCTION__, description);
        }

        _test_case.assert(expect_candidate == (1 == server.get_keyvalue().get(session_tls1_2_ticket_candidate)), __FUNCTION__,
                          "only an EMS-to-EMS offer may become a TLS 1.2 resumption candidate");
        if (expect_candidate) {
            _test_case.assert(ticket.master_secret == server.get_tls_protection().get_secrets().get(tls_secret_t::master), __FUNCTION__,
                              "restore the original Master Secret for an EMS-compatible ticket");
        } else {
            _test_case.assert(server.get_tls_protection().get_secrets().get(tls_secret_t::master).empty(), __FUNCTION__,
                              "do not restore a Master Secret for a rejected or incompatible ticket");
        }

        size_t handshake_failure_count = test_count_fatal_alert(server, from_client, tls_alertdesc_t::handshake_failure);
        _test_case.assert((expect_abort ? 1u : 0u) == handshake_failure_count, __FUNCTION__,
                          "queue exactly one fatal handshake_failure only for the selected abort cases");

        if ((false == original_ems) && offered_ems && (false == expect_abort)) {
            server.get_session_info(from_server).set_status(tls_handshake_type_t::client_hello);
            auto server_hello = new tls_handshake_server_hello(&server);
            server_hello->set_version(tls1_2);
            ret = server_hello->set_cipher_suite(ticket.cipher_suite);
            _test_case.test(ret, __FUNCTION__, "select the original suite for the EMS full-handshake fallback");
            if (errorcode_t::success == ret) {
                tls_record_handshake outgoing_server_hello(&server);
                outgoing_server_hello << server_hello;
                binary_t server_hello_wire;
                ret = outgoing_server_hello.write(from_server, server_hello_wire);
                _test_case.test(ret, __FUNCTION__, "write ServerHello for non-EMS-ticket to EMS full-handshake fallback");
                if (errorcode_t::success == ret) {
                    _test_case.assert(nullptr != server_hello->get_extensions().get(tls_extension_type_t::extended_master_secret), __FUNCTION__,
                                      "include EMS in ServerHello when the full-handshake ClientHello offered EMS");
                }
            }
        }
    };

    run_case(true, false, true, false, "abort resumption when an EMS ticket is offered without EMS (RFC 7627 MUST)");
    run_case(false, false, true, false, "abort non-EMS-to-non-EMS resumption under the chosen RFC 7627 SHOULD policy");
    run_case(false, true, false, false, "fall back to a full handshake when a non-EMS ticket is offered with EMS");
    run_case(true, true, false, true, "accept resumption when both the original session and ClientHello use EMS");
}

void test_tls12_client_rejects_server_ems_mismatch() {
    // Scenario under test: TLS 1.2 client receives a resumed ServerHello with mismatched EMS state.
    // Action: process ServerHello after offering an EMS-bound ticket.
    // Expected: abort resumption when the server changes the EMS state.

    _test_case.begin("TLS 1.2 client aborts when resumed ServerHello changes EMS state");

    auto store = std::make_shared<tls12_resumption_ticket_store>();
    tls12_resumption_ticket ticket;
    ticket.identity = binary_t{0x71, 0x72, 0x73, 0x74};
    ticket.master_secret = binary_t(48, 0x5a);
    ticket.lifetime = 3600;
    ticket.timestamp = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    ticket.version = static_cast<uint16>(tls1_2);
    ticket.cipher_suite = 0xc02f;
    ticket.extended_master_secret = true;
    store->store(ticket);

    tls_session client;
    tls_session server;
    client.set_type(session_type_t::tls);
    server.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_2);
    server.get_tls_protection().set_tls_version(tls1_2);
    client.set_tls1_2_resumption_ticket_store(store);
    server.set_tls1_2_resumption_ticket_store(store);

    auto client_hello = new tls_handshake_client_hello(&client);
    client_hello->get_extensions().add(tls_extension_type_t::extended_master_secret, from_client, client_hello, nullptr);
    return_t ret = client_hello->add_ciphersuite(ticket.cipher_suite);
    _test_case.test(ret, __FUNCTION__, "configure the EMS-enabled TLS 1.2 ticket offer");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_handshake outgoing_client_hello(&client);
    outgoing_client_hello << client_hello;
    binary_t client_hello_wire;
    ret = outgoing_client_hello.write(from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "write ClientHello with the confirmed EMS ticket");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_handshake incoming_client_hello(&server);
    size_t client_hello_pos = 0;
    ret = incoming_client_hello.read(from_client, client_hello_wire.data(), client_hello_wire.size(), client_hello_pos);
    _test_case.test(ret, __FUNCTION__, "recognize the ticket on the server");
    if (errorcode_t::success != ret) {
        return;
    }
    server.get_session_info(from_server).set_status(tls_handshake_type_t::client_hello);
    _test_case.assert(1 == client.get_keyvalue().get(session_tls1_2_ticket_candidate), __FUNCTION__, "retain the client's confirmed EMS ticket candidate");
    _test_case.assert(1 == server.get_keyvalue().get(session_tls1_2_ticket_candidate), __FUNCTION__, "recognize the same ticket on the server");

    // Simulate a non-conforming server that echoes the resumption Session ID
    // but omits EMS from ServerHello. Model the server as having incorrectly
    // classified the ticket as non-EMS so its own writer emits the echo.
    server.get_keyvalue().set(session_extended_master_secret, 0);
    server.get_keyvalue().set(session_tls1_2_ticket_ems, 0);
    auto server_hello = new tls_handshake_server_hello(&server);
    server_hello->set_version(tls1_2);
    ret = server_hello->set_cipher_suite(ticket.cipher_suite);
    _test_case.test(ret, __FUNCTION__, "select the ticket's original cipher suite");
    server_hello->set_random(binary_t(32, 0x7c));

    tls_record_handshake outgoing_server_hello(&server);
    outgoing_server_hello << server_hello;
    binary_t server_hello_wire;
    ret = outgoing_server_hello.write(from_server, server_hello_wire);
    _test_case.test(ret, __FUNCTION__, "write the deliberately inconsistent resumed ServerHello");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(client_hello->get_session_id() == server_hello->get_session_id(), __FUNCTION__, "echo the offered Session ID to signal abbreviated resumption");

    tls_record_handshake incoming_server_hello(&client);
    size_t server_hello_pos = 0;
    ret = incoming_server_hello.read(from_server, server_hello_wire.data(), server_hello_wire.size(), server_hello_pos);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "abort instead of silently falling back when resumed ServerHello omits EMS");
    _test_case.assert(0 == client.get_keyvalue().get(session_tls1_2_ticket_resumed), __FUNCTION__, "do not mark the mismatched EMS session as resumed");
    _test_case.assert(0 == client.get_keyvalue().get(session_tls1_2_ticket_candidate), __FUNCTION__, "retire the incompatible ticket candidate");
    _test_case.assert(client.get_tls_protection().get_secrets().get(tls_secret_t::master).empty(), __FUNCTION__,
                      "clear the cached Master Secret after the fatal mismatch");

    size_t fatal_handshake_failure_count = test_count_fatal_alert(client, from_server, tls_alertdesc_t::handshake_failure);
    _test_case.assert(1 == fatal_handshake_failure_count, __FUNCTION__, "queue exactly one fatal handshake_failure for the EMS mismatch");
}

static bool test_tls12_client_hello_session_id_length_bounds(const char* function_name) {
    // Scenario under test: TLS 1.2 ClientHello Session ID length boundary.
    // Action: serialize a 32-byte identifier and construct a malformed 33-byte vector.
    // Expected: accept the inclusive 32-byte limit and reject longer identifiers with decode_error.
    tls_session client;
    tls_session server;
    client.set_type(session_type_t::tls);
    server.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_2);
    server.get_tls_protection().set_tls_version(tls1_2);

    auto client_hello = new tls_handshake_client_hello(&client);
    client_hello->set_session_id(binary_t(32, 0x44));
    return_t ret = client_hello->add_ciphersuite(0xc02f);
    _test_case.test(ret, function_name, "configure ClientHello with a 32-byte Session ID");
    if (errorcode_t::success != ret) {
        client_hello->release();
        return false;
    }
    client_hello->get_extensions().add(tls_extension_type_t::extended_master_secret, from_client, client_hello, nullptr);
    client_hello->get_extensions().add(tls_extension_type_t::session_ticket, from_client, client_hello, [](tls_extension* extension) -> return_t {
        static_cast<tls_extension_session_ticket*>(extension)->set_ticket(binary_t{0x91, 0x92});
        return errorcode_t::success;
    });

    tls_session oversized_client_session;
    oversized_client_session.set_type(session_type_t::tls);
    oversized_client_session.get_tls_protection().set_tls_version(tls1_2);
    auto oversized_client_hello = new tls_handshake_client_hello(&oversized_client_session);
    oversized_client_hello->set_session_id(binary_t(33, 0x44));
    ret = oversized_client_hello->add_ciphersuite(0xc02f);
    _test_case.test(ret, function_name, "configure ClientHello with an oversized Session ID");
    if (errorcode_t::success != ret) {
        oversized_client_hello->release();
        return false;
    }
    tls_record_handshake outgoing_oversized_client_hello(&oversized_client_session);
    outgoing_oversized_client_hello << oversized_client_hello;
    binary_t oversized_client_hello_wire;
    ret = outgoing_oversized_client_hello.write(from_client, oversized_client_hello_wire);
    _test_case.assert(errorcode_t::invalid_parameter == ret, function_name, "refuse to serialize a ClientHello Session ID longer than 32 bytes");

    tls_record_handshake outgoing_client_hello(&client);
    outgoing_client_hello << client_hello;
    binary_t client_hello_wire;
    ret = outgoing_client_hello.write(from_client, client_hello_wire);
    _test_case.test(ret, function_name, "serialize a 32-byte ClientHello Session ID");
    if (errorcode_t::success != ret) {
        return false;
    }

    // Build malformed input by changing only a valid 32-byte ClientHello
    // vector; the local writer must never emit the invalid 33-byte form.
    binary_t malformed_client_hello_wire = client_hello_wire;
    constexpr size_t client_record_header_size = 5;
    constexpr size_t client_handshake_header_size = 4;
    constexpr size_t client_hello_fixed_fields_size = 2 + 32;
    const size_t client_session_id_length_offset = client_record_header_size + client_handshake_header_size + client_hello_fixed_fields_size;
    const size_t client_cipher_suite_length_offset = client_session_id_length_offset + 1 + 32;
    if ((malformed_client_hello_wire.size() <= client_cipher_suite_length_offset) || (malformed_client_hello_wire[client_session_id_length_offset] != 32)) {
        _test_case.assert(false, function_name, "locate the 32-byte Session ID in the serialized ClientHello");
        return false;
    }
    const bool client_session_id_updated = test_replace_wire_bytes(malformed_client_hello_wire, client_session_id_length_offset, binary_t{33});
    const bool client_byte_inserted = test_insert_wire_bytes(malformed_client_hello_wire, client_cipher_suite_length_offset, binary_t{0x67});
    _test_case.assert(client_session_id_updated && client_byte_inserted, function_name, "rebuild the malformed ClientHello vector with binary_stream");
    if (false == (client_session_id_updated && client_byte_inserted)) {
        return false;
    }
    const uint16 client_record_length = static_cast<uint16>((static_cast<uint16>(malformed_client_hello_wire[3]) << 8) | malformed_client_hello_wire[4]);
    binary_stream client_record_length_wire;
    client_record_length_wire.set_endian(true).append(static_cast<uint16>(client_record_length + 1));
    const uint32 client_handshake_length =
        (static_cast<uint32>(malformed_client_hello_wire[6]) << 16) | (static_cast<uint32>(malformed_client_hello_wire[7]) << 8) | malformed_client_hello_wire[8];
    binary_stream client_handshake_length_wire;
    client_handshake_length_wire.set_endian(true).append24(client_handshake_length + 1);
    const bool client_record_length_updated = test_replace_wire_bytes(malformed_client_hello_wire, 3, client_record_length_wire.get());
    const bool client_handshake_length_updated = test_replace_wire_bytes(malformed_client_hello_wire, 6, client_handshake_length_wire.get());
    _test_case.assert(client_record_length_updated && client_handshake_length_updated, function_name,
                      "recalculate TLS record and Handshake lengths after ClientHello insertion");

    tls_record_handshake incoming_client_hello(&server);
    size_t client_hello_pos = 0;
    ret = incoming_client_hello.read(from_client, malformed_client_hello_wire.data(), malformed_client_hello_wire.size(), client_hello_pos);
    _test_case.assert(errorcode_t::bad_format == ret, function_name, "reject a ClientHello Session ID longer than 32 bytes");

    size_t client_decode_error_count = test_count_fatal_alert(server, from_client, tls_alertdesc_t::decode_error);
    _test_case.assert(1 == client_decode_error_count, function_name, "queue exactly one fatal decode_error for oversized ClientHello Session ID");

    return true;
}

static void test_tls12_server_hello_session_id_length_bounds(const char* function_name) {
    // Scenario under test: TLS 1.2 ServerHello Session ID length boundary.
    // Action: serialize and parse the 32-byte limit, then mutate the wire vector to 33 bytes.
    // Expected: accept 32 bytes and reject oversized ServerHello input with decode_error.
    return_t ret = errorcode_t::success;
    tls_session server_hello_session;
    tls_session valid_client_hello_session;
    tls_session valid_receiving_client;
    server_hello_session.set_type(session_type_t::tls);
    valid_client_hello_session.set_type(session_type_t::tls);
    valid_receiving_client.set_type(session_type_t::tls);
    server_hello_session.get_tls_protection().set_tls_version(tls1_2);
    valid_client_hello_session.get_tls_protection().set_tls_version(tls1_2);
    valid_receiving_client.get_tls_protection().set_tls_version(tls1_2);
    server_hello_session.update_session_status(session_status_client_hello);
    server_hello_session.get_session_info(from_server).set_status(tls_handshake_type_t::client_hello);

    // Build and exchange a real ClientHello first so both endpoints
    // derive the secure-renegotiation offer state from the SCSV.
    auto valid_client_hello = new tls_handshake_client_hello(&valid_client_hello_session);
    valid_client_hello->set_session_id(binary_t(32, 0x44));
    ret = valid_client_hello->add_ciphersuite(0xc02f);
    _test_case.test(ret, function_name, "configure a matching ClientHello for the maximum-length ServerHello case");
    if (errorcode_t::success != ret) {
        valid_client_hello->release();
        return;
    }
    valid_client_hello->get_extensions().add(tls_extension_type_t::extended_master_secret, from_client, valid_client_hello, nullptr);

    tls_record_handshake outgoing_valid_client_hello(&valid_client_hello_session);
    outgoing_valid_client_hello << valid_client_hello;
    binary_t valid_client_hello_wire;
    ret = outgoing_valid_client_hello.write(from_client, valid_client_hello_wire);
    _test_case.test(ret, function_name, "serialize a matching ClientHello for the maximum-length ServerHello case");
    if (errorcode_t::success != ret) {
        return;
    }
    tls_record_handshake incoming_server_client_hello(&server_hello_session);
    size_t server_client_hello_pos = 0;
    ret = incoming_server_client_hello.read(from_client, valid_client_hello_wire.data(), valid_client_hello_wire.size(), server_client_hello_pos);
    _test_case.test(ret, function_name, "server parses the matching ClientHello before constructing ServerHello");
    if (errorcode_t::success != ret) {
        return;
    }

    auto server_hello = new tls_handshake_server_hello(&server_hello_session);
    server_hello->set_version(tls1_2);
    server_hello->set_random(binary_t(32, 0x55));
    server_hello->set_session_id(binary_t(32, 0x66));
    ret = server_hello->set_cipher_suite(0xc02f);
    _test_case.test(ret, function_name, "configure ServerHello with a 32-byte Session ID");
    if (errorcode_t::success != ret) {
        return;
    }
    server_hello->get_extensions().add(tls_extension_type_t::extended_master_secret, from_server, server_hello, nullptr);

    tls_record_handshake outgoing_server_hello(&server_hello_session);
    outgoing_server_hello << server_hello;
    binary_t server_hello_wire;
    ret = outgoing_server_hello.write(from_server, server_hello_wire);
    _test_case.test(ret, function_name, "serialize a valid ServerHello before mutating its Session ID length");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session oversized_server_hello_session;
    oversized_server_hello_session.set_type(session_type_t::tls);
    oversized_server_hello_session.get_tls_protection().set_tls_version(tls1_2);
    oversized_server_hello_session.update_session_status(session_status_client_hello);
    oversized_server_hello_session.get_session_info(from_server).set_status(tls_handshake_type_t::client_hello);
    auto oversized_server_hello = new tls_handshake_server_hello(&oversized_server_hello_session);
    oversized_server_hello->set_version(tls1_2);
    oversized_server_hello->set_random(binary_t(32, 0x55));
    oversized_server_hello->set_session_id(binary_t(33, 0x66));
    ret = oversized_server_hello->set_cipher_suite(0xc02f);
    _test_case.test(ret, function_name, "configure ServerHello with an oversized Session ID");
    if (errorcode_t::success != ret) {
        oversized_server_hello->release();
        return;
    }
    oversized_server_hello->get_extensions().add(tls_extension_type_t::extended_master_secret, from_server, oversized_server_hello, nullptr);
    tls_record_handshake outgoing_oversized_server_hello(&oversized_server_hello_session);
    outgoing_oversized_server_hello << oversized_server_hello;
    binary_t oversized_server_hello_wire;
    ret = outgoing_oversized_server_hello.write(from_server, oversized_server_hello_wire);
    _test_case.assert(errorcode_t::invalid_parameter == ret, function_name, "refuse to serialize a ServerHello Session ID longer than 32 bytes");

    // The protocol boundary is inclusive: a 32-byte Session ID must
    // remain readable before the malformed 33-byte variant is constructed.
    tls_record_handshake incoming_valid_client_hello(&valid_receiving_client);
    size_t valid_client_hello_pos = 0;
    ret = incoming_valid_client_hello.read(from_client, valid_client_hello_wire.data(), valid_client_hello_wire.size(), valid_client_hello_pos);
    _test_case.test(ret, function_name, "parse the matching ClientHello before receiving ServerHello");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_handshake incoming_valid_server_hello(&valid_receiving_client);
    size_t valid_server_hello_pos = 0;
    ret = incoming_valid_server_hello.read(from_server, server_hello_wire.data(), server_hello_wire.size(), valid_server_hello_pos);
    _test_case.assert(errorcode_t::success == ret, function_name, "accept a ServerHello Session ID of exactly 32 bytes");
    if (errorcode_t::success != ret) {
        return;
    }

    // Preserve a valid record/handshake structure, then mutate only the
    // ServerHello Session ID vector to create the malformed 33-byte input.
    constexpr size_t record_header_size = 5;
    constexpr size_t handshake_header_size = 4;
    constexpr size_t server_hello_fixed_fields_size = 2 + 32;
    const size_t session_id_length_offset = record_header_size + handshake_header_size + server_hello_fixed_fields_size;
    const size_t cipher_suite_offset = session_id_length_offset + 1 + 32;
    if ((server_hello_wire.size() < cipher_suite_offset) || (server_hello_wire[session_id_length_offset] != 32)) {
        _test_case.assert(false, function_name, "locate the 32-byte Session ID in the serialized ServerHello");
        return;
    }
    const bool session_id_updated = test_replace_wire_bytes(server_hello_wire, session_id_length_offset, binary_t{33});
    const bool byte_inserted = test_insert_wire_bytes(server_hello_wire, cipher_suite_offset, binary_t{0x67});
    _test_case.assert(session_id_updated && byte_inserted, function_name, "rebuild the malformed ServerHello vector with binary_stream");
    if (false == (session_id_updated && byte_inserted)) {
        return;
    }
    const uint16 record_length = static_cast<uint16>((static_cast<uint16>(server_hello_wire[3]) << 8) | server_hello_wire[4]);
    binary_stream record_length_wire;
    record_length_wire.set_endian(true).append(static_cast<uint16>(record_length + 1));
    const uint32 handshake_length = (static_cast<uint32>(server_hello_wire[6]) << 16) | (static_cast<uint32>(server_hello_wire[7]) << 8) | server_hello_wire[8];
    binary_stream handshake_length_wire;
    handshake_length_wire.set_endian(true).append24(handshake_length + 1);
    const bool record_length_updated = test_replace_wire_bytes(server_hello_wire, 3, record_length_wire.get());
    const bool handshake_length_updated = test_replace_wire_bytes(server_hello_wire, 6, handshake_length_wire.get());
    _test_case.assert(record_length_updated && handshake_length_updated, function_name, "recalculate TLS record and Handshake lengths after ServerHello insertion");

    tls_record_handshake incoming_server_hello(&valid_receiving_client);
    size_t server_hello_pos = 0;
    ret = incoming_server_hello.read(from_server, server_hello_wire.data(), server_hello_wire.size(), server_hello_pos);
    _test_case.assert(errorcode_t::bad_format == ret, function_name, "reject a ServerHello Session ID longer than 32 bytes");

    size_t server_decode_error_count = test_count_fatal_alert(valid_receiving_client, from_server, tls_alertdesc_t::decode_error);
    _test_case.assert(1 == server_decode_error_count, function_name, "queue exactly one fatal decode_error for oversized ServerHello Session ID");
}

void test_tls12_session_id_length_bounds() {
    // Scenario under test: TLS 1.2 Session ID length is limited to 32 bytes.
    // Action: exercise ClientHello and ServerHello serialization and parsing boundaries.
    // Expected: accept 32-byte identifiers and reject 33-byte identifiers.
    _test_case.begin("TLS Session ID length is limited to 32 bytes");

    if (false == test_tls12_client_hello_session_id_length_bounds(__FUNCTION__)) {
        return;
    }
    test_tls12_server_hello_session_id_length_bounds(__FUNCTION__);
}
