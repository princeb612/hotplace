/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_ticket.cpp
 * @author GPT
 * @desc   TLS 1.3 ticket issuance, per-ticket resumption PSK derivation, and fresh-connection resumption.
 */

#include <algorithm>
#include <chrono>
#include <utility>

#include "testcase_gpt_common.hpp"
struct tls13_server_client_ticket_psk_context {
    tls_session server;
    tls_session client;
    std::vector<tls13_resumption_ticket> server_tickets;
    std::vector<tls13_resumption_ticket> client_tickets;
    binary_t empty_hash;
};

static bool prepare_tls13_server_client_ticket_psk_context(const char* function_name, tls13_server_client_ticket_psk_context& context) {
    // Fixture setup: create fresh TLS 1.3 issuing endpoints and cache two independently issued tickets.
    // Verify that both endpoints retain matching ticket identities, nonces, PSKs, and active early secrets.
    auto& server = context.server;
    server.set_type(session_type_t::tls);
    auto& server_protection = server.get_tls_protection();
    server_protection.set_tls_version(tls1_3);
    server_protection.set_cipher_suite(0x1301);
    server_protection.get_secrets().assign(tls_secret_t::res_master, binary_t(32, 0x11));
    const binary_t server_active_early_secret(32, 0xa5);
    server_protection.get_secrets().assign(tls_secret_t::resumption_early, server_active_early_secret);
    server.get_keyvalue().set(session_client_psk_modes_present, 1);
    server.get_keyvalue().set(session_client_psk_modes, 0x02);
    server.update_session_status(session_status_server_finished);

    auto& client = context.client;
    client.set_type(session_type_t::tls);
    auto& client_protection = client.get_tls_protection();
    client_protection.set_tls_version(tls1_3);
    client_protection.set_cipher_suite(0x1301);
    client_protection.get_secrets().assign(tls_secret_t::res_master, binary_t(32, 0x11));
    const binary_t client_active_early_secret(32, 0x5a);
    client_protection.get_secrets().assign(tls_secret_t::resumption_early, client_active_early_secret);
    return_t finished_ret = client.update_session_status(session_status_server_finished);
    _test_case.test(finished_ret, function_name, "model authenticated server Finished before receiving NewSessionTicket");
    finished_ret = client.update_session_status(session_status_client_finished);
    _test_case.test(finished_ret, function_name, "model completed client Finished before receiving post-handshake NewSessionTicket");

    for (size_t i = 0; i < 2; ++i) {
        tls_handshake_new_session_ticket issued(&server);
        binary_t wire;
        return_t ret = issued.write(from_server, wire);
        _test_case.test(ret, function_name, "server issues another NewSessionTicket");
        if (errorcode_t::success != ret) {
            continue;
        }

        tls_handshake_new_session_ticket received(&client);
        size_t pos = 0;
        ret = received.read(from_server, wire.data(), wire.size(), pos);
        _test_case.test(ret, function_name, "client receives the server-issued NewSessionTicket");
        if (errorcode_t::success != ret) {
            continue;
        }
        _test_case.assert(wire.size() == pos, function_name, "consume the complete server-issued NewSessionTicket");
    }

    context.server_tickets = server.get_resumption_tickets();
    auto& server_tickets = context.server_tickets;
    context.client_tickets = client.get_resumption_tickets();
    auto& client_tickets = context.client_tickets;
    _test_case.assert(2 == server_tickets.size(), function_name, "server retains both independently issued tickets");
    _test_case.assert(2 == client_tickets.size(), function_name, "client caches both received tickets independently");
    if ((2 != server_tickets.size()) || (2 != client_tickets.size())) {
        return false;
    }
    _test_case.assert(server_active_early_secret == server_protection.get_secrets().get(tls_secret_t::resumption_early), function_name,
                      "issuing tickets does not overwrite the server's active early secret");
    _test_case.assert(client_active_early_secret == client_protection.get_secrets().get(tls_secret_t::resumption_early), function_name,
                      "receiving tickets does not overwrite the client's active early secret");

    for (const auto& server_ticket : server_tickets) {
        tls13_resumption_ticket client_ticket;
        bool found = client.find_resumption_ticket(server_ticket.identity, client_ticket);
        _test_case.assert(found, function_name, "client retains the identity issued by the server");
        if (found) {
            _test_case.assert(server_ticket.nonce == client_ticket.nonce, function_name, "server and client associate the same nonce with a ticket");
            _test_case.assert(server_ticket.psk == client_ticket.psk, function_name, "server and client derive exactly the same RFC 8446 resumption PSK");
            _test_case.assert(server_ticket.psk.size() == 32, function_name, "TLS_AES_128_GCM_SHA256 ticket PSK has a 32-byte hash length");
        }
    }

    openssl_digest digest;
    binary_t empty;
    return_t digest_ret = digest.digest("sha256", empty, context.empty_hash);
    _test_case.test(digest_ret, function_name, "prepare the empty transcript hash for independent fresh-connection PSK binders");
    if (errorcode_t::success != digest_ret) {
        return false;
    }
    return true;
}

static bool exercise_tls13_ticket_psk_first_identity_resumption(const char* function_name, tls13_server_client_ticket_psk_context& context) {
    const auto& server_tickets = context.server_tickets;
    const auto& client_tickets = context.client_tickets;
    const auto& empty_hash = context.empty_hash;
    // Model a new connection on both endpoints. The client restores its
    // cached tickets, while the server restores its independently retained
    // ticket records into a fresh tls_session before validating the binder.
    tls_session resumed_client;
    resumed_client.set_type(session_type_t::tls);
    auto& resumed_client_protection = resumed_client.get_tls_protection();
    resumed_client_protection.set_tls_version(tls1_3);
    resumed_client.get_keyvalue().set(session_tls_version, tls1_3);
    _test_case.assert(0 == resumed_client.get_session_status(), function_name, "begin first-identity client resumption with a fresh session status");
    for (const auto& ticket : client_tickets) {
        resumed_client.store_resumption_ticket(ticket);
    }

    return_t ret = errorcode_t::success;
    resumed_client_protection.get_secrets().assign(tls_secret_t::empty_hash, empty_hash);

    auto resumed_client_hello = new tls_handshake_client_hello(&resumed_client);
    resumed_client_hello->add_ciphersuite(0x1301);
    auto resumed_supported_versions = new tls_extension_client_supported_versions(resumed_client_hello);
    resumed_supported_versions->add(tls1_3);
    resumed_client_hello->get_extensions().add(resumed_supported_versions);
    auto resumed_psk_modes = new tls_extension_psk_key_exchange_modes(resumed_client_hello);
    resumed_psk_modes->add(1);  // psk_dhe_ke
    resumed_client_hello->get_extensions().add(resumed_psk_modes);
    resumed_client_hello->get_extensions().add(new tls_extension_client_psk(resumed_client_hello));

    tls_record_handshake resumed_client_hello_record(&resumed_client);
    resumed_client_hello_record << resumed_client_hello;
    binary_t resumed_client_hello_wire;
    ret = resumed_client_hello_record.write(from_client, resumed_client_hello_wire);
    _test_case.test(ret, function_name, "serialize a PSK ClientHello from a fresh client connection using restored ticket records");
    if (errorcode_t::success != ret) {
        return false;
    }
    _test_case.assert(0 == resumed_client_protection.get_cipher_suite(), function_name,
                      "do not provisionally select a connection cipher suite while serializing the PSK ClientHello");
    binary_t client_transcript_hash;
    ret = resumed_client_protection.calc_transcript_hash(&resumed_client, nullptr, 0, client_transcript_hash);
    _test_case.test(ret, function_name, "read the pre-negotiation client transcript digest");
    if (errorcode_t::success != ret) {
        return false;
    }
    _test_case.assert(32 == client_transcript_hash.size(), function_name, "use the ticket-associated SHA-256 transcript hash before ServerHello");

    tls_session resumed_server;
    resumed_server.set_type(session_type_t::tls);
    auto& resumed_server_protection = resumed_server.get_tls_protection();
    resumed_server_protection.set_tls_version(tls1_3);
    resumed_server_protection.get_secrets().assign(tls_secret_t::empty_hash, empty_hash);
    resumed_server.get_keyvalue().set(session_tls_version, tls1_3);
    _test_case.assert(0 == resumed_server.get_session_status(), function_name, "begin first-identity server resumption with a fresh session status");
    for (const auto& ticket : server_tickets) {
        resumed_server.store_resumption_ticket(ticket);
    }

    tls_records resumed_server_records;
    ret = resumed_server_records.read(&resumed_server, from_client, resumed_client_hello_wire);
    _test_case.test(ret, function_name, "validate a fresh-connection ClientHello binder using restored server ticket records");
    if (errorcode_t::success == ret) {
        _test_case.assert(0 == resumed_server_protection.get_cipher_suite(), function_name,
                          "validate the PSK binder without provisionally selecting the connection cipher suite");
        _test_case.assert(tls_flow_t::zero_rtt == resumed_server_protection.get_flow(), function_name,
                          "resume on a new server connection without relying on the issuing tls_session");
        binary_t server_transcript_hash;
        ret = resumed_server_protection.calc_transcript_hash(&resumed_server, nullptr, 0, server_transcript_hash);
        _test_case.test(ret, function_name, "read the pre-negotiation server transcript digest");
        if (errorcode_t::success != ret) {
            return false;
        }
        _test_case.assert(32 == server_transcript_hash.size(), function_name, "use the selected ticket's SHA-256 hash before ServerHello");
        _test_case.assert(client_transcript_hash == server_transcript_hash, function_name,
                          "client and server construct the same ClientHello transcript before suite negotiation");
        _test_case.assert(0 == resumed_server.get_keyvalue().get(session_server_psk_selected_identity), function_name, "select the first restored ticket identity");
        _test_case.assert(1 == resumed_server.get_keyvalue().get(session_server_psk_is_resumption), function_name,
                          "record that the selected PSK was authenticated through a restored resumption ticket");
        _test_case.assert(0x1301 == resumed_server.get_keyvalue().get(session_server_psk_ticket_cipher_suite), function_name,
                          "retain the original cipher suite metadata from the restored ticket");
        _test_case.assert(resumed_server.get_resumption_tickets().size() == server_tickets.size(), function_name,
                          "keep the restored per-ticket server records available on the new connection");
        const auto& selected_ticket = server_tickets.front();
        binary_t expected_early_secret;
        ret = resumed_server_protection.calc_resumption_early_secret(selected_ticket.psk, hash_algorithm_t::sha2_256, expected_early_secret);
        _test_case.test(ret, function_name, "derive the expected early secret from the selected ticket PSK");
        if (errorcode_t::success == ret) {
            _test_case.assert(expected_early_secret == resumed_server_protection.get_secrets().get(tls_secret_t::resumption_early), function_name,
                              "derive the active early secret from the selected ticket rather than stale session state");
        }
    }

    return true;
}
static bool exercise_tls13_ticket_psk_second_identity_early_data_rejection(const char* function_name, tls13_server_client_ticket_psk_context& context) {
    return_t ret = errorcode_t::success;
    // Scenario under test: TLS 1.3 resumption selects the second cached PSK identity.
    // Action: offer both tickets with early_data while the server restores only identity one.
    // Expected: select identity one, reject 0-RTT, and account for discarded ciphertext.
    // Exercise the second cached ticket as selected_identity=1. The server
    // restores only that ticket, so the first offered identity is unknown.
    if ((context.server_tickets.size() < 2) || (context.client_tickets.size() < 2)) {
        _test_case.assert(false, function_name, "prepare two independently retained tickets for second-identity resumption");
        return false;
    }

    tls_session resumed_client_second;
    resumed_client_second.set_type(session_type_t::tls);
    auto& resumed_client_second_protection = resumed_client_second.get_tls_protection();
    resumed_client_second_protection.set_tls_version(tls1_3);
    resumed_client_second_protection.set_cipher_suite(0x1301);
    resumed_client_second.get_keyvalue().set(session_tls_version, tls1_3);
    _test_case.assert(0 == resumed_client_second.get_session_status(), function_name, "begin second-identity client resumption with a fresh session status");
    auto early_data_tickets = context.client_tickets;
    early_data_tickets.front().max_early_data_size = 4096;
    for (const auto& ticket : early_data_tickets) {
        resumed_client_second.store_resumption_ticket(ticket);
    }
    resumed_client_second_protection.get_secrets().assign(tls_secret_t::empty_hash, context.empty_hash);

    auto resumed_client_hello_second = new tls_handshake_client_hello(&resumed_client_second);
    resumed_client_hello_second->add_ciphersuite(0x1301);
    auto resumed_supported_versions_second = new tls_extension_client_supported_versions(resumed_client_hello_second);
    resumed_supported_versions_second->add(tls1_3);
    resumed_client_hello_second->get_extensions().add(resumed_supported_versions_second);
    auto resumed_psk_modes_second = new tls_extension_psk_key_exchange_modes(resumed_client_hello_second);
    resumed_psk_modes_second->add(1);  // psk_dhe_ke
    resumed_client_hello_second->get_extensions().add(resumed_psk_modes_second);
    resumed_client_hello_second->get_extensions().add(new tls_extension_early_data(resumed_client_hello_second));
    resumed_client_hello_second->get_extensions().add(new tls_extension_client_psk(resumed_client_hello_second));

    tls_record_handshake resumed_client_hello_record_second(&resumed_client_second);
    resumed_client_hello_record_second << resumed_client_hello_second;
    binary_t resumed_client_hello_wire_second;
    ret = resumed_client_hello_record_second.write(from_client, resumed_client_hello_wire_second);
    _test_case.test(ret, function_name, "serialize a ClientHello offering both restored tickets in their cached order");
    if (errorcode_t::success != ret) {
        return false;
    }

    tls_session resumed_server_second;
    resumed_server_second.set_type(session_type_t::tls);
    auto& resumed_server_second_protection = resumed_server_second.get_tls_protection();
    resumed_server_second_protection.set_tls_version(tls1_3);
    resumed_server_second_protection.set_cipher_suite(0x1301);
    resumed_server_second_protection.get_secrets().assign(tls_secret_t::empty_hash, context.empty_hash);
    resumed_server_second.get_keyvalue().set(session_tls_version, tls1_3);
    _test_case.assert(0 == resumed_server_second.get_session_status(), function_name, "begin second-identity server resumption with a fresh session status");
    resumed_server_second.set_early_data_discard_limit(4096);
    resumed_server_second.store_resumption_ticket(context.server_tickets[1]);

    tls_records resumed_server_records_second;
    ret = resumed_server_records_second.read(&resumed_server_second, from_client, resumed_client_hello_wire_second);
    _test_case.test(ret, function_name, "validate the second offered ticket binder using its independently restored server record");
    if (errorcode_t::success == ret) {
        auto& rejected_early_state = resumed_server_second.get_session_info(from_server).get_keyvalue();
        _test_case.assert(1 == rejected_early_state.get(session_early_data_offered), function_name, "retain the early_data offer when identity zero is unknown");
        _test_case.assert(0 == rejected_early_state.get(session_early_data_limit), function_name, "do not accept early data when the server selects identity one");
        _test_case.assert(4096 == rejected_early_state.get(session_early_data_discard_limit), function_name,
                          "use the configured rejection skip limit when identity zero has no cached ticket");

        binary_stream rejected_early_record_builder(binary_t{0x17, 0x03, 0x03, 0x00, 0x10});
        rejected_early_record_builder.append_n(16, 0xaa);
        binary_t rejected_early_record = rejected_early_record_builder.get();
        tls_records rejected_early_records;
        return_t rejected_early_ret = rejected_early_records.read(&resumed_server_second, from_client, rejected_early_record);
        _test_case.test(rejected_early_ret, function_name, "skip rejected 0-RTT records when identity zero is unknown");
        _test_case.assert(1 == rejected_early_records.size(), function_name, "consume the rejected 0-RTT record without delivery");
        if (rejected_early_records.size()) {
            auto decoded = static_cast<tls_record_application_data*>(rejected_early_records.getat(0));
            _test_case.assert(decoded->get_binary().empty(), function_name, "do not expose rejected 0-RTT plaintext to the application");
        }
        _test_case.assert(16 == rejected_early_state.get(session_early_data_discarded), function_name,
                          "account the skipped ciphertext against the configured rejection bound");

        _test_case.assert(tls_flow_t::zero_rtt == resumed_server_second_protection.get_flow(), function_name,
                          "resume with the second cached ticket on a fresh server connection");
        _test_case.assert(1 == resumed_server_second.get_keyvalue().get(session_server_psk_selected_identity), function_name,
                          "select the second offered ticket identity");
        _test_case.assert(1 == resumed_server_second.get_keyvalue().get(session_server_psk_is_resumption), function_name,
                          "retain resumption-ticket provenance when selecting a later offered identity");
        _test_case.assert(0x1301 == resumed_server_second.get_keyvalue().get(session_server_psk_ticket_cipher_suite), function_name,
                          "retain the second ticket's original cipher suite metadata");
        binary_t expected_second_early_secret;
        ret = resumed_server_second_protection.calc_resumption_early_secret(context.server_tickets[1].psk, expected_second_early_secret);
        _test_case.test(ret, function_name, "derive the expected early secret from the second ticket PSK");
        if (errorcode_t::success == ret) {
            _test_case.assert(expected_second_early_secret == resumed_server_second_protection.get_secrets().get(tls_secret_t::resumption_early), function_name,
                              "derive the active early secret from the second selected ticket");
        }
    }

    return true;
}

static bool exercise_tls13_ticket_psk_store_backed_early_data_decline(const char* function_name, tls13_server_client_ticket_psk_context& context) {
    // Scenario under test: a valid store-backed early-data ticket is declined by the final full-handshake ServerHello.
    // Action: validate identity zero and early_data, then send a ServerHello without pre_shared_key and deliver an in-flight 0-RTT record.
    // Expected: clear the provisional PSK, discard delayed early data, and keep the client on the full-handshake path.
    return_t ret = errorcode_t::success;
    // Identity zero is backed by a real restored ticket-store entry here.
    // The server can therefore calculate the ticket's early-data allowance,
    // but a later full-handshake ServerHello must still reject 0-RTT when it
    // omits pre_shared_key.
    {
        tls13_resumption_ticket client_ticket = context.client_tickets.front();
        tls13_resumption_ticket server_ticket = context.server_tickets.front();
        client_ticket.max_early_data_size = 4096;
        server_ticket.max_early_data_size = 4096;

        auto prepare_resumption_session = [&](tls_session& session) {
            session.set_type(session_type_t::tls);
            auto& protection = session.get_tls_protection();
            protection.set_tls_version(tls1_3);
            protection.set_cipher_suite(0x1301);
            session.get_keyvalue().set(session_tls_version, tls1_3);
            _test_case.assert(0 == session.get_session_status(), function_name, "begin store-backed ticket resumption with a fresh session status");
        };

        tls_session early_client;
        prepare_resumption_session(early_client);
        early_client.get_tls_protection().set_flow(tls_flow_t::zero_rtt);
        early_client.store_resumption_ticket(client_ticket);
        early_client.get_tls_protection().get_secrets().assign(tls_secret_t::empty_hash, context.empty_hash);

        auto early_client_hello = new tls_handshake_client_hello(&early_client);
        early_client_hello->add_ciphersuite(0x1301);
        auto early_versions = new tls_extension_client_supported_versions(early_client_hello);
        early_versions->add(tls1_3);
        early_client_hello->get_extensions().add(early_versions);
        auto early_groups = new tls_extension_supported_groups(early_client_hello);
        early_groups->add("x25519");
        early_client_hello->get_extensions().add(early_groups);
        auto early_key_share = new tls_extension_client_key_share(early_client_hello);
        early_client_hello->get_extensions().add(early_key_share);
        auto early_tlsadvisor = tls_advisor::get_instance();
        ret = early_key_share->add(static_cast<tls_group_t>(early_tlsadvisor->valueof_group("x25519")));
        _test_case.test(ret, function_name, "create a DHE share for the store-backed early-data offer");
        if (errorcode_t::success == ret) {
            auto early_modes = new tls_extension_psk_key_exchange_modes(early_client_hello);
            early_modes->add(1);  // psk_dhe_ke
            early_client_hello->get_extensions().add(early_modes);
            early_client_hello->get_extensions().add(new tls_extension_early_data(early_client_hello));
            early_client_hello->get_extensions().add(new tls_extension_client_psk(early_client_hello));

            tls_record_handshake early_client_hello_record(&early_client);
            early_client_hello_record << early_client_hello;
            binary_t early_client_hello_wire;
            ret = early_client_hello_record.write(from_client, early_client_hello_wire);
            _test_case.test(ret, function_name, "serialize ClientHello with a store-backed PSK and early_data offer");
            if (errorcode_t::success == ret) {
                // Capture a genuine 0-RTT record before the server's final
                // ServerHello, then deliver it only after the server declines
                // the otherwise eligible PSK.
                binary_t in_flight_early_data_wire;
                tls_record_application_data in_flight_early_data(&early_client, "pending-early-data");
                ret = in_flight_early_data.write(from_client, in_flight_early_data_wire);
                _test_case.test(ret, function_name, "write a genuine 0-RTT application-data record before ServerHello");
                if (errorcode_t::success != ret) {
                    return false;
                }

                tls_session early_server;
                prepare_resumption_session(early_server);
                early_server.get_tls_protection().get_secrets().assign(tls_secret_t::empty_hash, context.empty_hash);
                early_server.store_resumption_ticket(server_ticket);
                early_server.set_early_data_discard_limit(4096);

                tls_records early_client_hello_records;
                ret = early_client_hello_records.read(&early_server, from_client, early_client_hello_wire);
                _test_case.test(ret, function_name, "validate identity-zero binder against the restored server ticket");
                if (errorcode_t::success == ret) {
                    auto& early_server_protection = early_server.get_tls_protection();
                    auto& early_state = early_server.get_session_info(from_server).get_keyvalue();
                    _test_case.assert(1 == early_state.get(session_early_data_offered), function_name, "record the store-backed early_data offer");
                    _test_case.assert(4096 == early_state.get(session_early_data_limit), function_name,
                                      "recognize the matching identity-zero ticket's early-data allowance");
                    _test_case.assert(0 == early_state.get(session_early_data_accepted), function_name, "keep early data provisional until EncryptedExtensions");

                    auto early_server_hello = new tls_handshake_server_hello(&early_server);
                    ret = early_server_hello->set_cipher_suite(0x1301);
                    _test_case.test(ret, function_name, "select TLS_AES_128_GCM_SHA256 for the full handshake");
                    if (errorcode_t::success == ret) {
                        auto early_server_versions = new tls_extension_server_supported_versions(early_server_hello);
                        early_server_versions->set(tls1_3);
                        early_server_hello->get_extensions().add(early_server_versions);
                        auto early_server_key_share = new tls_extension_server_key_share(early_server_hello);
                        ret = early_server_key_share->add_keyshare();
                        _test_case.test(ret, function_name, "create the server DHE share for the non-PSK handshake");
                        if (errorcode_t::success == ret) {
                            early_server_hello->get_extensions().add(early_server_key_share);
                            binary_t early_server_hello_wire;
                            tls_record_handshake early_server_hello_record(&early_server);
                            early_server_hello_record << early_server_hello;
                            ret = early_server_hello_record.write(from_server, early_server_hello_wire);
                            _test_case.test(ret, function_name, "write a full-handshake ServerHello despite the valid PSK candidate");
                            if (errorcode_t::success == ret) {
                                _test_case.assert(0xffff == early_server.get_keyvalue().get(session_server_psk_selected_identity), function_name,
                                                  "clear the provisional identity when the valid ticket PSK is declined");
                                _test_case.assert(0 == early_server.get_keyvalue().get(session_server_psk_is_resumption), function_name,
                                                  "clear ticket provenance when ServerHello declines PSK resumption");
                                _test_case.assert(tls_flow_t::one_rtt == early_server_protection.get_flow(), function_name,
                                                  "leave zero_rtt after declining the store-backed PSK");
                                _test_case.assert(0 == early_state.get(session_early_data_accepted), function_name,
                                                  "never accept early data when the final ServerHello omits pre_shared_key");
                                _test_case.assert(early_server_protection.get_secrets().get(tls_secret_t::resumption_early).empty(), function_name,
                                                  "discard the store-backed PSK before the full-handshake key schedule");

                                // Once ServerHello has selected the full
                                // handshake, a delayed 0-RTT record must be
                                // trial-decrypted with handshake keys and
                                // discarded on authentication failure.
                                tls_records rejected_after_server_hello_records;
                                return_t rejected_after_server_hello_ret =
                                    rejected_after_server_hello_records.read(&early_server, from_client, in_flight_early_data_wire);
                                _test_case.test(rejected_after_server_hello_ret, function_name, "discard an in-flight 0-RTT record received after PSK decline");
                                _test_case.assert(1 == rejected_after_server_hello_records.size(), function_name, "consume the delayed rejected 0-RTT record");
                                if (rejected_after_server_hello_records.size()) {
                                    auto decoded = static_cast<tls_record_application_data*>(rejected_after_server_hello_records.getat(0));
                                    _test_case.assert(decoded->get_binary().empty(), function_name, "never expose rejected 0-RTT plaintext after ServerHello");
                                }
                                _test_case.assert(in_flight_early_data_wire.size() - 5 == early_state.get(session_early_data_discarded), function_name,
                                                  "account the rejected ciphertext against the independent discard budget");
                                _test_case.assert(0 == early_state.get(session_early_data_accepted), function_name,
                                                  "keep early data rejected after discarding the in-flight record");

                                tls_records early_server_hello_records;
                                ret = early_server_hello_records.read(&early_client, from_server, early_server_hello_wire);
                                _test_case.test(ret, function_name, "client processes the ServerHello that declines its store-backed ticket");
                                if (errorcode_t::success == ret) {
                                    _test_case.assert(tls_flow_t::one_rtt == early_client.get_tls_protection().get_flow(), function_name,
                                                      "client leaves zero_rtt when the server declines the valid ticket");
                                    _test_case.assert(early_client.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early).empty(), function_name,
                                                      "client discards the declined store-backed PSK");
                                }
                            }
                        }
                    }
                    // The record owns the ServerHello after operator<<.
                }
            }
        }
    }

    return true;
}

static void exercise_tls13_ticket_psk_zero_lifetime_discard_preserves_metadata(const char* function_name, tls13_server_client_ticket_psk_context& context) {
    // Scenario under test: zero-lifetime NewSessionTicket is discarded independently of other cached tickets.
    // Action: receive a zero-lifetime ticket with a different identity after usable tickets are cached.
    // Expected: discard only the zero-lifetime ticket and preserve the latest usable ticket metadata.
    auto& server = context.server;
    auto& client = context.client;
    auto& client_protection = client.get_tls_protection();
    return_t ret = errorcode_t::success;
    // A zero-lifetime ticket with a different identity is discarded, but
    // must not clear the compatibility metadata for the latest usable ticket.
    tls_handshake_new_session_ticket zero_lifetime_issued(&server);
    binary_t zero_lifetime_wire;
    ret = zero_lifetime_issued.write(from_server, zero_lifetime_wire);
    _test_case.test(ret, function_name, "issue a ticket that will be changed to zero lifetime for the discard-path test");
    if (errorcode_t::success == ret && zero_lifetime_wire.size() >= 8) {
        const binary_t zero_lifetime_value(4, 0);
        if (false == test_replace_wire_bytes(zero_lifetime_wire, 4, zero_lifetime_value)) {
            _test_case.assert(false, function_name, "rewrite the NewSessionTicket lifetime field through the binary_stream fixture helper");
            return;
        }

        const auto latest_ticket_before_discard = context.client_tickets.back();
        auto& client_ticket_kv = client.get_session_info(from_server).get_keyvalue();
        tls_handshake_new_session_ticket zero_lifetime_received(&client);
        size_t zero_lifetime_pos = 0;
        ret = zero_lifetime_received.read(from_server, zero_lifetime_wire.data(), zero_lifetime_wire.size(), zero_lifetime_pos);
        _test_case.test(ret, function_name, "discard a zero-lifetime ticket without disturbing other cached tickets");
        if (errorcode_t::success == ret) {
            _test_case.assert(2 == client.get_resumption_tickets().size(), function_name, "do not retain the zero-lifetime ticket or remove unrelated cached tickets");
            _test_case.assert(latest_ticket_before_discard.identity == client_protection.get_secrets().get(tls_secret_t::new_session_ticket), function_name,
                              "preserve the latest usable ticket identity when discarding an unrelated ticket");
            _test_case.assert(latest_ticket_before_discard.lifetime == client_ticket_kv.get(session_ticket_lifetime), function_name,
                              "preserve the latest usable ticket lifetime when discarding an unrelated ticket");
            _test_case.assert(latest_ticket_before_discard.age_add == client_ticket_kv.get(session_ticket_age_add), function_name,
                              "preserve the latest usable ticket age_add when discarding an unrelated ticket");
            _test_case.assert(latest_ticket_before_discard.timestamp == client_ticket_kv.get(session_ticket_timestamp), function_name,
                              "preserve the latest usable ticket timestamp when discarding an unrelated ticket");
        }
    } else if (errorcode_t::success == ret) {
        _test_case.assert(false, function_name, "serialize a complete ticket before testing zero-lifetime discard");
    }
}

static void test_tls13_ticket_psk_issue_and_agreement() {
    // Scenario under test: the TLS 1.3 server issues multiple tickets after the main handshake.
    // Action: deliver both NewSessionTicket messages to the client and compare independently derived ticket PSKs.
    // Expected: preserve matching ticket metadata and leave both endpoints' active early secrets unchanged.
    _test_case.begin("TLS 1.3 NewSessionTicket issuance preserves per-ticket PSK agreement");
    tls13_server_client_ticket_psk_context context;
    prepare_tls13_server_client_ticket_psk_context(__FUNCTION__, context);
}

static void test_tls13_ticket_psk_first_identity_resumption() {
    // Scenario under test: a fresh TLS 1.3 connection resumes with the first cached ticket identity.
    // Action: restore ticket records into new client/server sessions and validate the ClientHello binder.
    // Expected: select identity zero, retain the ticket's original suite metadata, and derive its early secret.
    _test_case.begin("TLS 1.3 fresh connection resumes with the first ticket identity");
    tls13_server_client_ticket_psk_context context;
    if (false == prepare_tls13_server_client_ticket_psk_context(__FUNCTION__, context)) {
        return;
    }
    exercise_tls13_ticket_psk_first_identity_resumption(__FUNCTION__, context);
}

static void test_tls13_ticket_psk_second_identity_early_data_rejection_case() {
    // Scenario under test: a fresh TLS 1.3 connection selects the second offered ticket while early_data is present.
    // Action: restore only identity one on the server, validate the binder, and deliver a rejected 0-RTT record.
    // Expected: select identity one, reject early data, and account for discarded ciphertext without application delivery.
    _test_case.begin("TLS 1.3 second ticket identity rejects early data");
    tls13_server_client_ticket_psk_context context;
    if (false == prepare_tls13_server_client_ticket_psk_context(__FUNCTION__, context)) {
        return;
    }
    exercise_tls13_ticket_psk_second_identity_early_data_rejection(__FUNCTION__, context);
}

static void test_tls13_ticket_psk_store_backed_early_data_decline_case() {
    // Scenario under test: the server has a valid store-backed early-data ticket candidate but declines PSK in ServerHello.
    // Action: validate the binder, send a full-handshake ServerHello, then deliver the already-written 0-RTT record.
    // Expected: clear provisional PSK state and discard delayed early data without exposing plaintext.
    _test_case.begin("TLS 1.3 store-backed early data is discarded after PSK decline");
    tls13_server_client_ticket_psk_context context;
    if (false == prepare_tls13_server_client_ticket_psk_context(__FUNCTION__, context)) {
        return;
    }
    exercise_tls13_ticket_psk_store_backed_early_data_decline(__FUNCTION__, context);
}

static void test_tls13_ticket_psk_zero_lifetime_discard_case() {
    // Scenario under test: a NewSessionTicket with zero lifetime arrives after usable tickets are cached.
    // Action: issue and receive the zero-lifetime ticket using a fresh issuing/client fixture.
    // Expected: discard only that ticket and preserve the latest usable ticket's compatibility metadata.
    _test_case.begin("TLS 1.3 zero-lifetime ticket discard preserves usable ticket metadata");
    tls13_server_client_ticket_psk_context context;
    if (false == prepare_tls13_server_client_ticket_psk_context(__FUNCTION__, context)) {
        return;
    }
    exercise_tls13_ticket_psk_zero_lifetime_discard_preserves_metadata(__FUNCTION__, context);
}

static void test_tls13_ticket_nonce_resumption_psk() {
    // Scenario under test: TLS 1.3 ticket nonce resumption PSK derivation.
    // Action: derive ticket PSK using first ticket nonce.
    // Expected: match the RFC 8446 HKDF-Expand-Label ticket PSK known-answer value.
    _test_case.begin("TLS 1.3 ticket nonce resumption PSK derivation");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    protection.get_secrets().assign(tls_secret_t::res_master, binary_t(32, 0x11));

    const binary_t nonce1 = {0x00, 0x01};
    const binary_t nonce2 = {0x00, 0x02};

    binary_t psk1;
    return_t ret = protection.calc_resumption_ticket_psk(nonce1, psk1);
    _test_case.test(ret, __FUNCTION__, "derive ticket PSK using first ticket nonce");
    const binary_t expected_psk1 = base16_decode_rfc("621010f65bfa3fbdf588e7062df98031447a0a60a412282936b041a085819f32");
    _test_case.assert(expected_psk1 == psk1, __FUNCTION__, "match the RFC 8446 HKDF-Expand-Label ticket PSK known-answer value");

    binary_t derived_early_secret;
    ret = protection.calc_resumption_early_secret(psk1, derived_early_secret);
    _test_case.test(ret, __FUNCTION__, "extract the early secret from the derived ticket PSK");
    ret = protection.calc_resumption_psk(nonce1);
    _test_case.test(ret, __FUNCTION__, "store the early secret derived from the ticket PSK");
    const binary_t stored_early_secret = protection.get_secrets().get(tls_secret_t::resumption_early);
    _test_case.assert(derived_early_secret == stored_early_secret, __FUNCTION__, "store the HKDF-Extract result for the ticket PSK");

    // RFC 8448 Section 4 supplies the PSK as the HKDF-Extract IKM.
    // Its early-secret vector is independent of the synthetic resumption_master_secret above.
    const binary_t rfc8448_psk = base16_decode_rfc("4ecd0eb6ec3b4d87f5d6028f922ca4c5851a277fd41311c9e62d2c9492e1c4f3");
    binary_t rfc8448_early_secret;
    ret = protection.calc_resumption_early_secret(rfc8448_psk, rfc8448_early_secret);
    _test_case.test(ret, __FUNCTION__, "derive the RFC 8448 resumed-handshake early secret");
    const binary_t expected_early_secret = base16_decode_rfc("9b2188e9b2fc6d64d71dc329900e20bb41915000f678aa839cbb797cb7d8332c");
    _test_case.assert(expected_early_secret == rfc8448_early_secret, __FUNCTION__, "match the RFC 8448 resumed-handshake early-secret value");

    binary_t repeated_psk1;
    ret = protection.calc_resumption_ticket_psk(nonce1, repeated_psk1);
    _test_case.test(ret, __FUNCTION__, "derive the same ticket PSK deterministically");
    _test_case.assert(psk1 == repeated_psk1, __FUNCTION__, "same resumption master secret and nonce produce the same PSK");

    binary_t psk2;
    ret = protection.calc_resumption_ticket_psk(nonce2, psk2);
    _test_case.test(ret, __FUNCTION__, "derive ticket PSK using a different ticket nonce");
    _test_case.assert(psk1 != psk2, __FUNCTION__, "different ticket nonces produce different PSKs");

    protection.set_cipher_suite(0x1302);
    protection.get_secrets().assign(tls_secret_t::res_master, binary_t(48, 0x11));
    session.get_keyvalue().set(session_client_psk_modes_present, 1);
    session.get_keyvalue().set(session_client_psk_modes, 0x02);
    session.update_session_status(session_status_server_finished);
    binary_t psk_sha384;
    ret = protection.calc_resumption_ticket_psk(nonce1, psk_sha384);
    _test_case.test(ret, __FUNCTION__, "derive ticket PSK using SHA-384 cipher suite hash");
    const binary_t expected_psk_sha384 = base16_decode_rfc("49353858f953d0420cee0ab73989f5032a86d7c7def71877801780a56f814aecf6b85454d10221cbe7e73fdee48ba79a");
    _test_case.assert(48 == psk_sha384.size(), __FUNCTION__, "SHA-384 ticket PSK has a 48-byte digest");
    _test_case.assert(expected_psk_sha384 == psk_sha384, __FUNCTION__, "match the SHA-384 HKDF-Expand-Label ticket PSK known-answer value");

    // Exercise the SHA-384 hash through the complete NewSessionTicket
    // issuance and receipt path, not only through the derivation helper.
    tls_handshake_new_session_ticket issued_sha384(&session);
    binary_t sha384_wire;
    ret = issued_sha384.write(from_server, sha384_wire);
    _test_case.test(ret, __FUNCTION__, "issue a NewSessionTicket under TLS_AES_256_GCM_SHA384");
    if (errorcode_t::success == ret) {
        tls_session sha384_client;
        sha384_client.set_type(session_type_t::tls);
        auto& sha384_client_protection = sha384_client.get_tls_protection();
        sha384_client_protection.set_tls_version(tls1_3);
        sha384_client_protection.set_cipher_suite(0x1302);
        sha384_client_protection.get_secrets().assign(tls_secret_t::res_master, binary_t(48, 0x11));
        return_t sha384_finished_ret = sha384_client.update_session_status(session_status_server_finished);
        _test_case.test(sha384_finished_ret, __FUNCTION__, "model authenticated server Finished before receiving the SHA-384 NewSessionTicket");
        sha384_finished_ret = sha384_client.update_session_status(session_status_client_finished);
        _test_case.test(sha384_finished_ret, __FUNCTION__, "model completed client Finished before receiving the SHA-384 NewSessionTicket");

        tls_handshake_new_session_ticket received_sha384(&sha384_client);
        size_t sha384_pos = 0;
        ret = received_sha384.read(from_server, sha384_wire.data(), sha384_wire.size(), sha384_pos);
        _test_case.test(ret, __FUNCTION__, "receive and derive the SHA-384 ticket PSK");
        if (errorcode_t::success == ret) {
            auto sha384_server_tickets = session.get_resumption_tickets();
            _test_case.assert(1 == sha384_server_tickets.size(), __FUNCTION__, "retain the issued SHA-384 ticket on the server");
            if (1 == sha384_server_tickets.size()) {
                tls13_resumption_ticket server_ticket;
                tls13_resumption_ticket client_ticket;
                bool server_found = session.find_resumption_ticket(sha384_server_tickets.front().identity, server_ticket);
                bool client_found = sha384_client.find_resumption_ticket(server_ticket.identity, client_ticket);
                _test_case.assert(server_found && client_found, __FUNCTION__, "retain the SHA-384 ticket on both endpoints");
                if (server_found && client_found) {
                    _test_case.assert(0x1302 == server_ticket.cipher_suite && 0x1302 == client_ticket.cipher_suite, __FUNCTION__,
                                      "retain the original SHA-384 cipher suite with the ticket");
                    _test_case.assert(48 == server_ticket.psk.size() && 48 == client_ticket.psk.size(), __FUNCTION__, "retain a 48-byte SHA-384 PSK on both endpoints");
                    _test_case.assert(server_ticket.nonce == client_ticket.nonce, __FUNCTION__, "retain the same SHA-384 ticket nonce");
                    _test_case.assert(server_ticket.psk == client_ticket.psk, __FUNCTION__, "derive the same SHA-384 PSK on server and client");
                }
            }
        }
    }
}

void testcase_gpt_psk_ticket() {
    // Each ticket behavior gets a fresh issuing fixture and independent testcase result.
    test_tls13_ticket_psk_issue_and_agreement();
    test_tls13_ticket_psk_first_identity_resumption();
    test_tls13_ticket_psk_second_identity_early_data_rejection_case();
    test_tls13_ticket_psk_store_backed_early_data_decline_case();
    test_tls13_ticket_psk_zero_lifetime_discard_case();
    // Finish with the nonce-to-PSK known-answer and SHA-384 derivation checks.
    test_tls13_ticket_nonce_resumption_psk();
}
