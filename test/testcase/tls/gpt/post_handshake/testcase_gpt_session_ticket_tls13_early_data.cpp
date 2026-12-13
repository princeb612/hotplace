/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_session_ticket_tls13_early_data.cpp
 * @author GPT
 * @desc   TLS 1.3 NewSessionTicket early-data allowance issuance, caching, and resumption.
 */

#include <algorithm>
#include <chrono>
#include <memory>
#include <vector>

#include "testcase_gpt_common.hpp"

static void test_tls13_new_session_ticket_early_data_issue_and_cache(const char* function_name, tls_session& server, tls_session& client, binary_t& expected_alpn) {
    // Scenario under test: per-ticket early-data allowance is issued and cached.
    // Action: issue tickets with distinct allowances and parse each at the client.
    // Expected: wire encoding and both ticket caches preserve each identity's allowance.
    server.set_type(session_type_t::tls);
    auto& server_protection = server.get_tls_protection();
    server_protection.set_tls_version(tls1_3);
    server_protection.set_cipher_suite(0x1301);
    server_protection.get_secrets().assign(tls_secret_t::res_master, binary_t(32, 0x11));
    expected_alpn = binary_t{0x02, 'h', '2'};
    server_protection.get_secrets().assign(tls_secret_t::alpn, expected_alpn);
    server.get_keyvalue().set(session_client_psk_modes_present, 1);
    server.get_keyvalue().set(session_client_psk_modes, 0x02);
    server.update_session_status(session_status_server_finished);

    client.set_type(session_type_t::tls);
    auto& client_protection = client.get_tls_protection();
    client_protection.set_tls_version(tls1_3);
    client_protection.set_cipher_suite(0x1301);
    client_protection.get_secrets().assign(tls_secret_t::res_master, binary_t(32, 0x11));
    client_protection.get_secrets().assign(tls_secret_t::alpn, expected_alpn);
    return_t finished_ret = client.update_session_status(session_status_server_finished);
    _test_case.test(finished_ret, function_name, "model authenticated server Finished before receiving NewSessionTicket");
    if (errorcode_t::success == finished_ret) {
        finished_ret = client.update_session_status(session_status_client_finished);
        _test_case.test(finished_ret, function_name, "model client Finished before caching post-handshake NewSessionTicket");
    }

    const uint32 expected_limits[] = {0, 4096, 8192};
    for (size_t i = 0; i < (sizeof(expected_limits) / sizeof(expected_limits[0])); ++i) {
        tls_handshake_new_session_ticket issued(&server);
        auto early_data = new tls_extension_early_data(&issued);
        early_data->set_max_early_data_size(expected_limits[i]);
        issued.get_extensions().add(early_data);

        binary_t wire;
        return_t ret = issued.write(from_server, wire);
        _test_case.test(ret, function_name, "serialize a NewSessionTicket with its configured early-data allowance");
        if (errorcode_t::success != ret) {
            continue;
        }

        _test_case.assert(wire.size() >= 8, function_name, "emit a complete NewSessionTicket with its extension vector");
        if (wire.size() >= 8) {
            const size_t extension_offset = wire.size() - 8;
            _test_case.assert((0x00 == wire[extension_offset]) && (0x2a == wire[extension_offset + 1]), function_name,
                              "encode early_data as the NewSessionTicket extension type");
            _test_case.assert((0x00 == wire[extension_offset + 2]) && (0x04 == wire[extension_offset + 3]), function_name,
                              "encode max_early_data_size as exactly four bytes");
            uint32 wire_limit = (static_cast<uint32>(wire[extension_offset + 4]) << 24) | (static_cast<uint32>(wire[extension_offset + 5]) << 16) |
                                (static_cast<uint32>(wire[extension_offset + 6]) << 8) | static_cast<uint32>(wire[extension_offset + 7]);
            _test_case.assert(expected_limits[i] == wire_limit, function_name, "encode the configured allowance in network byte order");
        }

        tls_handshake_new_session_ticket received(&client);
        size_t pos = 0;
        ret = received.read(from_server, wire.data(), wire.size(), pos);
        _test_case.test(ret, function_name, "parse the server-issued NewSessionTicket at the client");
        _test_case.assert(wire.size() == pos, function_name, "consume the complete ticket and its extension vector");

        auto server_tickets = server.get_resumption_tickets();
        _test_case.assert((i + 1) == server_tickets.size(), function_name, "retain each issued ticket independently on the server");
        if ((i + 1) == server_tickets.size()) {
            const auto& issued_ticket = server_tickets.back();
            _test_case.assert(expected_limits[i] == issued_ticket.max_early_data_size, function_name,
                              "store the advertised allowance in the matching server-side ticket");
            tls13_resumption_ticket cached_ticket;
            bool found = client.find_resumption_ticket(issued_ticket.identity, cached_ticket);
            _test_case.assert(found, function_name, "cache the server-issued ticket by its identity at the client");
            if (found) {
                _test_case.assert(expected_limits[i] == cached_ticket.max_early_data_size, function_name,
                                  "retain the advertised allowance in the matching client-side ticket");
                _test_case.assert(issued_ticket.psk == cached_ticket.psk, function_name, "derive the same ticket PSK at the server and client");
            }
        }
    }

    auto server_tickets = server.get_resumption_tickets();
    auto client_tickets = client.get_resumption_tickets();
    _test_case.assert(3 == server_tickets.size(), function_name, "issue all three tickets with independent allowance values");
    _test_case.assert(3 == client_tickets.size(), function_name, "cache all three issued tickets at the client");
    _test_case.assert(8192 == server.get_session_info(from_server).get_keyvalue().get(session_ticket_max_early_data_size), function_name,
                      "publish the most recently issued ticket's allowance in the legacy metadata view");
}

static void test_tls13_new_session_ticket_early_data_resumption(const char* function_name, tls_session& server, tls_session& client, const binary_t& expected_alpn) {
    // Scenario under test: a cached ticket's early-data allowance and wrapped ticket age are enforced during 0-RTT resumption.
    // Action: resume with the 4096-byte ticket using a ticket_age_add near UINT32_MAX, then process ClientHello through 0-RTT.
    // Expected: the server decodes the obfuscated age modulo 2^32, accepts early data, and rejects the first excess byte.
    auto server_tickets = server.get_resumption_tickets();
    auto client_tickets = client.get_resumption_tickets();
    // Resume with the server-issued 4096-byte ticket and carry its allowance
    // through ClientHello, server PSK selection, EncryptedExtensions, and 0-RTT.
    if ((server_tickets.size() < 2) || (client_tickets.size() < 2)) {
        _test_case.assert(false, function_name, "retain the 4096-byte ticket for the resumed early-data exchange");
        return;
    }

    openssl_digest digest;
    binary_t empty;
    binary_t empty_hash;
    return_t resumed_ret = digest.digest("sha256", empty, empty_hash);
    _test_case.test(resumed_ret, function_name, "prepare the fresh-connection empty transcript hash");
    if (errorcode_t::success != resumed_ret) {
        return;
    }

    tls_session resumed_client;
    resumed_client.set_type(session_type_t::tls);
    auto& resumed_client_protection = resumed_client.get_tls_protection();
    resumed_client_protection.set_tls_version(tls1_3);
    resumed_client_protection.set_cipher_suite(0x1301);
    resumed_client.get_keyvalue().set(session_tls_version, tls1_3);
    // Force the obfuscated age addition to wrap on the wire. Both peers use
    // the same issuance timestamp so the server's early-data age-delta check
    // validates the decoded modulo-2^32 value rather than fixture skew.
    constexpr uint32 wrapping_ticket_age_add = 0xfffffff0;
    uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    uint64 shared_ticket_timestamp_ms = now_ms - 1000;
    tls13_resumption_ticket resumed_client_ticket = client_tickets[1];
    tls13_resumption_ticket resumed_server_ticket = server_tickets[1];
    resumed_client_ticket.age_add = wrapping_ticket_age_add;
    resumed_server_ticket.age_add = wrapping_ticket_age_add;
    resumed_client_ticket.timestamp = shared_ticket_timestamp_ms;
    resumed_server_ticket.timestamp = shared_ticket_timestamp_ms;
    resumed_client.store_resumption_ticket(resumed_client_ticket);
    resumed_client_protection.get_secrets().assign(tls_secret_t::empty_hash, empty_hash);

    auto resumed_hello = new tls_handshake_client_hello(&resumed_client);
    resumed_hello->add_ciphersuite(0x1301);
    auto resumed_versions = new tls_extension_client_supported_versions(resumed_hello);
    resumed_versions->add(tls1_3);
    resumed_hello->get_extensions().add(resumed_versions);
    // The ticket was issued under h2. A resumed ClientHello must offer that
    // ALPN protocol before the ticket can remain eligible for early data.
    auto resumed_alpn = new tls_extension_alpn(resumed_hello);
    resumed_alpn->set_protocols(expected_alpn);
    resumed_hello->get_extensions().add(resumed_alpn);
    auto resumed_modes = new tls_extension_psk_key_exchange_modes(resumed_hello);
    resumed_modes->add(0);  // psk_ke; early data uses the ticket PSK.
    resumed_hello->get_extensions().add(resumed_modes);
    resumed_hello->get_extensions().add(new tls_extension_early_data(resumed_hello));
    resumed_hello->get_extensions().add(new tls_extension_client_psk(resumed_hello));

    tls_record_handshake resumed_hello_record(&resumed_client);
    resumed_hello_record << resumed_hello;
    binary_t resumed_hello_wire;
    resumed_ret = resumed_hello_record.write(from_client, resumed_hello_wire);
    _test_case.test(resumed_ret, function_name, "offer the server-issued ticket and its cached early-data allowance");
    if (errorcode_t::success != resumed_ret) {
        return;
    }
    auto& resumed_client_early_state = resumed_client.get_session_info(from_server).get_keyvalue();
    _test_case.assert(tls_flow_t::zero_rtt == resumed_client_protection.get_flow(), function_name, "enter zero-RTT flow for the resumed early-data offer");
    _test_case.assert(1 == resumed_client_early_state.get(session_early_data_offered), function_name, "offer early data with the cached ticket");
    _test_case.assert(4096 == resumed_client_early_state.get(session_early_data_limit), function_name,
                      "restore the exact 4096-byte allowance from the received NewSessionTicket");

    tls_session resumed_server;
    resumed_server.set_type(session_type_t::tls);
    auto& resumed_server_protection = resumed_server.get_tls_protection();
    resumed_server_protection.set_tls_version(tls1_3);
    resumed_server_protection.set_cipher_suite(0x1301);
    resumed_server.get_keyvalue().set(session_tls_version, tls1_3);
    resumed_server_protection.get_secrets().assign(tls_secret_t::empty_hash, empty_hash);
    resumed_server.set_early_data_discard_limit(4096);
    resumed_server.store_resumption_ticket(resumed_server_ticket);

    tls_records resumed_server_records;
    // The ticket is bound to h2. Configure the server's ALPN policy before
    // parsing ClientHello so negotiate_alpn() schedules the selected protocol
    // before the PSK extension evaluates early-data ticket eligibility.
    auto tlsadvisor = tls_advisor::get_instance();
    tlsadvisor->enable_alpn("h2");
    resumed_ret = resumed_server_records.read(&resumed_server, from_client, resumed_hello_wire);
    tlsadvisor->enable_alpn(nullptr);
    _test_case.test(resumed_ret, function_name, "validate the resumed ClientHello binder against the server-issued ticket");
    if (errorcode_t::success != resumed_ret) {
        return;
    }
    auto& resumed_server_early_state = resumed_server.get_session_info(from_server).get_keyvalue();
    _test_case.assert(0 == resumed_server.get_keyvalue().get(session_server_psk_selected_identity), function_name,
                      "select the sole server-issued ticket at ClientHello identity zero");
    _test_case.assert(4096 == resumed_server_early_state.get(session_early_data_limit), function_name, "restore the same per-ticket allowance on the server");
    _test_case.assert(resumed_server_ticket.identity == resumed_server.get_early_data_ticket().identity, function_name,
                      "retain the selected server-issued ticket as the eligible early-data ticket");
    _test_case.assert(wrapping_ticket_age_add == resumed_server.get_early_data_ticket().age_add, function_name,
                      "retain the wrapped ticket_age_add used to decode the ClientHello age");

    tls_handshake_encrypted_extensions resumed_encrypted_extensions(&resumed_server);
    // The ALPN selected while parsing ClientHello is already scheduled for
    // EncryptedExtensions; do not synthesize a second, independent selection.
    resumed_encrypted_extensions.get_extensions().add(new tls_extension_early_data(&resumed_encrypted_extensions));
    binary_t resumed_encrypted_extensions_wire;
    resumed_ret = resumed_encrypted_extensions.write(from_server, resumed_encrypted_extensions_wire);
    _test_case.test(resumed_ret, function_name, "accept early data for the selected identity-zero ticket");
    if (errorcode_t::success != resumed_ret) {
        return;
    }
    _test_case.assert(1 == resumed_server_early_state.get(session_early_data_accepted), function_name, "record the server's EncryptedExtensions early-data acceptance");

    tls_record_application_data resumed_early_data(&resumed_client);
    resumed_early_data.set_binary(binary_t(4096, 0x5a));
    binary_t resumed_early_data_wire;
    resumed_ret = resumed_early_data.write(from_client, resumed_early_data_wire);
    _test_case.test(resumed_ret, function_name, "send exactly the advertised 4096-byte early-data allowance");
    _test_case.assert(false == resumed_early_data_wire.empty(), function_name, "emit the accepted 0-RTT application-data record");
    _test_case.assert(4096 == resumed_client_early_state.get(session_early_data_sent), function_name, "account for the complete advertised allowance on the client");

    tls_records resumed_early_data_records;
    resumed_ret = resumed_early_data_records.read(&resumed_server, from_client, resumed_early_data_wire);
    _test_case.test(resumed_ret, function_name, "authenticate and accept the server-issued ticket's 0-RTT record");
    _test_case.assert(1 == resumed_early_data_records.size(), function_name, "deliver the accepted resumed 0-RTT record");
    _test_case.assert(4096 == resumed_server_early_state.get(session_early_data_received), function_name,
                      "account for exactly the advertised plaintext allowance on the server");
    if (1 == resumed_early_data_records.size()) {
        auto decoded_early_data = static_cast<tls_record_application_data*>(resumed_early_data_records.getat(0));
        _test_case.assert(binary_t(4096, 0x5a) == decoded_early_data->get_binary(), function_name, "deliver the exact plaintext protected by the server-issued ticket");
    }

    tls_record_application_data resumed_overflow(&resumed_client);
    resumed_overflow.set_binary(binary_t{0x01});
    binary_t resumed_overflow_wire;
    resumed_ret = resumed_overflow.write(from_client, resumed_overflow_wire);
    _test_case.assert(errorcode_t::overflow == resumed_ret, function_name, "reject the first client early-data byte beyond the ticket's advertised allowance");
    _test_case.assert(resumed_overflow_wire.empty(), function_name, "emit no record beyond the advertised early-data allowance");
}

static void test_tls13_new_session_ticket_early_data_allowance() {
    // Scenario under test: server-issued NewSessionTicket preserves its per-ticket early-data allowance.
    // Action: issue multiple tickets and resume with one ticket's cached allowance.
    // Expected: wire encoding, ticket caches, PSK selection, and 0-RTT accounting retain the same value.
    _test_case.begin("TLS 1.3 NewSessionTicket carries its per-ticket early-data allowance");

    tls_session server;
    tls_session client;
    binary_t expected_alpn;
    test_tls13_new_session_ticket_early_data_issue_and_cache(__FUNCTION__, server, client, expected_alpn);
    test_tls13_new_session_ticket_early_data_resumption(__FUNCTION__, server, client, expected_alpn);
}

void testcase_gpt_session_ticket_tls13_early_data() { test_tls13_new_session_ticket_early_data_allowance(); }
