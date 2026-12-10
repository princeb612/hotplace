/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_hrr_suite_hash.cpp
 * @author GPT
 * @desc   TLS 1.3 HRR PSK hash compatibility and ClientHello2 ticket suppression tests.
 */

#include <algorithm>
#include <chrono>
#include <utility>

#include "testcase_gpt_common.hpp"

static bool clienthello2_has_extension(const binary_t& wire, uint16 target) {
    if ((wire.size() < 9 + 2 + 32 + 1) || (0x16 != wire[0]) || (0x01 != wire[5])) {
        return false;
    }
    size_t pos = 9 + 2 + 32;
    uint8 session_id_length = wire[pos++];
    if (session_id_length > wire.size() - pos) return false;
    pos += session_id_length;
    if (wire.size() - pos < 2) return false;
    uint16 cipher_suites_length = test_read_u16(wire, pos);
    pos += 2;
    if (cipher_suites_length > wire.size() - pos) return false;
    pos += cipher_suites_length;
    if (pos >= wire.size()) return false;
    uint8 compression_length = wire[pos++];
    if (compression_length > wire.size() - pos) return false;
    pos += compression_length;
    if (wire.size() - pos < 2) return false;
    uint16 extensions_length = test_read_u16(wire, pos);
    pos += 2;
    if (extensions_length != wire.size() - pos) return false;
    size_t end = pos + extensions_length;
    while (pos + 4 <= end) {
        uint16 type = test_read_u16(wire, pos);
        uint16 length = test_read_u16(wire, pos + 2);
        pos += 4;
        if (length > end - pos) return false;
        if (type == target) return true;
        pos += length;
    }
    return false;
}

static void test_tls13_hrr_rejects_incompatible_server_ticket_hash(const char* function_name) {
    // Scenario under test: TLS 1.3 HRR declines server-side PSK tickets whose hash differs from the HRR cipher suite.
    // Action: parse a SHA-384 ticket under SHA-256 HRR, exercise the legacy singleton path, and retire an expired unoffered ticket.
    // Expected: never select the incompatible PSK and clear expired or hash-incompatible legacy ticket state.
    tls_session server;
    server.set_type(session_type_t::tls);
    auto& protection = server.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);  // HRR selected TLS_AES_128_GCM_SHA256
    protection.set_flow(tls_flow_t::hello_retry_request);

    tls13_resumption_ticket sha384_ticket;
    sha384_ticket.identity = binary_t{0xa1, 0xb2, 0xc3};
    sha384_ticket.psk = binary_t(48, 0x5a);
    sha384_ticket.version = static_cast<uint16>(tls1_3);
    sha384_ticket.cipher_suite = 0x1302;  // ticket was established with SHA-384
    sha384_ticket.lifetime = 3600;
    sha384_ticket.age_add = 0x10203040;
    sha384_ticket.timestamp =
        static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count()) - 25;
    server.store_resumption_ticket(sha384_ticket);

    tls_handshake_client_hello hello(&server);
    tls_extension_client_psk psk(&hello);

    // A structurally valid OfferedPsks with one SHA-384-sized binder. The
    // binder need not be verified: HRR's SHA-256 suite must reject the ticket
    // before it can become the selected identity.
    binary_stream wire_stream;
    wire_stream
        .append(binary_t{0x00, 0x29,                                            // pre_shared_key extension
                         0x00, 0x3e,                                            // extension body length: 62
                         0x00, 0x09,                                            // identities vector length
                         0x00, 0x03, 0xa1, 0xb2, 0xc3, 0x00, 0x00, 0x00, 0x19,  // obfuscated_ticket_age
                         0x00, 0x31,                                            // binders vector length: 49
                         0x30})                                                 // binder length: 48
        .append_n(48, 0x00);
    binary_t wire = wire_stream.get();

    size_t pos = 0;
    return_t ret = psk.read(from_client, wire.data(), wire.size(), pos);
    _test_case.test(ret, function_name, "parse a structurally valid SHA-384 PSK offer during a SHA-256 HRR");
    _test_case.assert(wire.size() == pos, function_name, "consume the complete pre_shared_key extension");
    _test_case.assert(0xffff == server.get_keyvalue().get(session_server_psk_selected_identity), function_name,
                      "do not select a SHA-384 ticket after HRR fixed the handshake hash to SHA-256");
    _test_case.assert(0x1301 == protection.get_cipher_suite(), function_name, "preserve the cipher suite selected by HelloRetryRequest");

    // Exercise the compatibility path used by callers that still populate
    // the legacy singleton ticket fields. Its SHA-384-sized PSK must also be
    // declined when HRR has fixed the handshake hash to SHA-256.
    tls_session legacy_server;
    legacy_server.set_type(session_type_t::tls);
    auto& legacy_protection = legacy_server.get_tls_protection();
    legacy_protection.set_tls_version(tls1_3);
    legacy_protection.set_cipher_suite(0x1301);
    legacy_protection.set_flow(tls_flow_t::hello_retry_request);
    auto& legacy_secrets = legacy_protection.get_secrets();
    legacy_secrets.assign(tls_secret_t::new_session_ticket, sha384_ticket.identity);
    legacy_secrets.assign(tls_secret_t::resumption_early, sha384_ticket.psk);
    auto& legacy_ticket_kv = legacy_server.get_session_info(from_server).get_keyvalue();
    legacy_ticket_kv.set(session_ticket_lifetime, sha384_ticket.lifetime);
    legacy_ticket_kv.set(session_ticket_age_add, sha384_ticket.age_add);
    legacy_ticket_kv.set(session_ticket_timestamp, sha384_ticket.timestamp);

    tls_handshake_client_hello legacy_hello(&legacy_server);
    tls_extension_client_psk legacy_psk(&legacy_hello);
    pos = 0;
    ret = legacy_psk.read(from_client, wire.data(), wire.size(), pos);
    _test_case.test(ret, function_name, "decline a legacy SHA-384 singleton PSK after SHA-256 HRR");
    _test_case.assert(0xffff == legacy_server.get_keyvalue().get(session_server_psk_selected_identity), function_name,
                      "do not select a legacy singleton PSK with an incompatible HRR hash");
    _test_case.assert(0x1301 == legacy_protection.get_cipher_suite(), function_name, "preserve the HRR cipher suite when declining a legacy singleton PSK");
    _test_case.assert(tls_flow_t::hello_retry_request == legacy_protection.get_flow(), function_name,
                      "retain the HRR transcript flow when declining a legacy singleton PSK");
    _test_case.assert(legacy_secrets.get(tls_secret_t::new_session_ticket).empty(), function_name, "retire the hash-incompatible legacy singleton ticket identity");
    _test_case.assert(legacy_secrets.get(tls_secret_t::resumption_early).empty(), function_name, "clear the rejected legacy singleton PSK");
    _test_case.assert(0 == legacy_ticket_kv.get(session_ticket_lifetime), function_name, "clear the rejected legacy singleton ticket lifetime");
    _test_case.assert(0 == legacy_ticket_kv.get(session_ticket_age_add), function_name, "clear the rejected legacy singleton ticket age_add");
    _test_case.assert(0 == legacy_ticket_kv.get(session_ticket_timestamp), function_name, "clear the rejected legacy singleton ticket timestamp");

    // Expiration of the legacy singleton must not depend on whether its
    // identity appears in the current ClientHello. Offer an unrelated
    // identity and verify the expired singleton is retired after validation.
    {
        tls_session expired_legacy_server;
        expired_legacy_server.set_type(session_type_t::tls);
        auto& expired_legacy_protection = expired_legacy_server.get_tls_protection();
        expired_legacy_protection.set_tls_version(tls1_3);
        expired_legacy_protection.set_cipher_suite(0x1301);
        auto& expired_legacy_secrets = expired_legacy_protection.get_secrets();
        const binary_t expired_legacy_identity{0xde, 0xad, 0xbe};
        expired_legacy_secrets.assign(tls_secret_t::new_session_ticket, expired_legacy_identity);
        expired_legacy_secrets.assign(tls_secret_t::resumption_early, binary_t(32, 0x44));
        auto& expired_legacy_kv = expired_legacy_server.get_session_info(from_server).get_keyvalue();
        expired_legacy_kv.set(session_ticket_lifetime, 1);
        expired_legacy_kv.set(session_ticket_age_add, 0x55667788);
        const uint64 expired_now_ms =
            static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
        expired_legacy_kv.set(session_ticket_timestamp, expired_now_ms - 2000);

        tls_handshake_client_hello unrelated_hello(&expired_legacy_server);
        tls_extension_client_psk unrelated_psk(&unrelated_hello);
        pos = 0;
        ret = unrelated_psk.read(from_client, wire.data(), wire.size(), pos);
        _test_case.test(ret, function_name, "parse an unrelated PSK identity while an expired legacy singleton ticket is cached");
        if (errorcode_t::success == ret) {
            unrelated_psk.retire_expired_tickets();
        }
        _test_case.assert(expired_legacy_secrets.get(tls_secret_t::new_session_ticket).empty(), function_name,
                          "retire an expired legacy singleton even when ClientHello offers a different identity");
        _test_case.assert(expired_legacy_secrets.get(tls_secret_t::resumption_early).empty(), function_name,
                          "clear the PSK associated with an expired unoffered legacy ticket");
        _test_case.assert(0 == expired_legacy_kv.get(session_ticket_lifetime), function_name, "clear the expired unoffered legacy ticket lifetime");
        _test_case.assert(0 == expired_legacy_kv.get(session_ticket_age_add), function_name, "clear the expired unoffered legacy ticket age_add");
        _test_case.assert(0 == expired_legacy_kv.get(session_ticket_timestamp), function_name, "clear the expired unoffered legacy ticket timestamp");
    }
}

static void test_tls13_hrr_client_suppresses_incompatible_ticket_hash(const char* function_name) {
    // Scenario under test: TLS 1.3 client suppresses a cached PSK whose hash differs from the HRR-selected suite.
    // Action: serialize ClientHello2 after SHA-384 HRR with only a SHA-256 ticket, then complete the PSK-free handshake.
    // Expected: omit pre_shared_key and early_data, preserve HRR flow, and derive matching zero-PSK SHA-384 handshake secrets.
    return_t ret = errorcode_t::success;
    // Client-side integration: a SHA-256 cached ticket cannot be offered
    // after HRR selects the SHA-384 suite, even though ClientHello1 offered
    // both hashes. ClientHello2 must omit PSK and early_data, but retain its
    // HRR transcript flow and the original psk_key_exchange_modes.
    tls_session incompatible_client;
    incompatible_client.set_type(session_type_t::tls);
    auto& incompatible_protection = incompatible_client.get_tls_protection();
    incompatible_protection.set_tls_version(tls1_3);
    incompatible_protection.set_cipher_suite(0x1302);
    incompatible_protection.set_flow(tls_flow_t::hello_retry_request);
    // The ClientHello2 writer regenerates the key share from the group
    // requested by HRR, replacing any key share added to the template.
    incompatible_client.get_session_info(from_server)
        .get_keyvalue()
        .set(session_key_share_group, static_cast<unsigned long long>(tls_advisor::get_instance()->valueof_group("x25519")));
    incompatible_client.get_keyvalue().set(session_tls_version, tls1_3);
    incompatible_client.get_keyvalue().set(session_handshake_finished, 1);
    incompatible_client.update_session_status(session_status_server_finished);
    incompatible_client.update_session_status(session_status_client_finished);
    incompatible_client.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
    incompatible_client.get_session_info(from_server).set_status(tls_handshake_type_t::finished);

    const binary_t legacy_sha256_identity{0xa1, 0xb2, 0xc3};
    tls13_resumption_ticket incompatible_ticket;
    incompatible_ticket.identity = legacy_sha256_identity;
    incompatible_ticket.psk = binary_t(32, 0x33);
    incompatible_ticket.version = static_cast<uint16>(tls1_3);
    incompatible_ticket.cipher_suite = 0x1301;
    incompatible_ticket.lifetime = 3600;
    incompatible_ticket.age_add = 0x10203040;
    incompatible_ticket.timestamp =
        static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count()) - 25;
    incompatible_ticket.max_early_data_size = 4096;
    incompatible_client.store_resumption_ticket(incompatible_ticket);
    // Model the ticket and identity snapshot retained from ClientHello1.
    incompatible_client.set_offered_resumption_tickets(std::vector<tls13_resumption_ticket>{incompatible_ticket});
    incompatible_protection.get_secrets().assign(tls_secret_t::resumption_early, binary_t(32, 0x33));

    binary_t original_identity_snapshot{0x00, 0x03, 0xa1, 0xb2, 0xc3};
    incompatible_protection.get_secrets().assign(tls_secret_t::client_hello_psk_identities, original_identity_snapshot);
    const tls_cipher_suite_t* original_psk_suite = tls_advisor::get_instance()->hintof_cipher_suite(0x1301);
    _test_case.assert(nullptr != original_psk_suite, function_name, "resolve the original SHA-256 PSK cipher suite");
    if (nullptr == original_psk_suite) {
        return;
    }
    const uint16 original_psk_hash = static_cast<uint16>(original_psk_suite->mac);
    incompatible_client.get_keyvalue().set(session_client_psk_hash, original_psk_hash);

    tls_handshake_client_hello modes_template(&incompatible_client);
    tls_extension_psk_key_exchange_modes expected_modes(&modes_template);
    expected_modes.add(0);  // psk_ke
    expected_modes.add(1);  // psk_dhe_ke
    binary_t expected_modes_wire;
    ret = expected_modes.write(from_client, expected_modes_wire);
    _test_case.test(ret, function_name, "encode the original PSK key-exchange modes for the HRR continuity check");
    if (errorcode_t::success != ret) {
        return;
    }
    incompatible_protection.get_secrets().assign(tls_secret_t::client_hello_psk_modes, expected_modes_wire);

    auto incompatible_client_hello = new tls_handshake_client_hello(&incompatible_client);
    incompatible_client_hello->add_ciphersuite(0x1301);
    incompatible_client_hello->add_ciphersuite(0x1302);
    auto incompatible_versions = new tls_extension_client_supported_versions(incompatible_client_hello);
    incompatible_versions->add(tls1_3);
    incompatible_client_hello->get_extensions().add(incompatible_versions);
    auto incompatible_groups = new tls_extension_supported_groups(incompatible_client_hello);
    incompatible_groups->add("x25519");
    incompatible_client_hello->get_extensions().add(incompatible_groups);
    auto incompatible_key_share = new tls_extension_client_key_share(incompatible_client_hello);
    incompatible_client_hello->get_extensions().add(incompatible_key_share);
    auto incompatible_modes = new tls_extension_psk_key_exchange_modes(incompatible_client_hello);
    incompatible_modes->add(0);
    incompatible_modes->add(1);
    incompatible_client_hello->get_extensions().add(incompatible_modes);
    incompatible_client_hello->get_extensions().add(new tls_extension_early_data(incompatible_client_hello));
    auto incompatible_psk = new tls_extension_client_psk(incompatible_client_hello);
    incompatible_client_hello->get_extensions().add(incompatible_psk);

    auto incompatible_tlsadvisor = tls_advisor::get_instance();
    ret = incompatible_key_share->add(static_cast<tls_group_t>(incompatible_tlsadvisor->valueof_group("x25519")));
    _test_case.test(ret, function_name, "generate the ClientHello2 key share requested by HRR");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_handshake incompatible_client_hello_record(&incompatible_client);
    incompatible_client_hello_record << incompatible_client_hello;
    binary_t incompatible_client_hello_wire;
    ret = incompatible_client_hello_record.write(from_client, incompatible_client_hello_wire);
    _test_case.test(ret, function_name, "serialize ClientHello2 after SHA-384 HRR with only a SHA-256 cached ticket");
    if (errorcode_t::success != ret) {
        return;
    }

    _test_case.assert(tls_flow_t::hello_retry_request == incompatible_protection.get_flow(), function_name,
                      "preserve HRR flow when all cached PSKs have an incompatible hash");
    _test_case.assert(incompatible_psk->is_suppressed(), function_name, "mark the incompatible ClientHello2 PSK extension as omitted");
    _test_case.assert(0 == incompatible_client.get_keyvalue().get(session_client_psk_identity_count), function_name,
                      "record zero PSK identities for the serialized ClientHello2");
    _test_case.assert(incompatible_client.get_offered_resumption_tickets().empty(), function_name,
                      "clear ClientHello1's cached ticket offer when ClientHello2 omits PSK");
    _test_case.assert(0 == incompatible_client.get_session_info(from_server).get_keyvalue().get(session_early_data_offered), function_name,
                      "do not record early_data as offered after HRR");

    _test_case.assert(false == clienthello2_has_extension(incompatible_client_hello_wire, 0x0029), function_name,
                      "omit pre_shared_key entirely when no ticket matches the HRR-selected hash");
    _test_case.assert(false == clienthello2_has_extension(incompatible_client_hello_wire, 0x002a), function_name,
                      "omit early_data together with pre_shared_key after HRR");
    _test_case.assert(true == clienthello2_has_extension(incompatible_client_hello_wire, 0x002d), function_name,
                      "retain psk_key_exchange_modes unchanged in ClientHello2");

    // The peer must accept the PSK-free ClientHello2 while retaining the
    // HRR transcript and recognizing that the original ticket was removed
    // solely because its hash differs from the selected suite.
    tls_session incompatible_server;
    incompatible_server.set_type(session_type_t::tls);
    auto& incompatible_server_protection = incompatible_server.get_tls_protection();
    incompatible_server_protection.set_tls_version(tls1_3);
    incompatible_server_protection.set_cipher_suite(0x1302);
    incompatible_server_protection.set_flow(tls_flow_t::hello_retry_request);
    incompatible_server.get_keyvalue().set(session_tls_version, tls1_3);
    incompatible_server.get_keyvalue().set(session_client_psk_identity_count, 1);
    incompatible_server.get_keyvalue().set(session_client_psk_modes_present, 1);
    incompatible_server.get_keyvalue().set(session_client_psk_modes, 0x03);
    incompatible_server.get_keyvalue().set(session_client_psk_hash, original_psk_hash);
    incompatible_server.update_session_status(session_status_server_finished);
    incompatible_server.update_session_status(session_status_client_finished);
    incompatible_server.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
    incompatible_server.get_session_info(from_server).set_status(tls_handshake_type_t::finished);
    incompatible_server.store_resumption_ticket(incompatible_ticket);
    incompatible_server_protection.get_secrets().assign(tls_secret_t::client_hello_psk_identities, original_identity_snapshot);
    incompatible_server_protection.get_secrets().assign(tls_secret_t::client_hello_psk_modes, expected_modes_wire);
    incompatible_server_protection.get_secrets().assign(tls_secret_t::resumption_early, binary_t(32, 0x33));

    tls_records incompatible_server_records;
    ret = incompatible_server_records.read(&incompatible_server, from_client, incompatible_client_hello_wire);
    _test_case.test(ret, function_name, "accept the PSK-free ClientHello2 after the SHA-384 HRR selection");
    if (errorcode_t::success == ret) {
        _test_case.assert(tls_flow_t::hello_retry_request == incompatible_server_protection.get_flow(), function_name,
                          "preserve HRR flow while processing ClientHello2 without PSK");
        _test_case.assert(0 == incompatible_server.get_keyvalue().get(session_client_psk_identity_count), function_name,
                          "record that the peer offered no PSK identities in ClientHello2");
        _test_case.assert(incompatible_server.get_offered_resumption_tickets().empty(), function_name,
                          "discard the original ticket offer when the peer omits pre_shared_key");
        _test_case.assert(0xffff == incompatible_server.get_keyvalue().get(session_server_psk_selected_identity), function_name,
                          "do not retain a selected PSK identity after ClientHello2 omits PSK");

        // Complete the PSK-free HRR exchange. The final ServerHello must
        // derive a zero-PSK Early Secret and combine it with the fresh
        // ClientHello2 key share on both peers.
        auto incompatible_server_hello = new tls_handshake_server_hello(&incompatible_server);
        ret = incompatible_server_hello->set_cipher_suite(0x1302);
        _test_case.test(ret, function_name, "select the SHA-384 suite fixed by HRR for the PSK-free full handshake");
        if (errorcode_t::success == ret) {
            auto incompatible_server_versions = new tls_extension_server_supported_versions(incompatible_server_hello);
            incompatible_server_versions->set(tls1_3);
            incompatible_server_hello->get_extensions().add(incompatible_server_versions);

            auto incompatible_server_key_share = new tls_extension_server_key_share(incompatible_server_hello);
            ret = incompatible_server_key_share->add_keyshare();
            _test_case.test(ret, function_name, "generate the server DHE share for the PSK-free ClientHello2");
            if (errorcode_t::success == ret) {
                incompatible_server_hello->get_extensions().add(incompatible_server_key_share);
                _test_case.assert(nullptr == incompatible_server_hello->get_extensions().get(tls_extension_type_t::pre_shared_key), function_name,
                                  "do not select PSK in the final ServerHello after a PSK-free ClientHello2");

                tls_record_handshake incompatible_server_hello_record(&incompatible_server);
                incompatible_server_hello_record << incompatible_server_hello;
                binary_t incompatible_server_hello_wire;
                ret = incompatible_server_hello_record.write(from_server, incompatible_server_hello_wire);
                _test_case.test(ret, function_name, "serialize the final non-PSK ServerHello after the hash-incompatible HRR");
                if (errorcode_t::success == ret) {
                    auto& server_protection = incompatible_server.get_tls_protection();
                    auto& server_secrets = server_protection.get_secrets();
                    _test_case.assert(server_secrets.get(tls_secret_t::resumption_early).empty(), function_name,
                                      "discard the SHA-256 cached PSK before the SHA-384 non-PSK key schedule");
                    _test_case.assert(tls_flow_t::one_rtt == server_protection.get_flow(), function_name,
                                      "finish the HRR transcript transition after deriving the non-PSK ServerHello");

                    binary_t expected_zero_psk_early_secret;
                    ret = server_protection.calc_resumption_early_secret(binary_t(48, 0), expected_zero_psk_early_secret);
                    _test_case.test(ret, function_name, "independently derive the SHA-384 zero-PSK Early Secret");
                    if (errorcode_t::success == ret) {
                        _test_case.assert(expected_zero_psk_early_secret == server_secrets.get(tls_secret_t::early_secret), function_name,
                                          "use a 48-byte zero PSK for the SHA-384 non-PSK Early Secret");

                        tls_records incompatible_client_serverhello_records;
                        ret = incompatible_client_serverhello_records.read(&incompatible_client, from_server, incompatible_server_hello_wire);
                        _test_case.test(ret, function_name, "accept the final non-PSK ServerHello after the PSK-free ClientHello2");
                        if (errorcode_t::success == ret) {
                            auto& client_protection = incompatible_client.get_tls_protection();
                            auto& client_secrets = client_protection.get_secrets();
                            _test_case.assert(client_secrets.get(tls_secret_t::resumption_early).empty(), function_name,
                                              "discard the client's SHA-256 ticket PSK after the SHA-384 HRR");
                            _test_case.assert(expected_zero_psk_early_secret == client_secrets.get(tls_secret_t::early_secret), function_name,
                                              "derive the same SHA-384 zero-PSK Early Secret on the client");
                            _test_case.assert(server_secrets.get(tls_secret_t::shared_secret) == client_secrets.get(tls_secret_t::shared_secret), function_name,
                                              "derive matching DHE shared secrets from the PSK-free ClientHello2");
                            _test_case.assert(server_secrets.get(tls_secret_t::handshake) == client_secrets.get(tls_secret_t::handshake), function_name,
                                              "derive matching handshake secrets for the PSK-free HRR exchange");
                            _test_case.assert(server_secrets.get(tls_secret_t::c_hs_traffic) == client_secrets.get(tls_secret_t::c_hs_traffic), function_name,
                                              "derive matching client handshake traffic secrets without PSK");
                            _test_case.assert(server_secrets.get(tls_secret_t::s_hs_traffic) == client_secrets.get(tls_secret_t::s_hs_traffic), function_name,
                                              "derive matching server handshake traffic secrets without PSK");
                        }
                    }
                }
            }
        }
    }
}

void test_tls13_hrr_rejects_psk_with_incompatible_hash() {
    // Scenario under test: TLS 1.3 HRR does not select a PSK with a different cipher-suite hash.
    // Action: validate server and client behavior when the HRR-selected hash differs from cached ticket hashes.
    // Expected: decline incompatible tickets, suppress ClientHello2 PSK, and continue with the full handshake.
    _test_case.begin("TLS 1.3 HRR does not select a PSK with a different cipher-suite hash");

    test_tls13_hrr_rejects_incompatible_server_ticket_hash(__FUNCTION__);
    test_tls13_hrr_client_suppresses_incompatible_ticket_hash(__FUNCTION__);
}
