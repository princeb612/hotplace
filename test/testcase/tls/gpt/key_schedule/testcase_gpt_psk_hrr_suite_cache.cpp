/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_hrr_suite_cache.cpp
 * @author GPT
 * @desc   TLS 1.3 HRR mixed ticket-cache filtering, ClientHello2 identity ordering, and PSK-mode continuity tests.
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

static void test_tls13_hrr_mixed_cache_accepts_compatible_identity_omission(return_t& ret, uint64 mixed_now_ms, const tls13_resumption_ticket& mixed_sha256_ticket,
                                                                            const tls13_resumption_ticket& mixed_sha384_ticket,
                                                                            const tls13_resumption_ticket& mixed_sha256_ticket_late,
                                                                            const binary_t& mixed_expected_modes_wire, const binary_t& mixed_transcript_prefix,
                                                                            const binary_t& mixed_hello_wire) {
    // Scenario under test: ClientHello2 may omit a hash-compatible identity while preserving the order of retained identities
    // Action: validate the reduced identity list against the original ClientHello1 offer
    // Expected: accept the compatible omission and select the server-known ticket at its new wire index

    tls_session invalid_order_server;
    invalid_order_server.set_type(session_type_t::tls);
    auto& invalid_order_protection = invalid_order_server.get_tls_protection();
    invalid_order_protection.set_tls_version(tls1_3);
    invalid_order_protection.set_cipher_suite(0x1302);
    invalid_order_protection.set_flow(tls_flow_t::hello_retry_request);
    invalid_order_server.get_session_info(from_client).begin_protection();
    invalid_order_server.get_keyvalue().set(session_tls_version, tls1_3);
    invalid_order_server.update_session_status(session_status_server_finished);
    invalid_order_server.update_session_status(session_status_client_finished);
    invalid_order_server.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
    invalid_order_server.get_session_info(from_server).set_status(tls_handshake_type_t::finished);

    tls13_resumption_ticket omitted_compatible_sha384_ticket;
    omitted_compatible_sha384_ticket.identity = binary_t{0x71, 0x72, 0x73};
    omitted_compatible_sha384_ticket.psk = binary_t(48, 0x57);
    omitted_compatible_sha384_ticket.version = static_cast<uint16>(tls1_3);
    omitted_compatible_sha384_ticket.cipher_suite = 0x1302;
    omitted_compatible_sha384_ticket.lifetime = 3600;
    omitted_compatible_sha384_ticket.timestamp = mixed_now_ms - 25;

    tls13_resumption_ticket expired_mixed_sha256_ticket = mixed_sha256_ticket;
    expired_mixed_sha256_ticket.lifetime = 1;
    expired_mixed_sha256_ticket.timestamp = mixed_now_ms - 5000;
    tls13_resumption_ticket expired_mixed_sha256_ticket_late = mixed_sha256_ticket_late;
    expired_mixed_sha256_ticket_late.lifetime = 1;
    expired_mixed_sha256_ticket_late.timestamp = mixed_now_ms - 5000;

    invalid_order_server.store_resumption_ticket(expired_mixed_sha256_ticket);
    invalid_order_server.store_resumption_ticket(mixed_sha384_ticket);
    invalid_order_server.store_resumption_ticket(omitted_compatible_sha384_ticket);
    invalid_order_server.store_resumption_ticket(expired_mixed_sha256_ticket_late);

    const binary_t invalid_order_identity_snapshot = {
        0x00, 0x03, 0x31, 0x32, 0x33,  // expired SHA-256 identity (removable)
        0x00, 0x03, 0x51, 0x52, 0x53,  // unknown compatible SHA-384 identity
        0x00, 0x03, 0x41, 0x42, 0x43,  // selected SHA-384 identity
        0x00, 0x03, 0x71, 0x72, 0x73,  // omitted but compatible SHA-384 identity
        0x00, 0x03, 0x61, 0x62, 0x63   // expired SHA-256 identity (removable)
    };
    invalid_order_protection.get_secrets().assign(tls_secret_t::client_hello_psk_identities, invalid_order_identity_snapshot);
    invalid_order_protection.get_secrets().assign(tls_secret_t::client_hello_psk_modes, mixed_expected_modes_wire);
    invalid_order_protection.get_secrets().assign(tls_secret_t::hello_retry_request_transcript_prefix, mixed_transcript_prefix);
    ret = invalid_order_protection.reset_transcript_hash(&invalid_order_server);
    _test_case.test(ret, __FUNCTION__, "reset the invalid-order server transcript for HRR");
    ret = invalid_order_protection.update_transcript_hash(&invalid_order_server, mixed_transcript_prefix.data(), mixed_transcript_prefix.size());
    _test_case.test(ret, __FUNCTION__, "seed the invalid-order server transcript with message_hash and HelloRetryRequest");

    // ClientHello2 omits one hash-compatible SHA-384 identity but
    // preserves the relative order of the identities it retains.
    // RFC 8446 does not require the client to retain every compatible
    // PSK, so this offer must be accepted rather than treated as an
    // identity-order violation.
    tls_records omission_records;
    return_t omission_ret = omission_records.read(&invalid_order_server, from_client, mixed_hello_wire);
    _test_case.test(omission_ret, __FUNCTION__, "accept ClientHello2 when it omits one hash-compatible SHA-384 identity");
    if (errorcode_t::success == omission_ret) {
        _test_case.assert(2 == invalid_order_server.get_keyvalue().get(session_client_psk_identity_count), __FUNCTION__,
                          "record the two PSK identities retained in ClientHello2");
        _test_case.assert(1 == invalid_order_server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                          "select the server-known SHA-384 ticket at its ClientHello2 wire index one");
        _test_case.assert(0x1302 == invalid_order_server.get_keyvalue().get(session_server_psk_ticket_cipher_suite), __FUNCTION__,
                          "retain the selected SHA-384 ticket cipher suite after compatible identity omission");
        auto& omission_secrets = invalid_order_protection.get_secrets();
        binary_t expected_omission_early_secret;
        ret = invalid_order_protection.calc_resumption_early_secret(binary_t(48, 0x55), expected_omission_early_secret);
        _test_case.test(ret, __FUNCTION__, "derive the expected Early Secret for the retained SHA-384 identity");
        if (errorcode_t::success == ret) {
            _test_case.assert(expected_omission_early_secret == omission_secrets.get(tls_secret_t::resumption_early), __FUNCTION__,
                              "derive the PSK Early Secret from the retained identity rather than the omitted ticket");
        }
        _test_case.assert(invalid_order_server.get_early_data_ticket().identity.empty(), __FUNCTION__, "do not retain an early-data ticket after HRR ClientHello2");
    }
    auto omission_remaining_tickets = invalid_order_server.get_resumption_tickets();
    _test_case.assert(2 == omission_remaining_tickets.size(), __FUNCTION__, "retire expired hash-incompatible tickets while accepting compatible identity omission");
}

static void test_tls13_hrr_mixed_cache_rejects_identity_reordering(return_t& ret, const tls13_resumption_ticket& mixed_sha384_ticket,
                                                                   const tls13_resumption_ticket& mixed_unknown_sha384_ticket, const binary_t& mixed_expected_modes_wire,
                                                                   const binary_t& mixed_original_identity_snapshot, const binary_t& mixed_transcript_prefix) {
    // Scenario under test: ClientHello2 must preserve the relative order of retained PSK identities
    // Action: construct a reordered offer with valid binders and validate it at the server
    // Expected: reject the reordered identity list with one fatal illegal_parameter and roll back provisional PSK state

    tls_session reordered_client;
    reordered_client.set_type(session_type_t::tls);
    auto& reordered_client_protection = reordered_client.get_tls_protection();
    reordered_client_protection.set_tls_version(tls1_3);
    reordered_client_protection.set_cipher_suite(0x1302);
    reordered_client_protection.set_flow(tls_flow_t::hello_retry_request);
    ret = reordered_client_protection.reset_transcript_hash(&reordered_client);
    _test_case.test(ret, __FUNCTION__, "reset the reordered ClientHello2 client transcript");
    ret = reordered_client_protection.update_transcript_hash(&reordered_client, mixed_transcript_prefix.data(), mixed_transcript_prefix.size());
    _test_case.test(ret, __FUNCTION__, "seed the reordered ClientHello2 client transcript with message_hash and HRR");
    reordered_client_protection.get_secrets().assign(tls_secret_t::hello_retry_request_transcript_prefix, mixed_transcript_prefix);
    reordered_client.get_session_info(from_server)
        .get_keyvalue()
        .set(session_key_share_group, static_cast<unsigned long long>(tls_advisor::get_instance()->valueof_group("x25519")));
    reordered_client.get_keyvalue().set(session_tls_version, tls1_3);
    reordered_client.get_keyvalue().set(session_handshake_finished, 1);
    reordered_client.update_session_status(session_status_server_finished);
    reordered_client.update_session_status(session_status_client_finished);
    reordered_client.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
    reordered_client.get_session_info(from_server).set_status(tls_handshake_type_t::finished);

    // The local writer enforces the HRR ordered-subset rule.
    // Temporarily model the deliberately reordered identities
    // as its local ClientHello1 snapshot so it can calculate
    // genuine binders; restore the peer's actual ClientHello1
    // order immediately after serialization for server validation.
    const binary_t reordered_identity_snapshot = {0x00, 0x03, 0x41, 0x42, 0x43, 0x00, 0x03, 0x51, 0x52, 0x53};
    reordered_client_protection.get_secrets().assign(tls_secret_t::client_hello_psk_identities, reordered_identity_snapshot);
    reordered_client_protection.get_secrets().assign(tls_secret_t::client_hello_psk_modes, mixed_expected_modes_wire);

    // Reverse the two compatible identities retained from
    // ClientHello1. The normal writer computes a valid binder
    // for each ticket in this deliberately invalid order.
    reordered_client.store_resumption_ticket(mixed_sha384_ticket);
    reordered_client.store_resumption_ticket(mixed_unknown_sha384_ticket);

    auto reordered_hello = new tls_handshake_client_hello(&reordered_client);
    reordered_hello->add_ciphersuite(0x1301);
    reordered_hello->add_ciphersuite(0x1302);
    auto reordered_versions = new tls_extension_client_supported_versions(reordered_hello);
    reordered_versions->add(tls1_3);
    reordered_hello->get_extensions().add(reordered_versions);
    auto reordered_groups = new tls_extension_supported_groups(reordered_hello);
    reordered_groups->add("x25519");
    reordered_hello->get_extensions().add(reordered_groups);
    auto reordered_key_share = new tls_extension_client_key_share(reordered_hello);
    reordered_hello->get_extensions().add(reordered_key_share);
    auto reordered_modes = new tls_extension_psk_key_exchange_modes(reordered_hello);
    reordered_modes->add(0);
    reordered_modes->add(1);
    reordered_hello->get_extensions().add(reordered_modes);
    reordered_hello->get_extensions().add(new tls_extension_early_data(reordered_hello));
    auto reordered_psk = new tls_extension_client_psk(reordered_hello);
    reordered_hello->get_extensions().add(reordered_psk);

    ret = reordered_key_share->add(static_cast<tls_group_t>(tls_advisor::get_instance()->valueof_group("x25519")));
    _test_case.test(ret, __FUNCTION__, "generate the reordered ClientHello2 key share");
    if (errorcode_t::success == ret) {
        tls_record_handshake reordered_hello_record(&reordered_client);
        reordered_hello_record << reordered_hello;
        binary_t reordered_hello_wire;
        ret = reordered_hello_record.write(from_client, reordered_hello_wire);
        reordered_client_protection.get_secrets().assign(tls_secret_t::client_hello_psk_identities, mixed_original_identity_snapshot);
        _test_case.test(ret, __FUNCTION__, "serialize reordered ClientHello2 with freshly calculated valid PSK binders");
        if (errorcode_t::success == ret) {
            const auto& reordered_identities = reordered_psk->get_identities();
            const auto reordered_offered_tickets = reordered_client.get_offered_resumption_tickets();
            _test_case.assert((2 == reordered_identities.size()) && (mixed_sha384_ticket.identity == reordered_identities[0]) &&
                                  (mixed_unknown_sha384_ticket.identity == reordered_identities[1]),
                              __FUNCTION__, "emit the selected identity before the earlier unknown ClientHello1 identity");
            _test_case.assert((2 == reordered_offered_tickets.size()) && (mixed_sha384_ticket.identity == reordered_offered_tickets[0].identity) &&
                                  (mixed_unknown_sha384_ticket.identity == reordered_offered_tickets[1].identity),
                              __FUNCTION__, "align both generated binders with the deliberately reordered identities");

            tls_session reordered_server;
            reordered_server.set_type(session_type_t::tls);
            auto& reordered_server_protection = reordered_server.get_tls_protection();
            reordered_server_protection.set_tls_version(tls1_3);
            reordered_server_protection.set_cipher_suite(0x1302);
            reordered_server_protection.set_flow(tls_flow_t::hello_retry_request);
            reordered_server.get_session_info(from_client).begin_protection();
            reordered_server.get_keyvalue().set(session_tls_version, tls1_3);
            reordered_server.update_session_status(session_status_server_finished);
            reordered_server.update_session_status(session_status_client_finished);
            reordered_server.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
            reordered_server.get_session_info(from_server).set_status(tls_handshake_type_t::finished);
            // The unknown identity is intentionally not in
            // the server cache. The selected identity is
            // known, allowing its binder to be verified.
            reordered_server.store_resumption_ticket(mixed_sha384_ticket);
            auto& reordered_server_secrets = reordered_server_protection.get_secrets();
            reordered_server_secrets.assign(tls_secret_t::client_hello_psk_identities, mixed_original_identity_snapshot);
            reordered_server_secrets.assign(tls_secret_t::client_hello_psk_modes, mixed_expected_modes_wire);
            reordered_server_secrets.assign(tls_secret_t::hello_retry_request_transcript_prefix, mixed_transcript_prefix);
            ret = reordered_server_protection.reset_transcript_hash(&reordered_server);
            _test_case.test(ret, __FUNCTION__, "reset the reordered ClientHello2 server transcript");
            ret = reordered_server_protection.update_transcript_hash(&reordered_server, mixed_transcript_prefix.data(), mixed_transcript_prefix.size());
            _test_case.test(ret, __FUNCTION__, "seed the reordered ClientHello2 server transcript with message_hash and HRR");

            tls_records reordered_server_records;
            return_t reordered_server_ret = reordered_server_records.read(&reordered_server, from_client, reordered_hello_wire);
            _test_case.assert(errorcode_t::handshake_failure == reordered_server_ret, __FUNCTION__,
                              "reject ClientHello2 when it reorders two identities from ClientHello1");
            std::set<tls_alertdesc_t> reordered_alerts;
            size_t reordered_alert_count = test_collect_fatal_alerts(reordered_server, from_client, reordered_alerts);
            _test_case.assert(1 == reordered_alert_count, __FUNCTION__, "queue exactly one fatal alert for the identity-order violation");
            _test_case.assert(reordered_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}, __FUNCTION__,
                              "report fatal illegal_parameter without decrypt_error for the identity-order violation");
            _test_case.assert(0 == reordered_server.get_session_status(), __FUNCTION__, "reset handshake status after the identity-order violation");
            _test_case.assert(false == reordered_server.get_session_info(from_client).apply_protection(), __FUNCTION__,
                              "disable residual client-direction protection after identity-order rejection");
            _test_case.assert(0xffff == reordered_server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                              "roll back the provisionally selected ClientHello2 identity");
            _test_case.assert(0 == reordered_server.get_keyvalue().get(session_server_psk_ticket_cipher_suite), __FUNCTION__,
                              "clear the provisionally selected ticket suite after identity-order rejection");
            _test_case.assert(reordered_server_secrets.get(tls_secret_t::resumption_early).empty(), __FUNCTION__,
                              "clear the verified PSK Early Secret after identity-order rejection");
            _test_case.assert(reordered_server.get_early_data_ticket().identity.empty(), __FUNCTION__,
                              "clear the provisional early-data ticket after identity-order rejection");
            _test_case.assert(tls_flow_t::one_rtt == reordered_server_protection.get_flow(), __FUNCTION__, "leave HRR flow after rejecting reordered ClientHello2");
        }
    }
}

static void test_tls13_hrr_mixed_cache_rejects_changed_psk_modes(return_t& ret, uint64 mixed_now_ms, const tls13_resumption_ticket& mixed_sha256_ticket,
                                                                 const tls13_resumption_ticket& mixed_sha256_ticket_late,
                                                                 const tls13_resumption_ticket& mixed_sha384_ticket, const binary_t& mixed_original_identity_snapshot,
                                                                 const binary_t& mixed_transcript_prefix, const binary_t& mixed_hello_wire) {
    // Scenario under test: ClientHello2 must preserve the original psk_key_exchange_modes extension across HRR
    // Action: validate a ClientHello2 offer whose binders are valid but whose PSK modes changed
    // Expected: reject the changed modes with fatal illegal_parameter and clear provisional PSK state

    tls_session invalid_modes_server;
    invalid_modes_server.set_type(session_type_t::tls);
    auto& invalid_modes_protection = invalid_modes_server.get_tls_protection();
    invalid_modes_protection.set_tls_version(tls1_3);
    invalid_modes_protection.set_cipher_suite(0x1302);
    invalid_modes_protection.set_flow(tls_flow_t::hello_retry_request);
    invalid_modes_server.get_session_info(from_client).begin_protection();
    invalid_modes_server.get_keyvalue().set(session_tls_version, tls1_3);
    invalid_modes_server.update_session_status(session_status_server_finished);
    invalid_modes_server.update_session_status(session_status_client_finished);
    invalid_modes_server.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
    invalid_modes_server.get_session_info(from_server).set_status(tls_handshake_type_t::finished);

    tls13_resumption_ticket expired_modes_sha256_ticket = mixed_sha256_ticket;
    expired_modes_sha256_ticket.lifetime = 1;
    expired_modes_sha256_ticket.timestamp = mixed_now_ms - 5000;
    tls13_resumption_ticket expired_modes_sha256_ticket_late = mixed_sha256_ticket_late;
    expired_modes_sha256_ticket_late.lifetime = 1;
    expired_modes_sha256_ticket_late.timestamp = mixed_now_ms - 5000;
    invalid_modes_server.store_resumption_ticket(expired_modes_sha256_ticket);
    invalid_modes_server.store_resumption_ticket(mixed_sha384_ticket);
    invalid_modes_server.store_resumption_ticket(expired_modes_sha256_ticket_late);

    invalid_modes_protection.get_secrets().assign(tls_secret_t::client_hello_psk_identities, mixed_original_identity_snapshot);
    tls_handshake_client_hello original_modes_template(&invalid_modes_server);
    tls_extension_psk_key_exchange_modes original_modes(&original_modes_template);
    original_modes.add(0);
    binary_t original_modes_wire;
    ret = original_modes.write(from_client, original_modes_wire);
    _test_case.test(ret, __FUNCTION__, "encode the original single-mode ClientHello1 PSK offer");
    invalid_modes_protection.get_secrets().assign(tls_secret_t::client_hello_psk_modes, original_modes_wire);
    invalid_modes_protection.get_secrets().assign(tls_secret_t::hello_retry_request_transcript_prefix, mixed_transcript_prefix);
    ret = invalid_modes_protection.reset_transcript_hash(&invalid_modes_server);
    _test_case.test(ret, __FUNCTION__, "reset the changed-modes server transcript for HRR");
    ret = invalid_modes_protection.update_transcript_hash(&invalid_modes_server, mixed_transcript_prefix.data(), mixed_transcript_prefix.size());
    _test_case.test(ret, __FUNCTION__, "seed the changed-modes server transcript with message_hash and HelloRetryRequest");

    tls_records invalid_modes_records;
    return_t invalid_modes_ret = invalid_modes_records.read(&invalid_modes_server, from_client, mixed_hello_wire);
    _test_case.assert(errorcode_t::handshake_failure == invalid_modes_ret, __FUNCTION__, "reject ClientHello2 when psk_key_exchange_modes differs from ClientHello1");
    size_t invalid_modes_alert_count = 0;
    invalid_modes_alert_count = test_count_fatal_alert(invalid_modes_server, from_client, tls_alertdesc_t::illegal_parameter);
    _test_case.assert(1 == invalid_modes_alert_count, __FUNCTION__, "report exactly one fatal illegal_parameter for changed PSK key-exchange modes");
    _test_case.assert(0 == invalid_modes_server.get_session_status(), __FUNCTION__, "reset handshake status after the changed PSK key-exchange modes");
    _test_case.assert(false == invalid_modes_server.get_session_info(from_client).apply_protection(), __FUNCTION__,
                      "disable residual client-direction protection after ClientHello2 PSK-mode failure");
    _test_case.assert(0xffff == invalid_modes_server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                      "clear the provisionally selected identity after the modes mismatch");
    _test_case.assert(0 == invalid_modes_server.get_keyvalue().get(session_server_psk_ticket_cipher_suite), __FUNCTION__,
                      "clear the provisionally selected ticket suite after the modes mismatch");
    _test_case.assert(0xffff == invalid_modes_server.get_keyvalue().get(session_server_psk_key_exchange_mode), __FUNCTION__,
                      "clear the provisionally selected key-exchange mode after the modes mismatch");
    auto& invalid_modes_secrets = invalid_modes_protection.get_secrets();
    _test_case.assert(invalid_modes_secrets.get(tls_secret_t::resumption_early).empty(), __FUNCTION__, "clear the selected PSK Early Secret after the modes mismatch");
    _test_case.assert(invalid_modes_secrets.get(tls_secret_t::resumption_binder_key).empty(), __FUNCTION__, "clear the PSK binder key after the modes mismatch");
    _test_case.assert(invalid_modes_server.get_early_data_ticket().identity.empty(), __FUNCTION__, "clear the provisional early-data ticket after the modes mismatch");
    _test_case.assert(tls_flow_t::one_rtt == invalid_modes_protection.get_flow(), __FUNCTION__, "leave HRR flow after rejecting the changed ClientHello2");
    _test_case.assert(1 == invalid_modes_server.get_resumption_tickets().size(), __FUNCTION__,
                      "retire expired incompatible tickets after post-binder ClientHello2 rejection");
}

void test_tls13_hrr_filters_mixed_ticket_cache_by_selected_hash() {
    // Scenario under test: TLS 1.3 HRR filters a mixed ticket cache by the selected cipher-suite hash.
    // Action: offer compatible and incompatible tickets, then validate ClientHello2 and selected_identity.
    // Expected: retain compatible tickets and renumber their ClientHello2 identities.
    _test_case.begin("TLS 1.3 HRR filters a mixed ticket cache by the selected cipher-suite hash");

    return_t ret = errorcode_t::success;

    // A mixed cache must retain only tickets whose binder hash matches the
    // suite selected by HRR. The compatible ticket may follow an incompatible
    // ticket in the cache; its emitted selected_identity must be renumbered to
    // zero in ClientHello2 rather than preserving its old cache index.
    {
        tls_session mixed_client;
        mixed_client.set_type(session_type_t::tls);
        auto& mixed_protection = mixed_client.get_tls_protection();
        mixed_protection.set_tls_version(tls1_3);
        mixed_protection.set_cipher_suite(0x1302);
        mixed_protection.set_flow(tls_flow_t::hello_retry_request);

        // Model the transcript state after a SHA-384 HelloRetryRequest.
        // calc_context_hash() uses this canonical prefix when calculating
        // the ClientHello2 binder with each retained ticket's hash.
        const binary_t mixed_client_hello1_hash(48, 0x66);
        const binary_t mixed_hello_retry_request = {0x02, 0x00, 0x00, 0x04, 0x03, 0x03, 0xaa, 0xbb};
        binary_stream mixed_transcript_stream;
        mixed_transcript_stream.append(static_cast<uint8>(tls_handshake_type_t::message_hash))
            .append24(static_cast<uint32>(mixed_client_hello1_hash.size()))
            .append(mixed_client_hello1_hash)
            .append(mixed_hello_retry_request);
        binary_t mixed_transcript_prefix = mixed_transcript_stream.get();
        ret = mixed_protection.reset_transcript_hash(&mixed_client);
        _test_case.test(ret, __FUNCTION__, "reset the mixed-cache transcript for HRR");
        ret = mixed_protection.update_transcript_hash(&mixed_client, mixed_transcript_prefix.data(), mixed_transcript_prefix.size());
        _test_case.test(ret, __FUNCTION__, "seed the mixed-cache transcript with message_hash and HelloRetryRequest");
        mixed_protection.get_secrets().assign(tls_secret_t::hello_retry_request_transcript_prefix, mixed_transcript_prefix);

        // ClientHello2 replaces the template key share with a fresh share
        // for the group requested by HRR.
        mixed_client.get_session_info(from_server)
            .get_keyvalue()
            .set(session_key_share_group, static_cast<unsigned long long>(tls_advisor::get_instance()->valueof_group("x25519")));
        mixed_client.get_keyvalue().set(session_tls_version, tls1_3);
        mixed_client.get_keyvalue().set(session_handshake_finished, 1);
        mixed_client.update_session_status(session_status_server_finished);
        mixed_client.update_session_status(session_status_client_finished);
        mixed_client.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
        mixed_client.get_session_info(from_server).set_status(tls_handshake_type_t::finished);

        const uint64 mixed_now_ms =
            static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
        tls13_resumption_ticket mixed_sha256_ticket;
        mixed_sha256_ticket.identity = binary_t{0x31, 0x32, 0x33};
        mixed_sha256_ticket.psk = binary_t(32, 0x44);
        mixed_sha256_ticket.version = static_cast<uint16>(tls1_3);
        mixed_sha256_ticket.cipher_suite = 0x1301;
        mixed_sha256_ticket.lifetime = 3600;
        mixed_sha256_ticket.timestamp = mixed_now_ms - 25;
        tls13_resumption_ticket mixed_unknown_sha384_ticket;
        mixed_unknown_sha384_ticket.identity = binary_t{0x51, 0x52, 0x53};
        mixed_unknown_sha384_ticket.psk = binary_t(48, 0x56);
        mixed_unknown_sha384_ticket.version = static_cast<uint16>(tls1_3);
        mixed_unknown_sha384_ticket.cipher_suite = 0x1302;
        mixed_unknown_sha384_ticket.lifetime = 3600;
        mixed_unknown_sha384_ticket.timestamp = mixed_now_ms - 25;
        tls13_resumption_ticket mixed_sha384_ticket;
        mixed_sha384_ticket.identity = binary_t{0x41, 0x42, 0x43};
        mixed_sha384_ticket.psk = binary_t(48, 0x55);
        mixed_sha384_ticket.version = static_cast<uint16>(tls1_3);
        mixed_sha384_ticket.cipher_suite = 0x1302;
        mixed_sha384_ticket.lifetime = 3600;
        mixed_sha384_ticket.timestamp = mixed_now_ms - 25;
        tls13_resumption_ticket mixed_sha256_ticket_late = mixed_sha256_ticket;
        mixed_sha256_ticket_late.identity = binary_t{0x61, 0x62, 0x63};
        mixed_client.store_resumption_ticket(mixed_sha256_ticket);
        mixed_client.store_resumption_ticket(mixed_unknown_sha384_ticket);
        mixed_client.store_resumption_ticket(mixed_sha384_ticket);
        mixed_client.store_resumption_ticket(mixed_sha256_ticket_late);

        // Preserve the exact ClientHello1 offer snapshot. ClientHello2 must be
        // rebuilt from this emitted order, not from the mutable ticket cache.
        // This exercises the production HRR snapshot-filtering path.
        std::vector<tls13_offered_psk> mixed_original_offered_psks;
        auto remember_mixed_ticket = [&](const tls13_resumption_ticket& ticket) -> void {
            tls13_offered_psk offered;
            offered.ticket = ticket;
            mixed_original_offered_psks.emplace_back(std::move(offered));
        };
        remember_mixed_ticket(mixed_sha256_ticket);
        remember_mixed_ticket(mixed_unknown_sha384_ticket);
        remember_mixed_ticket(mixed_sha384_ticket);
        remember_mixed_ticket(mixed_sha256_ticket_late);
        mixed_client.set_offered_psks(mixed_original_offered_psks);

        // Model the ordered identities retained from ClientHello1. The first
        // and last tickets are hash-incompatible with the HRR suite. The
        // unknown SHA-384 identity remains in ClientHello2 ahead of the
        // server-known SHA-384 ticket, which must therefore be selected as
        // wire identity index one.
        const binary_t mixed_original_identity_snapshot = {0x00, 0x03, 0x31, 0x32, 0x33, 0x00, 0x03, 0x51, 0x52, 0x53,
                                                           0x00, 0x03, 0x41, 0x42, 0x43, 0x00, 0x03, 0x61, 0x62, 0x63};
        mixed_protection.get_secrets().assign(tls_secret_t::client_hello_psk_identities, mixed_original_identity_snapshot);
        tls_handshake_client_hello mixed_modes_template(&mixed_client);
        tls_extension_psk_key_exchange_modes mixed_expected_modes(&mixed_modes_template);
        mixed_expected_modes.add(0);
        mixed_expected_modes.add(1);
        binary_t mixed_expected_modes_wire;
        ret = mixed_expected_modes.write(from_client, mixed_expected_modes_wire);
        _test_case.test(ret, __FUNCTION__, "encode the original PSK modes for a mixed-hash ticket cache");
        if (errorcode_t::success == ret) {
            mixed_protection.get_secrets().assign(tls_secret_t::client_hello_psk_modes, mixed_expected_modes_wire);

            auto mixed_hello = new tls_handshake_client_hello(&mixed_client);
            mixed_hello->add_ciphersuite(0x1301);
            mixed_hello->add_ciphersuite(0x1302);
            auto mixed_versions = new tls_extension_client_supported_versions(mixed_hello);
            mixed_versions->add(tls1_3);
            mixed_hello->get_extensions().add(mixed_versions);
            auto mixed_groups = new tls_extension_supported_groups(mixed_hello);
            mixed_groups->add("x25519");
            mixed_hello->get_extensions().add(mixed_groups);
            auto mixed_key_share = new tls_extension_client_key_share(mixed_hello);
            mixed_hello->get_extensions().add(mixed_key_share);
            auto mixed_modes = new tls_extension_psk_key_exchange_modes(mixed_hello);
            mixed_modes->add(0);
            mixed_modes->add(1);
            mixed_hello->get_extensions().add(mixed_modes);
            mixed_hello->get_extensions().add(new tls_extension_early_data(mixed_hello));
            auto mixed_psk = new tls_extension_client_psk(mixed_hello);
            mixed_hello->get_extensions().add(mixed_psk);

            auto mixed_tlsadvisor = tls_advisor::get_instance();
            ret = mixed_key_share->add(static_cast<tls_group_t>(mixed_tlsadvisor->valueof_group("x25519")));
            _test_case.test(ret, __FUNCTION__, "generate a fresh ClientHello2 key share for the mixed-hash ticket cache");
            if (errorcode_t::success == ret) {
                tls_record_handshake mixed_hello_record(&mixed_client);
                mixed_hello_record << mixed_hello;
                binary_t mixed_hello_wire;
                ret = mixed_hello_record.write(from_client, mixed_hello_wire);
                _test_case.test(ret, __FUNCTION__, "serialize ClientHello2 with mixed SHA-256 and SHA-384 cached tickets");
                if (errorcode_t::success == ret) {
                    const auto& mixed_identities = mixed_psk->get_identities();
                    const auto mixed_offered_tickets = mixed_client.get_offered_resumption_tickets();
                    const auto mixed_offered_psks = mixed_client.get_offered_psks();
                    _test_case.assert(tls_flow_t::hello_retry_request == mixed_protection.get_flow(), __FUNCTION__,
                                      "retain HRR flow when compatible tickets remain after filtering");
                    _test_case.assert(2 == mixed_psk->get_identity_count(), __FUNCTION__,
                                      "retain both SHA-384 identities after filtering the incompatible SHA-256 tickets");
                    _test_case.assert((2 == mixed_identities.size()) && (mixed_unknown_sha384_ticket.identity == mixed_identities[0]) &&
                                          (mixed_sha384_ticket.identity == mixed_identities[1]),
                                      __FUNCTION__, "preserve the unknown SHA-384 identity before the server-known compatible ticket");
                    _test_case.assert((2 == mixed_offered_tickets.size()) && (mixed_unknown_sha384_ticket.identity == mixed_offered_tickets[0].identity) &&
                                          (mixed_sha384_ticket.identity == mixed_offered_tickets[1].identity),
                                      __FUNCTION__, "align the offered-ticket snapshot with both filtered ClientHello2 identities");
                    _test_case.assert((2 == mixed_offered_psks.size()) && (false == mixed_offered_psks[0].external) && (false == mixed_offered_psks[1].external) &&
                                          (mixed_unknown_sha384_ticket.identity == mixed_offered_psks[0].ticket.identity) &&
                                          (mixed_sha384_ticket.identity == mixed_offered_psks[1].ticket.identity),
                                      __FUNCTION__, "align the unified offered-PSK snapshot with the filtered ClientHello2 wire identities");
                    _test_case.assert(true == clienthello2_has_extension(mixed_hello_wire, 0x0029), __FUNCTION__,
                                      "retain pre_shared_key when at least one ticket matches the HRR-selected hash");
                    _test_case.assert(false == clienthello2_has_extension(mixed_hello_wire, 0x002a), __FUNCTION__,
                                      "omit early_data from ClientHello2 even when a compatible PSK remains");

                    // Scenario under test: ClientHello2 may omit an identity whose ticket
                    // hash remains compatible with the HRR-selected cipher suite. The server
                    // remembers an additional SHA-384 identity from ClientHello1, but the
                    // ClientHello2 writer legitimately omits it while preserving order.
                    test_tls13_hrr_mixed_cache_accepts_compatible_identity_omission(ret, mixed_now_ms, mixed_sha256_ticket, mixed_sha384_ticket, mixed_sha256_ticket_late,
                                                                                    mixed_expected_modes_wire, mixed_transcript_prefix, mixed_hello_wire);

                    // A genuine identity reordering must be rejected only after
                    // the reordered ClientHello2's binders have been verified.
                    // Use an isolated client so this negative test cannot mutate
                    // the mixed-cache client used by the following ServerHello test.
                    test_tls13_hrr_mixed_cache_rejects_identity_reordering(ret, mixed_sha384_ticket, mixed_unknown_sha384_ticket, mixed_expected_modes_wire,
                                                                           mixed_original_identity_snapshot, mixed_transcript_prefix);

                    // A different post-binder validation failure must perform the same
                    // rollback. Here ClientHello2 changes psk_key_exchange_modes:
                    // its PSK binder is valid, but the extension differs from ClientHello1.
                    test_tls13_hrr_mixed_cache_rejects_changed_psk_modes(ret, mixed_now_ms, mixed_sha256_ticket, mixed_sha256_ticket_late, mixed_sha384_ticket,
                                                                         mixed_original_identity_snapshot, mixed_transcript_prefix, mixed_hello_wire);

                    // Verify the filtered ClientHello2 at the peer as well.
                    // The server retains its expired SHA-256 tickets around the valid SHA-384
                    // ticket, while ClientHello2 retains an unknown SHA-384 identity
                    // before the known one. The server must select wire index one.
                    tls_session mixed_server;
                    mixed_server.set_type(session_type_t::tls);
                    auto& mixed_server_protection = mixed_server.get_tls_protection();
                    mixed_server_protection.set_tls_version(tls1_3);
                    mixed_server_protection.set_cipher_suite(0x1302);
                    mixed_server_protection.set_flow(tls_flow_t::hello_retry_request);
                    mixed_server.get_keyvalue().set(session_tls_version, tls1_3);
                    mixed_server.update_session_status(session_status_server_finished);
                    mixed_server.update_session_status(session_status_client_finished);
                    mixed_server.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
                    mixed_server.get_session_info(from_server).set_status(tls_handshake_type_t::finished);
                    tls13_resumption_ticket expired_mixed_sha256_ticket = mixed_sha256_ticket;
                    expired_mixed_sha256_ticket.timestamp = mixed_now_ms - (static_cast<uint64>(expired_mixed_sha256_ticket.lifetime) * 1000 + 1000);
                    tls13_resumption_ticket expired_mixed_sha256_ticket_middle = expired_mixed_sha256_ticket;
                    expired_mixed_sha256_ticket_middle.identity = binary_t{0x21, 0x22, 0x23};
                    tls13_resumption_ticket expired_mixed_sha256_ticket_late = mixed_sha256_ticket_late;
                    expired_mixed_sha256_ticket_late.timestamp = mixed_now_ms - (static_cast<uint64>(expired_mixed_sha256_ticket_late.lifetime) * 1000 + 1000);
                    // Place two expired entries before and one after the valid
                    // ticket. The valid ticket is cache index two, but its
                    // selected_identity remains ClientHello2 wire index one.
                    mixed_server.store_resumption_ticket(expired_mixed_sha256_ticket);
                    mixed_server.store_resumption_ticket(expired_mixed_sha256_ticket_middle);
                    mixed_server.store_resumption_ticket(mixed_sha384_ticket);
                    mixed_server.store_resumption_ticket(expired_mixed_sha256_ticket_late);
                    auto mixed_server_cache_before = mixed_server.get_resumption_tickets();
                    _test_case.assert((4 == mixed_server_cache_before.size()) && (mixed_sha384_ticket.identity == mixed_server_cache_before[2].identity), __FUNCTION__,
                                      "place the selected SHA-384 ticket at server-cache index two before ClientHello2 filtering");
                    // The server's ClientHello1 processing records the original
                    // ordered PSK identities. Restore that state before parsing
                    // ClientHello2 so the HRR filter can validate its subsequence.
                    mixed_server_protection.get_secrets().assign(tls_secret_t::client_hello_psk_identities, mixed_original_identity_snapshot);
                    mixed_server_protection.get_secrets().assign(tls_secret_t::client_hello_psk_modes, mixed_expected_modes_wire);
                    mixed_server_protection.get_secrets().assign(tls_secret_t::hello_retry_request_transcript_prefix, mixed_transcript_prefix);
                    ret = mixed_server_protection.reset_transcript_hash(&mixed_server);
                    _test_case.test(ret, __FUNCTION__, "reset the mixed-cache server transcript for the final ServerHello");
                    ret = mixed_server_protection.update_transcript_hash(&mixed_server, mixed_transcript_prefix.data(), mixed_transcript_prefix.size());
                    _test_case.test(ret, __FUNCTION__, "seed the mixed-cache server transcript with message_hash and HelloRetryRequest");

                    tls_records mixed_server_records;
                    ret = mixed_server_records.read(&mixed_server, from_client, mixed_hello_wire);
                    _test_case.test(ret, __FUNCTION__, "validate the filtered mixed-cache ClientHello2 binder on the server");
                    if (errorcode_t::success == ret) {
                        _test_case.assert(2 == mixed_server.get_keyvalue().get(session_client_psk_identity_count), __FUNCTION__,
                                          "parse both retained identities from the filtered ClientHello2");
                        _test_case.assert(1 == mixed_server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                                          "map the server-known SHA-384 ticket to ClientHello2 wire identity one, not its cache index");
                        _test_case.assert(0x1302 == mixed_server.get_keyvalue().get(session_server_psk_ticket_cipher_suite), __FUNCTION__,
                                          "retain the selected SHA-384 ticket's original cipher suite");
                        auto mixed_server_remaining_tickets = mixed_server.get_resumption_tickets();
                        _test_case.assert(1 == mixed_server_remaining_tickets.size(), __FUNCTION__,
                                          "prune both expired SHA-256 tickets surrounding the valid cache entry after HRR");
                        if (1 == mixed_server_remaining_tickets.size()) {
                            _test_case.assert(mixed_sha384_ticket.identity == mixed_server_remaining_tickets.front().identity, __FUNCTION__,
                                              "retain the valid SHA-384 ticket selected by filtered ClientHello2 identity one");
                        }
                        binary_t expected_mixed_early_secret;
                        ret = mixed_server_protection.calc_resumption_early_secret(binary_t(48, 0x55), expected_mixed_early_secret);
                        _test_case.test(ret, __FUNCTION__, "independently derive the SHA-384 early secret from the retained ticket PSK");
                        if (errorcode_t::success == ret) {
                            _test_case.assert(expected_mixed_early_secret == mixed_server_protection.get_secrets().get(tls_secret_t::resumption_early), __FUNCTION__,
                                              "derive the early secret from the SHA-384 ticket selected at filtered identity one");
                        }
                        _test_case.assert(tls_flow_t::hello_retry_request == mixed_server_protection.get_flow(), __FUNCTION__,
                                          "retain HRR flow after validating the filtered ClientHello2 binder");

                        // Complete the final ServerHello with the nonzero
                        // selected_identity. This checks that the client uses
                        // its offered-ticket snapshot at wire index one when
                        // deriving the PSK+DHE key schedule.
                        auto mixed_server_hello = new tls_handshake_server_hello(&mixed_server);
                        ret = mixed_server_hello->set_cipher_suite(0x1302);
                        _test_case.test(ret, __FUNCTION__, "select the SHA-384 suite for the mixed-cache PSK handshake");
                        if (errorcode_t::success == ret) {
                            auto mixed_server_versions = new tls_extension_server_supported_versions(mixed_server_hello);
                            mixed_server_versions->set(tls1_3);
                            mixed_server_hello->get_extensions().add(mixed_server_versions);

                            auto mixed_server_key_share = new tls_extension_server_key_share(mixed_server_hello);
                            ret = mixed_server_key_share->add_keyshare();
                            _test_case.test(ret, __FUNCTION__, "generate the server DHE share for the nonzero PSK identity");
                            if (errorcode_t::success == ret) {
                                mixed_server_hello->get_extensions().add(mixed_server_key_share);
                                auto mixed_server_psk = new tls_extension_server_psk(mixed_server_hello);
                                mixed_server_psk->set_selected_identity(1);
                                mixed_server_hello->get_extensions().add(mixed_server_psk);

                                tls_record_handshake mixed_server_hello_record(&mixed_server);
                                mixed_server_hello_record << mixed_server_hello;
                                binary_t mixed_server_hello_wire;
                                ret = mixed_server_hello_record.write(from_server, mixed_server_hello_wire);
                                _test_case.test(ret, __FUNCTION__, "derive and serialize ServerHello selecting filtered identity one");
                                if (errorcode_t::success == ret) {
                                    _test_case.assert(1 == mixed_server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                                                      "retain selected_identity one through the server PSK+DHE key schedule");
                                    _test_case.assert(!mixed_server_protection.get_secrets().get(tls_secret_t::shared_secret).empty(), __FUNCTION__,
                                                      "use the ClientHello2 key share with the selected PSK");

                                    tls_records mixed_client_server_hello_records;
                                    ret = mixed_client_server_hello_records.read(&mixed_client, from_server, mixed_server_hello_wire);
                                    _test_case.test(ret, __FUNCTION__, "accept the ServerHello selecting the second filtered PSK identity");
                                    if (errorcode_t::success == ret) {
                                        auto& mixed_client_protection = mixed_client.get_tls_protection();
                                        auto& server_secrets = mixed_server_protection.get_secrets();
                                        auto& client_secrets = mixed_client_protection.get_secrets();
                                        _test_case.assert(1 == mixed_client.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                                                          "retain selected_identity one on the client");
                                        _test_case.assert(expected_mixed_early_secret == client_secrets.get(tls_secret_t::early_secret), __FUNCTION__,
                                                          "restore the second offered ticket's PSK for the client Early Secret");
                                        _test_case.assert(server_secrets.get(tls_secret_t::early_secret) == client_secrets.get(tls_secret_t::early_secret), __FUNCTION__,
                                                          "derive matching PSK Early Secrets for selected identity one");
                                        _test_case.assert(server_secrets.get(tls_secret_t::shared_secret) == client_secrets.get(tls_secret_t::shared_secret),
                                                          __FUNCTION__, "derive matching DHE shared secrets for selected identity one");
                                        _test_case.assert(server_secrets.get(tls_secret_t::handshake) == client_secrets.get(tls_secret_t::handshake), __FUNCTION__,
                                                          "derive matching PSK+DHE handshake secrets for selected identity one");
                                        _test_case.assert(server_secrets.get(tls_secret_t::c_hs_traffic) == client_secrets.get(tls_secret_t::c_hs_traffic), __FUNCTION__,
                                                          "derive matching client handshake traffic secrets for selected identity one");
                                        _test_case.assert(server_secrets.get(tls_secret_t::s_hs_traffic) == client_secrets.get(tls_secret_t::s_hs_traffic), __FUNCTION__,
                                                          "derive matching server handshake traffic secrets for selected identity one");
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
