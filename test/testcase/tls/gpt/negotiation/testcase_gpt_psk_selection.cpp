/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_selection.cpp
 * @author GPT
 * @desc   TLS 1.3 PSK selection invariants and unusable-offer fallback.
 */

#include <chrono>

#include "testcase_gpt_common.hpp"

static void test_tls13_server_rejects_unoffered_psk_modes_on_write(const char* function_name) {
    // Scenario under test: TLS 1.3 server-side PSK selection must match the ClientHello offer.
    // Action: attempt ServerHello and HelloRetryRequest serialization with unsupported modes, identity, or extension combinations.
    // Expected: reject every unoffered or invalid PSK selection without emitting ServerHello.
    auto assert_rejected = [&](uint8 offered_modes, bool include_key_share, uint16 selected_identity, bool include_server_modes_extension, bool hello_retry_request,
                               const char* description, bool cert_with_extern_psk_offered = false) {
        tls_session server;
        server.set_type(session_type_t::tls);
        auto& protection = server.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        server.update_session_status(session_status_client_hello);
        server.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);

        auto& kv = server.get_keyvalue();
        kv.set(session_client_psk_identity_count, 1);
        kv.set(session_client_psk_modes_present, 1);
        kv.set(session_client_psk_modes, offered_modes);
        kv.set(session_client_cert_with_extern_psk_offered, cert_with_extern_psk_offered ? 1 : 0);

        auto server_hello = new tls_handshake_server_hello(&server);
        server_hello->set_cipher_suite(0x1301);
        if (hello_retry_request) {
            const binary_t hrr_random = {0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
                                         0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};
            server_hello->set_random(hrr_random);
        }
        auto versions = new tls_extension_server_supported_versions(server_hello);
        versions->set(tls1_3);
        server_hello->get_extensions().add(versions);

        auto psk = new tls_extension_server_psk(server_hello);
        psk->set_selected_identity(selected_identity);
        server_hello->get_extensions().add(psk);

        if (include_key_share) {
            server_hello->get_extensions().add(new tls_extension_server_key_share(server_hello));
        }
        if (include_server_modes_extension) {
            auto modes = new tls_extension_psk_key_exchange_modes(server_hello);
            modes->add(0);
            server_hello->get_extensions().add(modes);
        }

        tls_record_handshake record(&server);
        record << server_hello;
        binary_t wire;
        return_t ret = record.write(from_server, wire);
        _test_case.assert(errorcode_t::bad_request == ret, function_name, description);
        _test_case.assert(wire.empty(), function_name, "do not emit a ServerHello with an invalid PSK selection");
    };

    assert_rejected(0x01, true, 0, false, false, "reject psk_dhe_ke when the ClientHello offered only psk_ke");
    assert_rejected(0x02, false, 0, false, false, "reject psk_ke when the ClientHello offered only psk_dhe_ke");
    assert_rejected(0x04, true, 0, false, false, "reject PSK selection when the ClientHello offered only an unknown mode");
    assert_rejected(0x01, false, 1, false, false, "reject a server selected_identity outside the ClientHello identity list");
    assert_rejected(0x01, false, 0, true, false, "reject the ClientHello-only psk_key_exchange_modes extension in ServerHello");
    assert_rejected(0x01, false, 0, false, true, "reject a PSK selection in HelloRetryRequest");
    assert_rejected(0x03, false, 0, false, false, "reject psk_ke selection when type 33 requires psk_dhe_ke", true);
}

static void test_tls13_server_rejects_mismatched_selected_psk_identity(const char* function_name) {
    // Scenario under test: TLS 1.3 ServerHello selected_identity must match the validated binder identity.
    // Action: configure an in-range but different selected_identity than the identity whose binder was validated.
    // Expected: reject the mismatch and emit no ServerHello.
    // The server may only select the identity whose binder it actually
    // validated. An in-range but different identity would make the peer and
    // server derive the handshake keys from different PSKs.
    {
        tls_session mismatched_server;
        mismatched_server.set_type(session_type_t::tls);
        auto& protection = mismatched_server.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        mismatched_server.update_session_status(session_status_client_hello);
        mismatched_server.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);

        auto& kv = mismatched_server.get_keyvalue();
        kv.set(session_client_psk_identity_count, 2);
        kv.set(session_client_psk_modes_present, 1);
        kv.set(session_client_psk_modes, 0x01);           // psk_ke
        kv.set(session_server_psk_selected_identity, 1);  // binder validated identity one

        auto server_hello = new tls_handshake_server_hello(&mismatched_server);
        server_hello->set_cipher_suite(0x1301);
        auto versions = new tls_extension_server_supported_versions(server_hello);
        versions->set(tls1_3);
        server_hello->get_extensions().add(versions);
        auto psk = new tls_extension_server_psk(server_hello);
        psk->set_selected_identity(0);  // in range, but not the validated identity
        server_hello->get_extensions().add(psk);

        tls_record_handshake record(&mismatched_server);
        record << server_hello;
        binary_t wire;
        return_t ret = record.write(from_server, wire);
        _test_case.assert(errorcode_t::bad_request == ret, function_name, "reject an in-range ServerHello identity different from the validated PSK binder");
        _test_case.assert(wire.empty(), function_name, "do not emit a ServerHello that selects a different PSK than the validated binder");
    }
}

static void test_tls13_rejects_server_sent_psk_modes_extension(const char* function_name) {
    // Scenario under test: psk_key_exchange_modes is ClientHello-only.
    // Action: parse psk_key_exchange_modes from a server-originated ServerHello.
    // Expected: reject the extension with fatal illegal_parameter.
    // The extension is ClientHello-only. Verify the receive-side guard as
    // well as the server writer checks above: a peer must not send it in
    // ServerHello, even when no PSK selection is present.
    {
        tls_session client;
        client.set_type(session_type_t::tls);
        tls_handshake_server_hello server_hello(&client);
        tls_extension_psk_key_exchange_modes invalid_modes(&server_hello);
        const binary_t invalid_server_modes_wire{0x00, 0x2d, 0x00, 0x02, 0x01, 0x00};
        size_t invalid_server_modes_pos = 0;
        return_t ret = invalid_modes.read(from_server, invalid_server_modes_wire.data(), invalid_server_modes_wire.size(), invalid_server_modes_pos);
        _test_case.assert(errorcode_t::bad_format == ret, function_name, "reject psk_key_exchange_modes received in ServerHello");
        size_t illegal_parameter_count = 0;
        illegal_parameter_count = test_count_fatal_alert(client, from_server, tls_alertdesc_t::illegal_parameter);
        _test_case.assert(1 == illegal_parameter_count, function_name, "report fatal illegal_parameter for a server-sent psk_key_exchange_modes extension");
    }
}

static void test_tls13_client_rejects_invalid_server_psk_selection(const char* function_name) {
    // Scenario under test: TLS 1.3 client validates the server's PSK selection independently.
    // Action: parse ServerHello with unsupported mode, out-of-range identity, or mismatched PSK hash.
    // Expected: reject the peer selection and leave selected identity and key-exchange mode uncommitted.
    // The client must independently validate a received ServerHello PSK
    // selection. Server-side serialization checks cannot protect a client
    // connected to a non-conforming or malicious peer.
    auto assert_client_rejects = [&](uint16 selected_identity, uint8 offered_modes, const char* description, bool mismatched_hash) {
        tls_session client;
        client.set_type(session_type_t::tls);
        auto& protection = client.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        protection.get_protection_context().add_cipher_suite(0x1301).add_supported_version(tls1_3);
        client.update_session_status(session_status_client_hello);
        client.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);

        const tls_cipher_suite_t* suite = tls_advisor::get_instance()->hintof_cipher_suite(0x1301);
        const tls_cipher_suite_t* hash_suite = tls_advisor::get_instance()->hintof_cipher_suite(mismatched_hash ? 0x1302 : 0x1301);
        _test_case.assert(nullptr != suite && nullptr != hash_suite, function_name, "resolve the ServerHello and offered PSK hash suites");
        if (nullptr == suite || nullptr == hash_suite) {
            return;
        }
        auto& kv = client.get_keyvalue();
        kv.set(session_client_psk_identity_count, 1);
        kv.set(session_client_psk_modes_present, 1);
        kv.set(session_client_psk_modes, offered_modes);
        kv.set(session_client_psk_hash, static_cast<uint16>(hash_suite->mac));

        // ServerHello with supported_versions and pre_shared_key only.
        // The selected identity is supplied by the peer; no key_share means
        // the server is claiming psk_ke.
        binary_t wire = {0x16,
                         0x03,
                         0x03,
                         0x00,
                         0x38,  // TLS Handshake record, 56-byte payload
                         0x02,
                         0x00,
                         0x00,
                         0x34,  // ServerHello, 52-byte body
                         0x03,
                         0x03,  // legacy_version
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x42,
                         0x00,  // legacy_session_id_echo
                         0x13,
                         0x01,  // TLS_AES_128_GCM_SHA256
                         0x00,  // legacy_compression_method
                         0x00,
                         0x0c,  // extensions length
                         0x00,
                         0x2b,
                         0x00,
                         0x02,
                         0x03,
                         0x04,  // supported_versions = TLS 1.3
                         0x00,
                         0x29,
                         0x00,
                         0x02,
                         static_cast<byte_t>(selected_identity >> 8),
                         static_cast<byte_t>(selected_identity)};

        tls_records records;
        return_t ret = records.read(&client, from_server, wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, function_name, description);
        size_t illegal_parameter_count = 0;
        illegal_parameter_count = test_count_fatal_alert(client, from_server, tls_alertdesc_t::illegal_parameter);
        _test_case.assert(1 == illegal_parameter_count, function_name, "report fatal illegal_parameter for the invalid peer PSK selection");
        _test_case.assert(0xffff == client.get_keyvalue().get(session_server_psk_selected_identity), function_name,
                          "do not commit selected_identity when the ServerHello PSK selection is invalid");
        _test_case.assert(0xffff == client.get_keyvalue().get(session_server_psk_key_exchange_mode), function_name,
                          "do not commit the PSK key-exchange mode when the ServerHello PSK selection is invalid");
    };

    assert_client_rejects(0, 0x02, "reject psk_ke when the client offered only psk_dhe_ke", false);
    assert_client_rejects(1, 0x01, "reject a ServerHello selected_identity outside the client's offered identity vector", false);
    assert_client_rejects(0, 0x01, "reject a selected PSK whose hash differs from the ServerHello cipher suite", true);
}

static void test_tls13_server_rejects_unoffered_psk_mode() {
    // Scenario under test: TLS 1.3 server and client reject unoffered PSK selections.
    // Action: exercise server serialization, extension direction, and client ServerHello validation.
    // Expected: reject unsupported or inconsistent PSK selections before key establishment.
    _test_case.begin("TLS 1.3 server does not serialize an unoffered PSK selection");

    test_tls13_server_rejects_unoffered_psk_modes_on_write(__FUNCTION__);
    test_tls13_server_rejects_mismatched_selected_psk_identity(__FUNCTION__);
    test_tls13_rejects_server_sent_psk_modes_extension(__FUNCTION__);
    test_tls13_client_rejects_invalid_server_psk_selection(__FUNCTION__);
}

static void test_tls13_server_hello_rejects_unoffered_cipher_suite() {
    // Scenario under test: TLS 1.3 ServerHello must select a ClientHello-offered cipher suite.
    // Action: parse ServerHello selecting a cipher suite absent from the client's offer.
    // Expected: reject a ServerHello selecting an unoffered TLS 1.3 cipher suite.
    _test_case.begin("TLS 1.3 ServerHello must select a ClientHello-offered cipher suite");

    {
        tls_session client;
        client.set_type(session_type_t::tls);
        auto& protection = client.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        protection.get_protection_context().add_cipher_suite(0x1301).add_supported_version(tls1_3);
        client.update_session_status(session_status_client_hello);
        client.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);

        // ServerHello selects TLS_CHACHA20_POLY1305_SHA256 (0x1303), which
        // shares SHA-256 with the offered 0x1301 suite but was not offered.
        // The suite/hash match must not hide the missing offer.
        binary_t wire = {
            0x16, 0x03, 0x03, 0x00, 0x32,  // TLS Handshake record, 50-byte payload
            0x02, 0x00, 0x00, 0x2e,        // ServerHello, 46-byte body
            0x03, 0x03,                    // legacy_version
            0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
            0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
            0x00,                               // legacy_session_id_echo
            0x13, 0x03,                         // unoffered cipher suite
            0x00,                               // legacy_compression_method
            0x00, 0x06,                         // extensions length
            0x00, 0x2b, 0x00, 0x02, 0x03, 0x04  // supported_versions = TLS 1.3
        };

        tls_records records;
        return_t ret = records.read(&client, from_server, wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a ServerHello selecting an unoffered TLS 1.3 cipher suite");
        size_t illegal_parameter_count = 0;
        illegal_parameter_count = test_count_fatal_alert(client, from_server, tls_alertdesc_t::illegal_parameter);
        _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "report exactly one fatal illegal_parameter for an unoffered cipher suite");
    }

    {
        tls_session server;
        server.set_type(session_type_t::tls);
        auto& protection = server.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1303);
        protection.get_protection_context().add_cipher_suite(0x1301);
        server.update_session_status(session_status_client_hello);
        server.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);

        auto server_hello = new tls_handshake_server_hello(&server);
        server_hello->set_cipher_suite(0x1303);
        auto versions = new tls_extension_server_supported_versions(server_hello);
        versions->set(tls1_3);
        server_hello->get_extensions().add(versions);

        tls_record_handshake record(&server);
        record << server_hello;
        binary_t wire;
        return_t ret = record.write(from_server, wire);
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "refuse to serialize a ServerHello selecting an unoffered cipher suite");
        _test_case.assert(wire.empty(), __FUNCTION__, "do not emit a ServerHello with an unoffered cipher suite");
    }

    {
        tls_session server;
        server.set_type(session_type_t::tls);
        auto& protection = server.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1302);  // SHA-384 suite
        protection.get_protection_context().add_cipher_suite(0x1302);
        server.update_session_status(session_status_client_hello);
        server.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
        server.get_keyvalue().set(session_client_psk_identity_count, 1);
        server.get_keyvalue().set(session_client_psk_modes_present, 1);
        server.get_keyvalue().set(session_client_psk_modes, 1);  // psk_ke
        server.get_keyvalue().set(session_server_psk_selected_identity, 0);
        server.get_keyvalue().set(session_server_psk_ticket_cipher_suite, 0x1301);  // SHA-256 ticket

        auto server_hello = new tls_handshake_server_hello(&server);
        server_hello->set_cipher_suite(0x1302);
        auto versions = new tls_extension_server_supported_versions(server_hello);
        versions->set(tls1_3);
        server_hello->get_extensions().add(versions);
        auto selected_psk = new tls_extension_server_psk(server_hello);
        selected_psk->set_selected_identity(0);
        server_hello->get_extensions().add(selected_psk);

        tls_record_handshake record(&server);
        record << server_hello;
        binary_t wire;
        return_t ret = record.write(from_server, wire);
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "refuse a PSK selection when the ServerHello suite uses a different hash");
        _test_case.assert(wire.empty(), __FUNCTION__, "do not emit a ServerHello with a PSK hash mismatch");
    }

    {
        tls_session client;
        client.set_type(session_type_t::tls);
        auto& protection = client.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        protection.set_flow(tls_flow_t::hello_retry_request);
        protection.get_protection_context().add_cipher_suite(0x1301).add_cipher_suite(0x1302);
        client.update_session_status(session_status_client_hello);
        client.update_session_status(session_status_hello_retry_request);
        client.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);

        // 0x1302 was offered in ClientHello2, but HRR selected 0x1301.
        // The final ServerHello must retain the HRR-selected suite.
        binary_t wire = {0x16, 0x03, 0x03, 0x00, 0x32, 0x02, 0x00, 0x00, 0x2e, 0x03, 0x03, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
                         0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
                         0x42, 0x42, 0x42, 0x42, 0x42, 0x00, 0x13, 0x02, 0x00, 0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04};

        tls_records records;
        return_t ret = records.read(&client, from_server, wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__,
                          "reject a final ServerHello that changes the HRR-selected suite even when the suite was offered");
        size_t illegal_parameter_count = test_count_fatal_alert(client, from_server, tls_alertdesc_t::illegal_parameter);
        _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "report exactly one fatal illegal_parameter for an HRR cipher-suite change");
        _test_case.assert(0x1301 == protection.get_cipher_suite(), __FUNCTION__, "preserve the HRR-selected cipher suite after rejecting a changed final selection");
    }
}

static void test_tls13_client_suppresses_unusable_initial_psk_offer() {
    // Scenario under test: TLS 1.3 client suppresses an unusable initial PSK offer.
    // Action: omit PSK when no cached identity is usable in the initial ClientHello.
    // Expected: record zero PSK identities when the initial PSK extension is suppressed.
    _test_case.begin("TLS 1.3 client suppresses an unusable initial PSK offer");

    const uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    struct test_case {
        uint16 ticket_suite;
        uint64 ticket_age_ms;
        const char* description;
    };
    const std::array<test_case, 2> cases = {
        {{0x1301, 8ULL * 24 * 60 * 60 * 1000, "expired cached ticket"}, {0x1302, 25, "ticket whose hash is not offered by ClientHello"}}};

    for (const auto& item : cases) {
        tls_session client;
        client.set_type(session_type_t::tls);
        auto& protection = client.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        client.get_keyvalue().set(session_tls_version, tls1_3);
        client.update_session_status(session_status_server_finished);
        client.update_session_status(session_status_client_finished);
        client.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
        client.get_session_info(from_server).set_status(tls_handshake_type_t::finished);

        tls13_resumption_ticket ticket;
        ticket.identity = binary_t{0x51, 0x52, 0x53};
        ticket.psk = binary_t((0x1302 == item.ticket_suite) ? 48 : 32, 0x5a);
        ticket.cipher_suite = item.ticket_suite;
        ticket.lifetime = 3600;
        ticket.timestamp = now_ms - item.ticket_age_ms;
        ticket.age_add = 0x10203040;
        client.store_resumption_ticket(ticket);

        auto hello = new tls_handshake_client_hello(&client);
        hello->add_ciphersuite(0x1301);
        auto versions = new tls_extension_client_supported_versions(hello);
        versions->add(tls1_3);
        hello->get_extensions().add(versions);
        auto modes = new tls_extension_psk_key_exchange_modes(hello);
        modes->add(1);  // psk_dhe_ke
        hello->get_extensions().add(modes);
        hello->get_extensions().add(new tls_extension_early_data(hello));
        auto psk = new tls_extension_client_psk(hello);
        hello->get_extensions().add(psk);

        tls_record_handshake record(&client);
        record << hello;
        binary_t wire;
        return_t ret = record.write(from_client, wire);
        _test_case.test(ret, __FUNCTION__, item.description);
        if (errorcode_t::success != ret) {
            continue;
        }

        _test_case.assert(psk->is_suppressed(), __FUNCTION__, "omit PSK when no cached identity is usable in the initial ClientHello");
        _test_case.assert(0 == client.get_keyvalue().get(session_client_psk_identity_count), __FUNCTION__,
                          "record zero PSK identities when the initial PSK extension is suppressed");
        _test_case.assert(client.get_offered_resumption_tickets().empty(), __FUNCTION__, "do not retain a ticket offer snapshot when no PSK identity was serialized");
        _test_case.assert(tls_flow_t::one_rtt == protection.get_flow(), __FUNCTION__,
                          "continue with the full-handshake flow after suppressing the unusable initial PSK offer");
    }
}

static void test_tls13_hrr_mixed_ticket_cache_selected_identity() {
    // Scenario: ClientHello1 offers SHA-384 then SHA-256 tickets; HRR fixes SHA-256.
    // Action: build ClientHello2 from the original offer and process it on the server.
    // Expected: omit the incompatible first identity, retain the second, and use
    //           selected_identity=0 because the index is relative to ClientHello2.
    _test_case.begin("TLS 1.3 HRR filters a mixed ticket cache and remaps selected_identity to ClientHello2");

    openssl_digest digest;
    binary_t empty;
    binary_t empty_hash;
    return_t ret = digest.digest("sha256", empty, empty_hash);
    _test_case.test(ret, __FUNCTION__, "prepare the initial empty transcript hash");
    if (errorcode_t::success != ret) {
        return;
    }

    const uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    const binary_t sha384_identity{0xa1, 0xa2, 0xa3};
    const binary_t sha256_identity{0xb1, 0xb2, 0xb3};

    tls13_resumption_ticket sha384_ticket;
    sha384_ticket.identity = sha384_identity;
    sha384_ticket.psk = binary_t(48, 0x38);
    sha384_ticket.cipher_suite = 0x1302;
    sha384_ticket.version = static_cast<uint16>(tls1_3);
    sha384_ticket.lifetime = 3600;
    sha384_ticket.age_add = 0x10203040;
    sha384_ticket.timestamp = now_ms - 25;

    tls13_resumption_ticket sha256_ticket;
    sha256_ticket.identity = sha256_identity;
    sha256_ticket.psk = binary_t(32, 0x25);
    sha256_ticket.cipher_suite = 0x1301;
    sha256_ticket.version = static_cast<uint16>(tls1_3);
    sha256_ticket.lifetime = 3600;
    sha256_ticket.age_add = 0x50607080;
    sha256_ticket.timestamp = now_ms - 30;

    auto configure_resumption = [&](tls_session& session) {
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        protection.get_secrets().assign(tls_secret_t::empty_hash, empty_hash);
        session.get_keyvalue().set(session_tls_version, tls1_3);
        session.update_session_status(session_status_server_finished);
        session.update_session_status(session_status_client_finished);
        session.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
        session.get_session_info(from_server).set_status(tls_handshake_type_t::finished);
    };

    tls_session client;
    configure_resumption(client);
    client.get_tls_protection().set_flow(tls_flow_t::zero_rtt);
    client.store_resumption_ticket(sha384_ticket);
    client.store_resumption_ticket(sha256_ticket);

    auto client_hello1 = new tls_handshake_client_hello(&client);
    client_hello1->add_ciphersuite(0x1302);
    client_hello1->add_ciphersuite(0x1301);
    auto versions1 = new tls_extension_client_supported_versions(client_hello1);
    versions1->add(tls1_3);
    client_hello1->get_extensions().add(versions1);
    auto groups1 = new tls_extension_supported_groups(client_hello1);
    groups1->add("x25519");
    client_hello1->get_extensions().add(groups1);
    auto modes1 = new tls_extension_psk_key_exchange_modes(client_hello1);
    modes1->add(1);  // psk_dhe_ke
    client_hello1->get_extensions().add(modes1);
    auto psk1 = new tls_extension_client_psk(client_hello1);
    client_hello1->get_extensions().add(psk1);

    tls_record_handshake client_hello1_record(&client);
    client_hello1_record << client_hello1;
    binary_t client_hello1_wire;
    ret = client_hello1_record.write(from_client, client_hello1_wire);
    _test_case.test(ret, __FUNCTION__, "serialize ClientHello1 with SHA-384 then SHA-256 ticket identities");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(2 == psk1->get_identity_count(), __FUNCTION__, "offer both cached ticket identities in ClientHello1");
    _test_case.assert((psk1->get_identities().size() == 2) && (psk1->get_identities()[0] == sha384_identity) && (psk1->get_identities()[1] == sha256_identity),
                      __FUNCTION__, "preserve the initial ticket preference order");

    tls_session server;
    configure_resumption(server);
    server.store_resumption_ticket(sha384_ticket);
    server.store_resumption_ticket(sha256_ticket);
    server.get_keyvalue().set(session_conf_enforce_key_share_group, static_cast<uint16>(tls_advisor::get_instance()->valueof_group("x25519")));

    tls_records server_clienthello1_records;
    ret = server_clienthello1_records.read(&server, from_client, client_hello1_wire);
    _test_case.test(ret, __FUNCTION__, "validate both ClientHello1 binders against the server ticket cache");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                      "recognize the first SHA-384 identity as the provisional ClientHello1 candidate");
    _test_case.assert(0x1302 == server.get_keyvalue().get(session_server_psk_cipher_suite), __FUNCTION__,
                      "retain the provisional candidate's SHA-384 ticket suite metadata");

    const binary_t hrr_random = {0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
                                 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};
    auto hrr = new tls_handshake_server_hello(&server);
    hrr->set_random(hrr_random);
    ret = hrr->set_cipher_suite(0x1301);  // HRR fixes the connection hash to SHA-256.
    _test_case.test(ret, __FUNCTION__, "select the SHA-256 suite in HelloRetryRequest");
    if (errorcode_t::success != ret) {
        hrr->release();
        return;
    }
    auto hrr_versions = new tls_extension_server_supported_versions(hrr);
    hrr_versions->set(tls1_3);
    hrr->get_extensions().add(hrr_versions);
    auto hrr_key_share = new tls_extension_server_key_share(hrr);
    ret = hrr_key_share->add_keyshare();
    _test_case.test(ret, __FUNCTION__, "request the x25519 key share in HelloRetryRequest");
    if (errorcode_t::success != ret) {
        hrr->release();
        return;
    }
    hrr->get_extensions().add(hrr_key_share);

    tls_record_handshake hrr_record(&server);
    hrr_record << hrr;
    binary_t hrr_wire;
    ret = hrr_record.write(from_server, hrr_wire);
    _test_case.test(ret, __FUNCTION__, "serialize the SHA-256 HelloRetryRequest");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records client_hrr_records;
    ret = client_hrr_records.read(&client, from_server, hrr_wire);
    _test_case.test(ret, __FUNCTION__, "process HelloRetryRequest on the client");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(tls_flow_t::hello_retry_request == client.get_tls_protection().get_flow(), __FUNCTION__, "retain the HRR flow while rebuilding the PSK offer");
    _test_case.assert(0x1301 == client.get_tls_protection().get_cipher_suite(), __FUNCTION__, "retain the SHA-256 suite selected by HRR");

    auto client_hello2 = new tls_handshake_client_hello(&client);
    client_hello2->add_ciphersuite(0x1302);
    client_hello2->add_ciphersuite(0x1301);
    auto versions2 = new tls_extension_client_supported_versions(client_hello2);
    versions2->add(tls1_3);
    client_hello2->get_extensions().add(versions2);
    auto groups2 = new tls_extension_supported_groups(client_hello2);
    groups2->add("x25519");
    client_hello2->get_extensions().add(groups2);
    auto key_share2 = new tls_extension_client_key_share(client_hello2);
    client_hello2->get_extensions().add(key_share2);
    auto modes2 = new tls_extension_psk_key_exchange_modes(client_hello2);
    modes2->add(1);  // Preserve the ClientHello1 psk_dhe_ke mode.
    client_hello2->get_extensions().add(modes2);
    auto psk2 = new tls_extension_client_psk(client_hello2);
    client_hello2->get_extensions().add(psk2);

    uint16 retry_group = t_narrow_cast(client.get_session_info(from_server).get_keyvalue().get(session_key_share_group));
    ret = key_share2->add(static_cast<tls_group_t>(retry_group));
    _test_case.test(ret, __FUNCTION__, "generate the ClientHello2 key share requested by HRR");
    if (errorcode_t::success != ret) {
        return;
    }
    key_share2->clear();

    tls_record_handshake client_hello2_record(&client);
    client_hello2_record << client_hello2;
    binary_t client_hello2_wire;
    ret = client_hello2_record.write(from_client, client_hello2_wire);
    _test_case.test(ret, __FUNCTION__, "serialize ClientHello2 after filtering the mixed ticket cache");
    if (errorcode_t::success != ret) {
        return;
    }

    _test_case.assert(false == psk2->is_suppressed(), __FUNCTION__, "retain the compatible SHA-256 PSK extension");
    _test_case.assert(1 == psk2->get_identity_count(), __FUNCTION__, "omit the SHA-384 identity and retain one ClientHello2 identity");
    _test_case.assert((psk2->get_identities().size() == 1) && (psk2->get_identities()[0] == sha256_identity), __FUNCTION__,
                      "retain the original second identity as the first ClientHello2 identity");
    _test_case.assert(1 == client.get_keyvalue().get(session_client_psk_identity_count), __FUNCTION__,
                      "replace the ClientHello1 identity count with the filtered ClientHello2 count");
    _test_case.assert(tls_flow_t::hello_retry_request == client.get_tls_protection().get_flow(), __FUNCTION__,
                      "keep the HRR transcript flow after serializing ClientHello2");

    tls_records server_clienthello2_records;
    ret = server_clienthello2_records.read(&server, from_client, client_hello2_wire);
    _test_case.test(ret, __FUNCTION__, "validate the retained SHA-256 ticket binder in ClientHello2");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == server.get_keyvalue().get(session_client_psk_identity_count), __FUNCTION__, "record the one identity actually offered in ClientHello2");
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                      "map the retained original second identity to selected_identity zero in ClientHello2");
    _test_case.assert(0x1301 == server.get_keyvalue().get(session_server_psk_cipher_suite), __FUNCTION__, "select the SHA-256 ticket metadata matching the HRR suite");
    binary_t expected_early_secret;
    ret = server.get_tls_protection().calc_resumption_early_secret(sha256_ticket.psk, expected_early_secret);
    _test_case.test(ret, __FUNCTION__, "derive the expected early secret from the retained SHA-256 ticket");
    if (errorcode_t::success == ret) {
        _test_case.assert(expected_early_secret == server.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early), __FUNCTION__,
                          "derive the active early secret from the ticket now at ClientHello2 index zero");
    }

    const binary_t& client_binder_hash = client.get_tls_protection().get_secrets().get(tls_secret_t::resumption_binder_hash);
    const binary_t& server_binder_hash = server.get_tls_protection().get_secrets().get(tls_secret_t::resumption_binder_hash);
    _test_case.assert((false == client_binder_hash.empty()) && (client_binder_hash == server_binder_hash), __FUNCTION__,
                      "validate the binder associated with the retained ClientHello2 identity on both peers");

    // Exercise the production ServerHello composer: it must serialize the
    // index produced while parsing ClientHello2, not the old ClientHello1 index.
    server.get_keyvalue().set(session_handshake_finished, 1);
    client.get_keyvalue().set(session_handshake_finished, 1);
    tls_handshake* selected_server_hello = nullptr;
    ret = tls_composer::construct_server_hello(&selected_server_hello, &server, nullptr);
    _test_case.test(ret, __FUNCTION__, "compose the final ServerHello from the filtered ClientHello2 selection");
    if ((errorcode_t::success != ret) || (nullptr == selected_server_hello)) {
        if (selected_server_hello) {
            selected_server_hello->release();
        }
        return;
    }

    auto selected_psk = selected_server_hello->get_extensions().get(tls_extension_type_t::pre_shared_key);
    _test_case.assert(nullptr != selected_psk, __FUNCTION__, "include pre_shared_key in the final ServerHello");
    if (nullptr == selected_psk) {
        selected_server_hello->release();
        return;
    }
    auto selected_psk_extension = static_cast<tls_extension_server_psk*>(selected_psk);
    _test_case.assert(0 == selected_psk_extension->get_selected_identity(), __FUNCTION__, "serialize selected_identity zero for the filtered ClientHello2 vector");

    // The composed object is a Handshake message, not a complete TLS record.
    // Serialize it through tls_record_handshake so the client receives the
    // record header expected by tls_records::read().
    binary_t selected_server_hello_wire;
    tls_record_handshake selected_server_hello_record(&server);
    selected_server_hello_record << selected_server_hello;
    ret = selected_server_hello_record.write(from_server, selected_server_hello_wire);
    _test_case.test(ret, __FUNCTION__, "serialize the production-composed final ServerHello as a TLS record");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records client_serverhello_records;
    ret = client_serverhello_records.read(&client, from_server, selected_server_hello_wire);
    _test_case.test(ret, __FUNCTION__, "accept the final ServerHello selecting ClientHello2 identity zero");
    if (errorcode_t::success == ret) {
        _test_case.assert(0 == client.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                          "commit selected_identity zero on the client after validating the filtered offer");
    }
}

void testcase_gpt_psk_selection_initial() {
    // Start with server-side selection invariants and malformed ServerHello rejection.
    test_tls13_server_rejects_unoffered_psk_mode();
    test_tls13_server_hello_rejects_unoffered_cipher_suite();
    test_tls13_hrr_mixed_ticket_cache_selected_identity();
}

void testcase_gpt_psk_selection_fallback() {
    // Keep the no-usable-identity path separate from successful PSK selection.
    test_tls13_client_suppresses_unusable_initial_psk_offer();
}
