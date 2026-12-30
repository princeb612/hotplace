/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_negotiation_versions.cpp
 * @author GPT
 * @desc   TLS supported-version, fallback, and downgrade-sentinel tests.
 */

#include "testcase_gpt_common.hpp"

static void assert_single_fatal_illegal_parameter_alert(tls_session& session, const char* test_function, const char* count_message, const char* description_message) {
    size_t fatal_alert_count = 0;
    std::set<tls_alertdesc_t> fatal_alerts;
    fatal_alert_count = test_collect_fatal_alerts(session, from_server, fatal_alerts);
    _test_case.assert(1 == fatal_alert_count, test_function, count_message);
    _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}, test_function, description_message);
}

static void test_client_supported_versions_vector(const char* name, uint8 vector_len, const binary_t& versions, bool expect_success) {
    // Scenario under test: the caller-selected supported_versions vector boundary or malformed encoding.
    // Action: construct ClientHello and replace the vector with the supplied length and bytes.
    // Expected: accept valid even-length vectors up to 254 bytes; reject malformed or oversized vectors with decode_error.
    _test_case.begin(name);

    tls_session client_session;
    tls_session server_session;
    binary_t client_hello;

    return_t ret = test_client_supportedversion_clienthello(&client_session, tls1_2, tls1_3, client_hello);
    _test_case.test(ret, __FUNCTION__, "construct ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    bool rewritten = test_rewrite_client_hello_supported_versions(client_hello, vector_len, versions);
    _test_case.assert(rewritten, __FUNCTION__, "rewrite supported_versions vector");
    if (false == rewritten) {
        return;
    }

    tls_records records;
    ret = records.read(&server_session, from_client, client_hello);
    if (expect_success) {
        _test_case.test(ret, __FUNCTION__, "accept supported_versions vector");
    } else {
        _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject malformed supported_versions vector");

        size_t fatal_alert_count = 0;
        std::set<tls_alertdesc_t> fatal_alerts;
        fatal_alert_count = test_collect_fatal_alerts(server_session, from_client, fatal_alerts);
        _test_case.assert(1 == fatal_alert_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decode_error}, __FUNCTION__,
                          "exactly one fatal decode_error alert");
        _test_case.assert(0 == server_session.get_session_status(), __FUNCTION__, "terminate malformed ClientHello handshake state");
    }
}

static void test_serverhello_unoffered_supported_version() {
    // Scenario under test: ServerHello selects an unoffered supported_version.
    // Action: parse a TLS 1.2-only ClientHello, then feed a ServerHello selecting TLS 1.3.
    // Expected: reject the unoffered TLS 1.3 selection with one fatal illegal_parameter and preserve the prior negotiated state.
    _test_case.begin("ServerHello selects an unoffered supported_version");

    tls_session client_session;
    binary_t client_hello;
    return_t ret = test_client_supportedversion_clienthello(&client_session, tls1_2, tls1_2, client_hello);
    _test_case.test(ret, __FUNCTION__, "construct TLS 1.2-only ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    // Echo the ClientHello session ID and an actually offered cipher suite.
    size_t client_hello_pos = 9 + 2 + 32;
    uint8 session_id_len = client_hello[client_hello_pos++];
    binary_t session_id(client_hello.begin() + client_hello_pos, client_hello.begin() + client_hello_pos + session_id_len);
    client_hello_pos += session_id_len;
    uint16 cipher_suites_len = test_read_u16(client_hello, client_hello_pos);
    client_hello_pos += 2;
    if (cipher_suites_len < 2) {
        _test_case.assert(false, __FUNCTION__, "ClientHello cipher suite list");
        return;
    }
    uint16 cipher_suite = test_read_u16(client_hello, client_hello_pos);

    // Minimal ServerHello selecting TLS 1.3 although the ClientHello offered TLS 1.2 only.
    binary_stream body_builder;
    body_builder.set_endian(true)
        .append(uint16(0x0303))  // legacy_version
        .append_n(32, 0x00)      // random
        .append(session_id_len)
        .append(session_id)
        .append(cipher_suite)
        .append(uint8(0))        // legacy_compression_method
        .append(uint16(6))       // extensions length
        .append(uint16(0x002b))  // supported_versions
        .append(uint16(2))
        .append(uint16(0x0304));  // TLS 1.3
    const binary_t& body = body_builder.get();

    binary_stream handshake_builder;
    handshake_builder.set_endian(true)
        .append(uint8(0x02))  // server_hello
        .append24(t_narrow_cast<uint32>(body.size()))
        .append(body);
    const binary_t& handshake = handshake_builder.get();

    binary_stream server_hello_builder;
    server_hello_builder.set_endian(true)
        .append(uint8(0x16))  // handshake record
        .append(uint16(0x0303))
        .append(t_narrow_cast<uint16>(handshake.size()))
        .append(handshake);
    binary_t server_hello = server_hello_builder.get();

    client_session.get_tls_protection().set_tls_version(tls1_2);
    const uint16 original_cipher_suite = client_session.get_tls_protection().get_cipher_suite();
    const uint64 original_session_tls_version = client_session.get_keyvalue().get(session_tls_version);

    tls_records records;
    ret = records.read(&client_session, from_server, server_hello);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject unoffered TLS 1.3 selection");

    size_t fatal_alert_count = 0;
    std::set<tls_alertdesc_t> fatal_alerts;
    fatal_alert_count = test_collect_fatal_alerts(client_session, from_server, fatal_alerts);
    _test_case.assert(1 == fatal_alert_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}, __FUNCTION__,
                      "exactly one fatal illegal_parameter alert");
    _test_case.assert(0 == client_session.get_session_status(), __FUNCTION__, "terminate handshake after unoffered version selection");
    _test_case.assert(tls1_2 == client_session.get_tls_protection().get_tls_version(), __FUNCTION__,
                      "restore the previously negotiated TLS version after rejecting ServerHello");
    _test_case.assert(original_cipher_suite == client_session.get_tls_protection().get_cipher_suite(), __FUNCTION__,
                      "do not commit the ServerHello cipher suite after rejecting its version");
    _test_case.assert(original_session_tls_version == client_session.get_keyvalue().get(session_tls_version), __FUNCTION__,
                      "preserve the prior session TLS-version marker after rejecting ServerHello");
}

static void test_serverhello_unoffered_legacy_version() {
    // Scenario under test: a TLS 1.3-only ClientHello receives a legacy ServerHello selecting TLS 1.2.
    // Action: omit ServerHello.supported_versions and set legacy_version to TLS 1.2.
    // Expected: reject the unoffered TLS 1.2 selection with one fatal illegal_parameter and restore the prior negotiated state.
    _test_case.begin("ServerHello legacy_version selects an unoffered TLS 1.2 version");

    tls_session client_session;
    binary_t client_hello;
    return_t ret = test_client_supportedversion_clienthello(&client_session, tls1_3, tls1_3, client_hello);
    _test_case.test(ret, __FUNCTION__, "construct TLS 1.3-only ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    size_t client_hello_pos = 9 + 2 + 32;
    uint8 session_id_len = client_hello[client_hello_pos++];
    binary_t session_id(client_hello.begin() + client_hello_pos, client_hello.begin() + client_hello_pos + session_id_len);
    client_hello_pos += session_id_len;
    uint16 cipher_suites_len = test_read_u16(client_hello, client_hello_pos);
    client_hello_pos += 2;
    if (cipher_suites_len < 2) {
        _test_case.assert(false, __FUNCTION__, "ClientHello cipher suite list");
        return;
    }
    uint16 cipher_suite = test_read_u16(client_hello, client_hello_pos);

    // TLS 1.2 selection is carried in legacy_version and has no supported_versions response.
    binary_stream body_builder;
    body_builder.set_endian(true)
        .append(uint16(0x0303))  // selected TLS 1.2 legacy_version
        .append_n(32, 0x00)      // random
        .append(session_id_len)
        .append(session_id)
        .append(cipher_suite)
        .append(uint8(0))    // legacy_compression_method
        .append(uint16(0));  // no extensions
    const binary_t& body = body_builder.get();

    binary_stream handshake_builder;
    handshake_builder.set_endian(true)
        .append(uint8(0x02))  // server_hello
        .append24(t_narrow_cast<uint32>(body.size()))
        .append(body);
    const binary_t& handshake = handshake_builder.get();

    binary_stream server_hello_builder;
    server_hello_builder.set_endian(true)
        .append(uint8(0x16))  // handshake record
        .append(uint16(0x0303))
        .append(t_narrow_cast<uint16>(handshake.size()))
        .append(handshake);
    binary_t server_hello = server_hello_builder.get();

    client_session.get_tls_protection().set_tls_version(tls1_3);
    const uint16 original_cipher_suite = client_session.get_tls_protection().get_cipher_suite();
    const uint64 original_session_tls_version = client_session.get_keyvalue().get(session_tls_version);

    tls_records records;
    ret = records.read(&client_session, from_server, server_hello);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject unoffered TLS 1.2 legacy_version selection");

    size_t fatal_alert_count = 0;
    std::set<tls_alertdesc_t> fatal_alerts;
    fatal_alert_count = test_collect_fatal_alerts(client_session, from_server, fatal_alerts);
    _test_case.assert(1 == fatal_alert_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}, __FUNCTION__,
                      "exactly one fatal illegal_parameter alert");
    _test_case.assert(0 == client_session.get_session_status(), __FUNCTION__, "terminate handshake after unoffered legacy version selection");
    _test_case.assert(tls1_3 == client_session.get_tls_protection().get_tls_version(), __FUNCTION__, "restore the prior TLS 1.3 version after rejecting ServerHello");
    _test_case.assert(original_cipher_suite == client_session.get_tls_protection().get_cipher_suite(), __FUNCTION__,
                      "do not commit the ServerHello cipher suite after rejecting its version");
    _test_case.assert(original_session_tls_version == client_session.get_keyvalue().get(session_tls_version), __FUNCTION__,
                      "preserve the prior session TLS-version marker after rejecting ServerHello");
}

static void test_supported_versions_negative_paths() {
    // Scenario under test: supported_versions rejects malformed and out-of-range vector lengths.
    // Action: exercise empty, odd, truncated, trailing-byte, and boundary-length vectors, plus unoffered server selection.
    // Expected: accept valid even-length vectors within the one-byte limit and reject malformed or oversized vectors.
    test_client_supported_versions_vector("supported_versions vector length 2 boundary", 2, binary_t{0x03, 0x04}, true);
    test_client_supported_versions_vector("supported_versions vector length 0", 0, binary_t(), false);
    test_client_supported_versions_vector("supported_versions vector length 1", 1, binary_t{0x03}, false);
    test_client_supported_versions_vector("supported_versions odd vector length 3", 3, binary_t{0x03, 0x04, 0x03}, false);

    binary_stream versions_builder;
    versions_builder.set_endian(true);
    for (uint16 i = 0; i < 127; ++i) {
        uint16 version = (uint16)(0x7f00 + i);
        versions_builder.append(version);
    }
    const binary_t& versions_254 = versions_builder.get();
    test_client_supported_versions_vector("supported_versions vector length 254 boundary", 254, versions_254, true);

    binary_t versions_255(255, (byte_t)0x7f);
    test_client_supported_versions_vector("supported_versions vector length 255", 255, versions_255, false);
    test_client_supported_versions_vector("supported_versions declared length exceeds available bytes", 4, binary_t{0x03, 0x04}, false);
    test_client_supported_versions_vector("supported_versions has trailing bytes beyond declared vector", 2, binary_t{0x03, 0x04, 0x03, 0x04}, false);

    test_serverhello_unoffered_supported_version();
    test_serverhello_unoffered_legacy_version();
}

static void test_supported_versions_unknown_and_legacy_fallback() {
    // Scenario under test: supported_versions ignores unknown values and preserves TLS 1.2 fallback.
    // Action: construct mixed-version ClientHello.
    // Expected: write mixed known/unknown supported_versions.
    _test_case.begin("supported_versions ignores unknown values and preserves TLS 1.2 fallback");

    tls_session mixed_client;
    tls_session mixed_server;
    binary_t mixed_client_hello;
    return_t ret = test_client_supportedversion_clienthello(&mixed_client, tls1_2, tls1_3, mixed_client_hello);
    _test_case.test(ret, __FUNCTION__, "construct mixed-version ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    // Unknown versions surrounding known TLS 1.3 and TLS 1.2 values must be ignored.
    const binary_t mixed_versions{0x7f, 0x1c, 0x03, 0x04, 0x7f, 0x1d, 0x03, 0x03};
    bool rewritten = test_rewrite_client_hello_supported_versions(mixed_client_hello, (uint8)mixed_versions.size(), mixed_versions);
    _test_case.assert(rewritten, __FUNCTION__, "write mixed known/unknown supported_versions");
    if (false == rewritten) {
        return;
    }

    tls_records records;
    ret = records.read(&mixed_server, from_client, mixed_client_hello);
    _test_case.test(ret, __FUNCTION__, "parse mixed known/unknown supported_versions");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_version_t selected = tls_version_t{};
    ret = test_client_supportedversion_serverhello(&mixed_server, tls1_2, tls1_3, selected);
    _test_case.test(ret, __FUNCTION__, "negotiate from mixed known/unknown versions");
    _test_case.assert(tls1_3 == selected, __FUNCTION__, "select highest locally supported version offered by peer");

    tls_session unknown_client;
    tls_session unknown_server;
    binary_t unknown_client_hello;
    ret = test_client_supportedversion_clienthello(&unknown_client, tls1_2, tls1_3, unknown_client_hello);
    _test_case.test(ret, __FUNCTION__, "construct unknown-only ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    // Unknown values are ignored; with no mutually supported version, negotiation fails.
    const binary_t unknown_versions{0x7f, 0x1c, 0x7f, 0x1d};
    rewritten = test_rewrite_client_hello_supported_versions(unknown_client_hello, (uint8)unknown_versions.size(), unknown_versions);
    _test_case.assert(rewritten, __FUNCTION__, "write unknown-only supported_versions");
    if (false == rewritten) {
        return;
    }

    tls_records unknown_records;
    ret = unknown_records.read(&unknown_server, from_client, unknown_client_hello);
    _test_case.test(ret, __FUNCTION__, "parse unknown-only supported_versions");
    if (errorcode_t::success != ret) {
        return;
    }

    selected = tls_version_t{};
    ret = test_client_supportedversion_serverhello(&unknown_server, tls1_2, tls1_3, selected);
    _test_case.assert(errorcode_t::low_version == ret, __FUNCTION__, "classify an empty supported-version intersection as low_version");

    tls_session legacy_client;
    tls_session legacy_server;
    binary_t legacy_client_hello;
    ret = test_client_supportedversion_clienthello(&legacy_client, tls1_2, tls1_3, legacy_client_hello);
    _test_case.test(ret, __FUNCTION__, "construct ClientHello for legacy fallback");
    if (errorcode_t::success != ret) {
        return;
    }

    _test_case.assert(0x0303 == test_read_u16(legacy_client_hello, 9), __FUNCTION__, "ClientHello legacy_version is TLS 1.2");
    bool removed = test_remove_client_hello_supported_versions(legacy_client_hello);
    _test_case.assert(removed, __FUNCTION__, "remove supported_versions extension");
    if (false == removed) {
        return;
    }

    tls_records legacy_records;
    ret = legacy_records.read(&legacy_server, from_client, legacy_client_hello);
    _test_case.test(ret, __FUNCTION__, "parse ClientHello without supported_versions");
    if (errorcode_t::success != ret) {
        return;
    }

    selected = tls_version_t{};
    ret = test_client_supportedversion_serverhello(&legacy_server, tls1_2, tls1_3, selected);
    _test_case.test(ret, __FUNCTION__, "negotiate using legacy_version fallback");
    _test_case.assert(tls1_2 == selected, __FUNCTION__, "fall back to TLS 1.2 when supported_versions is absent");
}

static void test_tls_client_hello_legacy_version_with_supported_versions() {
    // Scenario: a TLS ClientHello advertises supported_versions but uses a deprecated legacy_version.
    // Action: offer TLS 1.2 only or TLS 1.2/1.3 with legacy_version 0x0301 or 0x0302.
    // Expected: reject each peer message with exactly one fatal protocol_version alert.
    _test_case.begin("ClientHello supported_versions requires TLS 1.2 legacy_version");

    const uint16 deprecated_legacy_versions[] = {0x0301, 0x0302};
    const tls_version_t offered_max_versions[] = {tls1_2, tls1_3};
    for (const auto legacy_version : deprecated_legacy_versions) {
        for (const auto max_version : offered_max_versions) {
            tls_session client_session;
            tls_session server_session;
            server_session.set_type(session_type_t::tls);
            binary_t client_hello;

            return_t ret = test_client_supportedversion_clienthello(&client_session, tls1_2, tls1_3, client_hello);
            _test_case.test(ret, __FUNCTION__, "construct a ClientHello with supported_versions");
            if (errorcode_t::success != ret) {
                continue;
            }

            const binary_t offered_versions = (tls1_2 == max_version) ? binary_t{0x03, 0x03} : binary_t{0x03, 0x04, 0x03, 0x03};
            const bool versions_rewritten = test_rewrite_client_hello_supported_versions(client_hello, static_cast<uint8>(offered_versions.size()), offered_versions);
            _test_case.assert(versions_rewritten, __FUNCTION__, "set supported_versions offer");
            if (false == versions_rewritten) {
                continue;
            }

            const bool rewritten = test_replace_wire_bytes(client_hello, 9, binary_t{static_cast<byte_t>(legacy_version >> 8), static_cast<byte_t>(legacy_version)});
            _test_case.assert(rewritten, __FUNCTION__, "rewrite ClientHello.legacy_version");
            if (false == rewritten) {
                continue;
            }

            tls_records records;
            ret = records.read(&server_session, from_client, client_hello);
            _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject deprecated ClientHello.legacy_version");

            std::set<tls_alertdesc_t> fatal_alerts;
            const size_t fatal_count = test_collect_fatal_alerts(server_session, from_client, fatal_alerts);
            _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert");
            _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::protocol_version}, __FUNCTION__,
                              "use protocol_version for deprecated ClientHello.legacy_version");
            _test_case.assert(0 == server_session.get_session_status(), __FUNCTION__, "terminate the rejected ClientHello handshake");
        }
    }
}

static void test_tls_client_hello_legacy_version_without_supported_versions() {
    // Scenario: a legacy TLS ClientHello omits supported_versions and carries a deprecated protocol version.
    // Action: send legacy_version 0x0301 or 0x0302 without the extension.
    // Expected: reject each peer message with exactly one fatal protocol_version alert.
    _test_case.begin("ClientHello without supported_versions rejects deprecated legacy_version");

    const uint16 deprecated_legacy_versions[] = {0x0301, 0x0302};
    for (const auto legacy_version : deprecated_legacy_versions) {
        tls_session client_session;
        tls_session server_session;
        server_session.set_type(session_type_t::tls);
        binary_t client_hello;

        return_t ret = test_client_supportedversion_clienthello(&client_session, tls1_2, tls1_3, client_hello);
        _test_case.test(ret, __FUNCTION__, "construct a ClientHello before removing supported_versions");
        if (errorcode_t::success != ret) {
            continue;
        }

        const bool removed = test_remove_client_hello_supported_versions(client_hello);
        _test_case.assert(removed, __FUNCTION__, "remove supported_versions extension");
        if (false == removed) {
            continue;
        }

        const bool rewritten = test_replace_wire_bytes(client_hello, 9, binary_t{static_cast<byte_t>(legacy_version >> 8), static_cast<byte_t>(legacy_version)});
        _test_case.assert(rewritten, __FUNCTION__, "rewrite ClientHello.legacy_version");
        if (false == rewritten) {
            continue;
        }

        tls_records records;
        ret = records.read(&server_session, from_client, client_hello);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject deprecated legacy_version without supported_versions");

        std::set<tls_alertdesc_t> fatal_alerts;
        const size_t fatal_count = test_collect_fatal_alerts(server_session, from_client, fatal_alerts);
        _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert");
        _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::protocol_version}, __FUNCTION__,
                          "use protocol_version for deprecated legacy_version without supported_versions");
        _test_case.assert(0 == server_session.get_session_status(), __FUNCTION__, "terminate the rejected ClientHello handshake");
    }
}

static void test_tls_client_hello_record_version_compatibility() {
    // Scenario: a valid TLS ClientHello is carried in a record with any { 0x03, XX } legacy version.
    // Action: vary only the TLS record-layer version while keeping ClientHello.legacy_version at 0x0303.
    // Expected: accept the record framing independently of the deprecated-protocol check.
    _test_case.begin("TLS ClientHello accepts any 0x03xx record-layer version");

    const uint16 record_versions[] = {0x0300, 0x0301, 0x0302, 0x03ff};
    for (const auto record_version : record_versions) {
        tls_session client_session;
        tls_session server_session;
        server_session.set_type(session_type_t::tls);
        binary_t client_hello;

        return_t ret = test_client_supportedversion_clienthello(&client_session, tls1_2, tls1_3, client_hello);
        _test_case.test(ret, __FUNCTION__, "construct a valid TLS ClientHello");
        if (errorcode_t::success != ret) {
            continue;
        }

        const bool rewritten = test_replace_wire_bytes(client_hello, 1, binary_t{static_cast<byte_t>(record_version >> 8), static_cast<byte_t>(record_version)});
        _test_case.assert(rewritten, __FUNCTION__, "rewrite TLS record-layer legacy_version");
        if (false == rewritten) {
            continue;
        }

        tls_records records;
        ret = records.read(&server_session, from_client, client_hello);
        _test_case.test(ret, __FUNCTION__, "accept a 0x03xx record-layer version with a TLS 1.2 ClientHello legacy_version");
    }
}

static void test_tls_deprecated_versions_are_not_selected() {
    // Expected: TLS 1.0 and TLS 1.1 remain unavailable while TLS 1.2 and TLS 1.3 remain selectable.
    // Scenario: peers offer TLS 1.0/1.1, either through supported_versions or
    // the legacy ClientHello field. The TLS selection policy must enforce 1.2+.
    // Action: exercise the default and explicit-range negotiation APIs, then
    // verify that TLS 1.2 and TLS 1.3 remain selectable.
    _test_case.begin("TLS 1.0 and TLS 1.1 are excluded from negotiation");

    {
        const uint16 deprecated_versions[] = {0x0301, 0x0302};
        const tls_version_t offered_versions[] = {tls1_0, tls1_1};
        for (size_t i = 0; i < sizeof(deprecated_versions) / sizeof(deprecated_versions[0]); ++i) {
            tls_session client;
            tls_session server;
            binary_t server_hello;
            return_t ret = test_build_tls12_serverhello(client, server, tls1_2, tls1_3, server_hello);
            _test_case.test(ret, __FUNCTION__, "construct a legacy ServerHello for client-side version validation");
            if (errorcode_t::success != ret) {
                continue;
            }

            // Model a legacy ClientHello whose only offered protocol version was deprecated.
            auto& client_context = client.get_tls_protection().get_protection_context();
            client_context.clear_supported_versions();
            client_context.add_supported_version(offered_versions[i]);
            const bool rewritten =
                test_replace_wire_bytes(server_hello, 9, binary_t{static_cast<byte_t>(deprecated_versions[i] >> 8), static_cast<byte_t>(deprecated_versions[i])});
            _test_case.assert(rewritten, __FUNCTION__, "rewrite the legacy ServerHello version field");
            if (false == rewritten) {
                continue;
            }

            tls_records records;
            ret = records.read(&client, from_server, server_hello);
            _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a deprecated legacy ServerHello version");
            std::set<tls_alertdesc_t> fatal_alerts;
            const size_t fatal_count = test_collect_fatal_alerts(client, from_server, fatal_alerts);
            _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert for a deprecated ServerHello version");
            _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::protocol_version}, __FUNCTION__,
                              "use protocol_version for a deprecated ServerHello selection");
        }
    }

    {
        tls_session client;
        tls_session server;
        server.set_type(session_type_t::tls);
        binary_t client_hello;
        return_t ret = test_client_supportedversion_clienthello(&client, tls1_2, tls1_3, client_hello);
        _test_case.test(ret, __FUNCTION__, "construct a ClientHello before rewriting its version offer");
        if (errorcode_t::success == ret) {
            const binary_t deprecated_versions{0x03, 0x02, 0x03, 0x01};
            bool rewritten = test_rewrite_client_hello_supported_versions(client_hello, static_cast<uint8>(deprecated_versions.size()), deprecated_versions);
            _test_case.assert(rewritten, __FUNCTION__, "rewrite supported_versions to TLS 1.1 and TLS 1.0");
            if (rewritten) {
                tls_records records;
                ret = records.read(&server, from_client, client_hello);
                _test_case.test(ret, __FUNCTION__, "parse the deprecated-version offer");
                if (errorcode_t::success == ret) {
                    uint16 cipher_suite = 0;
                    tls_version_t selected_version = tls_version_t{};
                    ret = tls_protection::negotiate(&server, cipher_suite, selected_version);
                    _test_case.assert(errorcode_t::low_version == ret, __FUNCTION__, "default TLS negotiation rejects TLS 1.0/1.1-only offers");
                }
            }
        }
    }

    {
        tls_session client;
        tls_session server;
        server.set_type(session_type_t::tls);
        binary_t client_hello;
        return_t ret = test_client_supportedversion_clienthello(&client, tls1_2, tls1_3, client_hello);
        _test_case.test(ret, __FUNCTION__, "construct a ClientHello for explicit-range selection");
        if (errorcode_t::success == ret) {
            const binary_t deprecated_versions{0x03, 0x02, 0x03, 0x01};
            bool rewritten = test_rewrite_client_hello_supported_versions(client_hello, static_cast<uint8>(deprecated_versions.size()), deprecated_versions);
            _test_case.assert(rewritten, __FUNCTION__, "rewrite the explicit-range offer to TLS 1.1 and TLS 1.0");
            if (rewritten) {
                tls_records records;
                ret = records.read(&server, from_client, client_hello);
                _test_case.test(ret, __FUNCTION__, "parse the explicit-range test offer");
                if (errorcode_t::success == ret) {
                    uint16 cipher_suite = 0;
                    tls_version_t selected_version = tls_version_t{};
                    ret = server.get_tls_protection().negotiate(&server, tls1_0, tls1_1, cipher_suite, selected_version);
                    _test_case.assert(errorcode_t::low_version == ret, __FUNCTION__, "explicit TLS 1.0/1.1 range cannot select a deprecated version");
                }
            }
        }
    }

    {
        auto disabled_suite = tls_advisor::get_instance()->hintof_cipher_suite(0x0035);
        _test_case.assert((nullptr != disabled_suite) && (tls1_0 == disabled_suite->spec), __FUNCTION__, "identify TLS_RSA_WITH_AES_256_CBC_SHA as a TLS 1.0 suite");
        if (nullptr != disabled_suite) {
            _test_case.assert(0 == (disabled_suite->flags & tls_flag_support), __FUNCTION__, "keep the disabled TLS 1.0 suite outside the supported selector set");
        }

        const uint16 tls10_era_supported_suites[] = {0xc013, 0xc014};
        for (const auto suite : tls10_era_supported_suites) {
            auto suite_hint = tls_advisor::get_instance()->hintof_cipher_suite(suite);
            _test_case.assert((nullptr != suite_hint) && (tls1_0 == suite_hint->spec), __FUNCTION__, "identify a TLS 1.0-era ECDHE_RSA AES-CBC suite");
            if (nullptr != suite_hint) {
                _test_case.assert(0 != (suite_hint->flags & tls_flag_support), __FUNCTION__,
                                  "retain the suite's independent support flag; version eligibility is enforced by the selector");
            }
        }
    }

    {
        tls_session client;
        tls_session server;
        server.set_type(session_type_t::tls);
        binary_t client_hello;
        return_t ret = test_client_supportedversion_clienthello(&client, tls1_2, tls1_3, client_hello);
        _test_case.test(ret, __FUNCTION__, "construct a modern-version offer");
        if (errorcode_t::success == ret) {
            tls_records records;
            ret = records.read(&server, from_client, client_hello);
            _test_case.test(ret, __FUNCTION__, "parse the modern-version offer");
            if (errorcode_t::success == ret) {
                uint16 cipher_suite = 0;
                tls_version_t selected_version = tls_version_t{};
                ret = server.get_tls_protection().negotiate(&server, tls1_0, tls1_3, cipher_suite, selected_version);
                _test_case.test(ret, __FUNCTION__, "negotiate with a legacy lower bound and modern peer offer");
                _test_case.assert(tls1_3 == selected_version, __FUNCTION__, "retain TLS 1.3 selection when offered");
            }
        }
    }

    {
        tls_session client;
        tls_session server;
        server.set_type(session_type_t::tls);
        binary_t client_hello;
        return_t ret = test_client_supportedversion_clienthello(&client, tls1_2, tls1_2, client_hello);
        _test_case.test(ret, __FUNCTION__, "construct a TLS 1.2-only offer");
        if (errorcode_t::success == ret) {
            tls_records records;
            ret = records.read(&server, from_client, client_hello);
            _test_case.test(ret, __FUNCTION__, "parse the TLS 1.2-only offer");
            if (errorcode_t::success == ret) {
                uint16 cipher_suite = 0;
                tls_version_t selected_version = tls_version_t{};
                ret = server.get_tls_protection().negotiate(&server, tls1_0, tls1_3, cipher_suite, selected_version);
                _test_case.test(ret, __FUNCTION__, "negotiate TLS 1.2 under a legacy lower bound");
                _test_case.assert(tls1_2 == selected_version, __FUNCTION__, "retain TLS 1.2 selection when TLS 1.3 is not offered");
            }
        }
    }

    {
        tls_session client;
        tls_session server;
        server.set_type(session_type_t::tls);
        binary_t client_hello;
        return_t ret = test_client_supportedversion_clienthello(&client, tls1_2, tls1_3, client_hello);
        _test_case.test(ret, __FUNCTION__, "construct a ClientHello for legacy-version fallback");
        if (errorcode_t::success == ret) {
            bool removed = test_remove_client_hello_supported_versions(client_hello);
            _test_case.assert(removed, __FUNCTION__, "remove supported_versions for the legacy-alias case");
            if (removed && (client_hello.size() >= 11)) {
                const bool rewritten = test_replace_wire_bytes(client_hello, 9, binary_t{0x03, 0x02});
                _test_case.assert(rewritten, __FUNCTION__, "rewrite the legacy ClientHello version field with binary_stream");
                if (rewritten) {
                    tls_records records;
                    ret = records.read(&server, from_client, client_hello);
                    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject TLS 1.1 legacy ClientHello during parsing");
                    std::set<tls_alertdesc_t> fatal_alerts;
                    const size_t fatal_alert_count = test_collect_fatal_alerts(server, from_client, fatal_alerts);
                    _test_case.assert(1 == fatal_alert_count, __FUNCTION__, "queue exactly one fatal alert for a deprecated legacy ClientHello");
                    _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::protocol_version}, __FUNCTION__,
                                      "send protocol_version for a deprecated legacy ClientHello");
                }
            }
        }
    }
}

static void test_dtls_deprecated_versions_are_not_selected() {
    // Scenario: DTLS peers offer deprecated DTLS 1.0 and DTLS 1.1 versions.
    // Action: exercise default and explicit-range selection across the reversed DTLS wire-version values.
    // Expected: reject DTLS 1.0/1.1 while retaining DTLS 1.2 as the minimum supported version.
    // DTLS wire versions are mapped to TLS specification levels by tls_advisor.
    // The DTLS selector must enforce the same 1.2 floor without comparing the
    // numerically reversed DTLS wire values.
    _test_case.begin("DTLS 1.0 and DTLS 1.1 are excluded from negotiation");

    {
        tls_session session;
        session.set_type(session_type_t::dtls);
        auto& offered = session.get_tls_protection().get_protection_context();
        offered.add_supported_version(dtls1_0).add_supported_version(dtls1_1);

        uint16 cipher_suite = 0;
        tls_version_t selected_version = tls_version_t{};
        return_t ret = tls_protection::negotiate(&session, cipher_suite, selected_version);
        _test_case.assert(errorcode_t::low_version == ret, __FUNCTION__, "default DTLS negotiation rejects DTLS 1.0/1.1-only peer offers");
    }

    {
        tls_session session;
        session.set_type(session_type_t::dtls);
        auto& offered = session.get_tls_protection().get_protection_context();
        offered.add_supported_version(dtls1_0).add_supported_version(dtls1_1);

        uint16 cipher_suite = 0;
        tls_version_t selected_version = tls_version_t{};
        return_t ret = session.get_tls_protection().negotiate(&session, tls1_0, tls1_1, cipher_suite, selected_version);
        _test_case.assert(errorcode_t::low_version == ret, __FUNCTION__, "explicit DTLS 1.0/1.1-only range is rejected");
    }

    {
        tls_session session;
        session.set_type(session_type_t::dtls);
        tls_handshake* handshake = nullptr;
        return_t ret = tls_composer::construct_client_hello(&handshake, &session, nullptr, tls1_2, tls1_3);
        _test_case.test(ret, __FUNCTION__, "construct a DTLS ClientHello with the supported version range");
        if (errorcode_t::success == ret && nullptr != handshake) {
            auto extension = static_cast<tls_extension_client_supported_versions*>(handshake->get_extensions().get(tls_extension_type_t::supported_versions));
            _test_case.assert(nullptr != extension, __FUNCTION__, "include the DTLS supported_versions extension");
            if (nullptr != extension) {
                const auto& versions = extension->get_versions();
                _test_case.assert(versions.end() != std::find(versions.begin(), versions.end(), dtls1_2), __FUNCTION__, "continue offering DTLS 1.2");
                _test_case.assert(versions.end() != std::find(versions.begin(), versions.end(), dtls1_3), __FUNCTION__, "continue offering DTLS 1.3");
                _test_case.assert(versions.end() == std::find(versions.begin(), versions.end(), dtls1_0), __FUNCTION__, "do not offer DTLS 1.0");
                _test_case.assert(versions.end() == std::find(versions.begin(), versions.end(), dtls1_1), __FUNCTION__, "do not offer DTLS 1.1");
            }
        }
        if (nullptr != handshake) {
            handshake->release();
        }
    }

    {
        tls_session session;
        session.set_type(session_type_t::dtls);
        protection_context peer_offer;
        peer_offer.add_supported_version(dtls1_2);

        auto& selected = session.get_tls_protection().get_protection_context();
        return_t ret = selected.select_from(peer_offer, &session, tls1_0, tls1_3);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "recognize DTLS 1.2 as a version overlap before cipher-suite selection");
    }

    {
        auto run_deprecated_server_hello = [](tls_version_t deprecated_version, const char* scenario) -> void {
            tls_session client;
            client.set_type(session_type_t::dtls);
            binary_t client_hello;
            return_t ret = test_client_supportedversion_clienthello(&client, tls1_2, tls1_3, client_hello);
            _test_case.test(ret, __FUNCTION__, "construct a DTLS ClientHello before receiving ServerHello");
            if (errorcode_t::success != ret) {
                return;
            }
            // Include the deprecated version in the simulated peer-offer state so
            // the ServerHello reaches the RFC 8996 policy check rather than failing
            // the independent "server selected an unoffered version" validation.
            client.get_tls_protection().get_protection_context().add_supported_version(deprecated_version);

            // Read an actually offered cipher suite from the DTLS ClientHello.
            // Parse the record, handshake, and ClientHello fields with binary_stream
            // instead of assuming a fixed suite or relying on raw byte offsets.
            binary_stream client_hello_stream(client_hello);
            client_hello_stream.set_endian(true);
            size_t client_hello_pos = 0;
            uint8 record_type = 0;
            uint16 record_version = 0;
            uint16 epoch = 0;
            binary_t sequence_number;
            uint16 record_length = 0;
            uint8 handshake_type = 0;
            uint32 handshake_length = 0;
            uint16 message_sequence = 0;
            uint32 fragment_offset = 0;
            uint32 fragment_length = 0;
            uint16 legacy_version = 0;
            binary_t random;
            uint8 session_id_length = 0;
            binary_t session_id;
            uint8 cookie_length = 0;
            binary_t cookie;
            uint16 cipher_suites_length = 0;
            uint16 cipher_suite = 0;

            bool parsed = (errorcode_t::success == client_hello_stream.read(client_hello_pos, record_type)) &&
                          (errorcode_t::success == client_hello_stream.read(client_hello_pos, record_version)) &&
                          (errorcode_t::success == client_hello_stream.read(client_hello_pos, epoch)) &&
                          (errorcode_t::success == client_hello_stream.read(client_hello_pos, 6, sequence_number)) &&
                          (errorcode_t::success == client_hello_stream.read(client_hello_pos, record_length)) &&
                          (errorcode_t::success == client_hello_stream.read(client_hello_pos, handshake_type)) &&
                          (errorcode_t::success == client_hello_stream.read24(client_hello_pos, handshake_length)) &&
                          (errorcode_t::success == client_hello_stream.read(client_hello_pos, message_sequence)) &&
                          (errorcode_t::success == client_hello_stream.read24(client_hello_pos, fragment_offset)) &&
                          (errorcode_t::success == client_hello_stream.read24(client_hello_pos, fragment_length)) &&
                          (errorcode_t::success == client_hello_stream.read(client_hello_pos, legacy_version)) &&
                          (errorcode_t::success == client_hello_stream.read(client_hello_pos, 32, random)) &&
                          (errorcode_t::success == client_hello_stream.read(client_hello_pos, session_id_length)) &&
                          (errorcode_t::success == client_hello_stream.read(client_hello_pos, session_id_length, session_id)) &&
                          (errorcode_t::success == client_hello_stream.read(client_hello_pos, cookie_length)) &&
                          (errorcode_t::success == client_hello_stream.read(client_hello_pos, cookie_length, cookie)) &&
                          (errorcode_t::success == client_hello_stream.read(client_hello_pos, cipher_suites_length));
            if (parsed && (0 == (cipher_suites_length % 2)) && (cipher_suites_length >= 2)) {
                parsed = (errorcode_t::success == client_hello_stream.read(client_hello_pos, cipher_suite));
            } else {
                parsed = false;
            }
            _test_case.assert(parsed && (0x16 == record_type) && (0x01 == handshake_type), __FUNCTION__, "parse the ClientHello and obtain an offered cipher suite");
            if (false == parsed || (0x16 != record_type) || (0x01 != handshake_type)) {
                return;
            }

            // DTLS record header followed by a complete, unfragmented ServerHello.
            // The record uses DTLS 1.2 framing; the ServerHello body carries the
            // deprecated negotiated version being tested.
            binary_stream body_builder;
            body_builder.set_endian(true).append(uint16(deprecated_version)).append_n(32, 0x00).append(uint8(0)).append(cipher_suite).append(uint8(0)).append(uint16(0));
            const binary_t& body = body_builder.get();

            binary_stream handshake_builder;
            handshake_builder.set_endian(true)
                .append(uint8(0x02))
                .append24(t_narrow_cast<uint32>(body.size()))
                .append(uint16(0))
                .append24(0)
                .append24(t_narrow_cast<uint32>(body.size()))
                .append(body);
            const binary_t& handshake = handshake_builder.get();

            binary_stream record_builder;
            record_builder.set_endian(true)
                .append(uint8(0x16))
                .append(uint16(dtls1_2))
                .append(uint16(0))
                .append_n(6, 0)
                .append(t_narrow_cast<uint16>(handshake.size()))
                .append(handshake);
            const binary_t server_hello = record_builder.get();

            tls_records records;
            ret = records.read(&client, from_server, server_hello);
            _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, scenario);

            std::set<tls_alertdesc_t> fatal_alerts;
            size_t fatal_count = test_collect_fatal_alerts(client, from_server, fatal_alerts);
            _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert for a deprecated DTLS ServerHello");
            _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::protocol_version}, __FUNCTION__,
                              "use protocol_version for a deprecated DTLS ServerHello");
            _test_case.assert(0 == client.get_session_status(), __FUNCTION__, "terminate the DTLS handshake after deprecated ServerHello");
        };

        run_deprecated_server_hello(dtls1_0, "reject DTLS 1.0 in a received ServerHello");
        run_deprecated_server_hello(dtls1_1, "reject DTLS 1.1 in a received ServerHello");
    }

    {
        tls_session session;
        session.set_type(session_type_t::dtls);
        protection_context peer_offer;
        peer_offer.add_supported_version(dtls1_3).add_cipher_suite(0x1301);

        auto& selected = session.get_tls_protection().get_protection_context();
        return_t ret = selected.select_from(peer_offer, &session, tls1_0, tls1_3);
        _test_case.test(ret, __FUNCTION__, "retain DTLS 1.3 selection");
        if (errorcode_t::success == ret) {
            _test_case.assert(dtls1_3 == selected.get0_supported_version(), __FUNCTION__, "select the DTLS 1.3 wire version");
        }
    }
}

static void test_common_version_without_cipher_suite_remains_handshake_failure() {
    // Scenario: the client and server share a TLS version but have no mutually enabled cipher suite.
    // Action: run the server negotiation path with an otherwise valid ClientHello offer.
    // Expected: return handshake_failure instead of committing a negotiated version without a suite.
    _test_case.begin("common TLS version without a common cipher suite remains handshake_failure");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.get_protection_context().add_supported_version(tls1_3);

    uint16 cipher_suite = 0;
    tls_version_t selected_version = tls_version_t{};
    return_t ret = protection.negotiate(&session, tls1_3, tls1_3, cipher_suite, selected_version);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__,
                      "do not report protocol-version failure when the version intersects but no cipher suite is offered");
}

static void test_protocol_version_alert_for_no_common_version() {
    // Scenario: the ClientHello offers no TLS version supported by the server.
    // Action: process the offer through the server-side handshake negotiation path.
    // Expected: return handshake_failure and queue one fatal protocol_version alert.
    _test_case.begin("server sends protocol_version when ClientHello has no common TLS version");

    auto run_case = [](tls_version_t client_min, tls_version_t client_max, tls_version_t server_min, tls_version_t server_max, const char* scenario) -> void {
        tls_session client;
        tls_session server;
        server.set_type(session_type_t::tls);

        binary_t client_hello;
        return_t ret = test_client_supportedversion_clienthello(&client, client_min, client_max, client_hello);
        _test_case.test(ret, __FUNCTION__, scenario);
        if (errorcode_t::success != ret) {
            return;
        }

        tls_records incoming;
        ret = incoming.read(&server, from_client, client_hello);
        _test_case.test(ret, __FUNCTION__, "parse the peer ClientHello");
        if (errorcode_t::success != ret) {
            return;
        }

        tls_handshake* server_hello = nullptr;
        ret = tls_composer::construct_server_hello(&server_hello, &server, nullptr, server_min, server_max);
        if (server_hello) {
            server_hello->release();
        }
        _test_case.assert(errorcode_t::low_version == ret, __FUNCTION__, "return low_version when the version sets do not intersect");

        std::set<tls_alertdesc_t> fatal_alerts;
        size_t fatal_alert_count = test_collect_fatal_alerts(server, from_server, fatal_alerts);
        _test_case.assert(1 == fatal_alert_count, __FUNCTION__, "queue exactly one fatal alert");
        _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::protocol_version}, __FUNCTION__,
                          "send protocol_version instead of handshake_failure");
    };

    run_case(tls1_2, tls1_2, tls1_3, tls1_3, "construct TLS 1.2-only ClientHello for a TLS 1.3-only server");
    run_case(tls1_3, tls1_3, tls1_2, tls1_2, "construct TLS 1.3-only ClientHello for a TLS 1.2-only server");
}

static void test_legacy_version_fallback_respects_peer_offer() {
    // Scenario under test: a ClientHello without supported_versions uses legacy_version as its maximum TLS version.
    // Action: remove supported_versions and vary the peer legacy_version around the TLS 1.2 boundary.
    // Expected: reject TLS 1.1 when the server only supports TLS 1.2+, and cap a 0x0304 legacy offer at TLS 1.2.
    _test_case.begin("legacy ClientHello version bounds fallback negotiation");

    auto run_case = [](uint16 legacy_version, bool expect_success, const char* scenario) -> void {
        tls_session client;
        tls_session server;
        server.set_type(session_type_t::tls);

        binary_t client_hello;
        return_t ret = test_client_supportedversion_clienthello(&client, tls1_2, tls1_3, client_hello);
        _test_case.test(ret, __FUNCTION__, scenario);
        if (errorcode_t::success != ret) {
            return;
        }

        bool removed = test_remove_client_hello_supported_versions(client_hello);
        _test_case.assert(removed, __FUNCTION__, "remove supported_versions for legacy fallback");
        if (false == removed || (client_hello.size() < 11)) {
            return;
        }
        binary_stream legacy_version_field;
        legacy_version_field.set_endian(true).append(legacy_version);
        const bool rewritten = test_replace_wire_bytes(client_hello, 9, legacy_version_field.get());
        _test_case.assert(rewritten, __FUNCTION__, "rewrite the two-byte legacy_version field with binary_stream");
        if (false == rewritten) {
            return;
        }

        tls_records incoming;
        ret = incoming.read(&server, from_client, client_hello);
        if (expect_success) {
            _test_case.test(ret, __FUNCTION__, "parse ClientHello with a higher legacy version and no supported_versions");
            if (errorcode_t::success != ret) {
                return;
            }
            tls_version_t selected_version = tls_version_t{};
            ret = test_client_supportedversion_serverhello(&server, tls1_2, tls1_3, selected_version);
            _test_case.test(ret, __FUNCTION__, "negotiate from capped legacy version offer");
            _test_case.assert(tls1_2 == selected_version, __FUNCTION__, "cap legacy_version 0x0304 at TLS 1.2 when supported_versions is absent");
        } else {
            _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject TLS 1.1 legacy ClientHello during parsing");
            std::set<tls_alertdesc_t> fatal_alerts;
            const size_t fatal_alert_count = test_collect_fatal_alerts(server, from_client, fatal_alerts);
            _test_case.assert(1 == fatal_alert_count, __FUNCTION__, "queue exactly one fatal alert for a deprecated legacy ClientHello");
            _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::protocol_version}, __FUNCTION__,
                              "send protocol_version for a deprecated legacy ClientHello");
        }
    };

    run_case(0x0302, false, "construct ClientHello with TLS 1.1 legacy_version");
    run_case(0x0304, true, "construct ClientHello with a higher legacy_version and no supported_versions");
}

static void test_tls_downgrade_sentinel() {
    static const byte_t downgrade_tls12[8] = {0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01};
    static const byte_t downgrade_tls11[8] = {0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00};
    static const byte_t no_sentinel[8] = {0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5};

    // Scenario under test: TLS downgrade sentinel emission and validation.
    // Action: construct TLS 1.2 ServerHello after a TLS 1.3-capable ClientHello.
    // Expected: TLS 1.3 server emits DOWNGRD\\x01 in TLS 1.2 ServerHello.random.
    _test_case.begin("TLS downgrade sentinel emission and validation");

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_serverhello(client, server, tls1_2, tls1_3, wire);
        _test_case.test(ret, __FUNCTION__, "construct TLS 1.2 ServerHello after a TLS 1.3-capable ClientHello");
        if (errorcode_t::success == ret) {
            bool marker_found = (wire.size() >= 43);
            bool random_prefix_preserved = marker_found;
            if (marker_found) {
                for (size_t i = 0; i < 8; ++i) {
                    marker_found = marker_found && (wire[35 + i] == downgrade_tls12[i]);
                }
                for (size_t i = 0; i < 24; ++i) {
                    random_prefix_preserved = random_prefix_preserved && (wire[11 + i] == 0x5a);
                }
            }
            _test_case.assert(marker_found, __FUNCTION__, "TLS 1.3 server emits DOWNGRD\\x01 in TLS 1.2 ServerHello.random");
            _test_case.assert(random_prefix_preserved, __FUNCTION__, "preserve the first 24 ServerHello.random bytes");
        }
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_serverhello(client, server, tls1_2, tls1_3, wire);
        _test_case.test(ret, __FUNCTION__, "construct TLS 1.2 ServerHello for DOWNGRD\\x01 validation");
        if (errorcode_t::success == ret) {
            tls_records records;
            ret = records.read(&client, from_server, wire);
            _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "TLS 1.3 client rejects DOWNGRD\\x01");
            assert_single_fatal_illegal_parameter_alert(client, __FUNCTION__, "queue exactly one fatal alert for DOWNGRD\\x01", "use illegal_parameter for DOWNGRD\\x01");
        }
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_serverhello(client, server, tls1_2, tls1_3, wire);
        _test_case.test(ret, __FUNCTION__, "construct TLS 1.2 ServerHello for DOWNGRD\\x00 validation");
        if (errorcode_t::success == ret) {
            bool rewritten = test_set_tls_serverhello_random_suffix(wire, downgrade_tls11);
            _test_case.assert(rewritten, __FUNCTION__, "rewrite ServerHello.random with DOWNGRD\\x00");
            if (rewritten) {
                tls_records records;
                ret = records.read(&client, from_server, wire);
                _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "TLS 1.3 client rejects DOWNGRD\\x00");
                assert_single_fatal_illegal_parameter_alert(client, __FUNCTION__, "queue exactly one fatal alert for DOWNGRD\\x00",
                                                            "use illegal_parameter for DOWNGRD\\x00");
            }
        }
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_serverhello(client, server, tls1_2, tls1_3, wire);
        _test_case.test(ret, __FUNCTION__, "construct TLS 1.2 ServerHello without a downgrade marker");
        if (errorcode_t::success == ret) {
            bool rewritten = test_set_tls_serverhello_random_suffix(wire, no_sentinel);
            _test_case.assert(rewritten, __FUNCTION__, "remove the downgrade marker from ServerHello.random");
            if (rewritten) {
                tls_records records;
                ret = records.read(&client, from_server, wire);
                _test_case.test(ret, __FUNCTION__, "accept TLS 1.2 when no downgrade sentinel is present");
            }
        }
    }

    {
        tls_session source_client;
        tls_session server;
        tls_session legacy_client;
        binary_t wire;
        return_t ret = test_build_tls12_serverhello(source_client, server, tls1_2, tls1_3, wire);
        _test_case.test(ret, __FUNCTION__, "construct TLS 1.2 ServerHello carrying a downgrade sentinel");
        if (errorcode_t::success == ret) {
            binary_t legacy_client_hello;
            ret = test_client_supportedversion_clienthello(&legacy_client, tls1_2, tls1_3, legacy_client_hello);
            _test_case.test(ret, __FUNCTION__, "construct ClientHello before removing supported_versions");
            if (errorcode_t::success == ret) {
                bool removed = test_remove_client_hello_supported_versions(legacy_client_hello);
                _test_case.assert(removed, __FUNCTION__, "remove supported_versions to model a legacy TLS 1.2 client");
                if (removed) {
                    tls_records client_hello_records;
                    ret = client_hello_records.read(&legacy_client, from_client, legacy_client_hello);
                    _test_case.test(ret, __FUNCTION__, "parse legacy ClientHello without supported_versions");
                    if (errorcode_t::success == ret) {
                        tls_records records;
                        ret = records.read(&legacy_client, from_server, wire);
                        _test_case.test(ret, __FUNCTION__, "accept TLS 1.2 ServerHello sentinel from a legacy ClientHello peer");
                    }
                }
            }
        }
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_serverhello(client, server, tls1_2, tls1_3, wire);
        _test_case.test(ret, __FUNCTION__, "construct TLS 1.2 ServerHello for misplaced-marker validation");
        if (errorcode_t::success == ret) {
            bool rewritten = test_set_tls_serverhello_random_suffix(wire, downgrade_tls12);
            _test_case.assert(rewritten, __FUNCTION__, "rewrite the final eight bytes of ServerHello.random");
            if (rewritten) {
                // Move the marker one byte earlier, leaving the final byte unchanged.
                binary_stream misplaced_marker;
                misplaced_marker.set_endian(true).append(downgrade_tls12, sizeof(downgrade_tls12)).append(static_cast<byte_t>(0x5a));
                const bool moved = test_replace_wire_bytes(wire, 34, misplaced_marker.get());
                _test_case.assert(moved, __FUNCTION__, "rewrite the misplaced downgrade marker with binary_stream");
                if (moved) {
                    tls_records records;
                    ret = records.read(&client, from_server, wire);
                    _test_case.test(ret, __FUNCTION__, "ignore a marker that is not aligned to the final eight bytes");
                }
            }
        }
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_serverhello(client, server, tls1_2, tls1_3, wire, true);
        _test_case.test(ret, __FUNCTION__, "construct TLS 1.3-capable client offering only TLS 1.2 through supported_versions");
        if (errorcode_t::success == ret) {
            tls_records records;
            ret = records.read(&client, from_server, wire);
            _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__,
                              "TLS 1.3-capable client checks the sentinel even when its offer is restricted to TLS 1.2");
            assert_single_fatal_illegal_parameter_alert(client, __FUNCTION__, "queue exactly one fatal alert for a TLS 1.3-capable client with a TLS 1.2-only offer",
                                                        "use illegal_parameter for a TLS 1.3-capable client with a TLS 1.2-only offer");
        }
    }
}

void testcase_gpt_negotiation_versions_before_selection() {
    // Validate wire-vector shape first, then supported-version policy and fallback boundaries.
    test_supported_versions_negative_paths();
    test_supported_versions_unknown_and_legacy_fallback();
    test_tls_client_hello_legacy_version_with_supported_versions();
    test_tls_client_hello_legacy_version_without_supported_versions();
    test_tls_client_hello_record_version_compatibility();
    test_tls_deprecated_versions_are_not_selected();
    test_dtls_deprecated_versions_are_not_selected();
    test_common_version_without_cipher_suite_remains_handshake_failure();
    test_protocol_version_alert_for_no_common_version();
    test_legacy_version_fallback_respects_peer_offer();
}

void testcase_gpt_negotiation_versions_after_selection() {
    // Validate the downgrade marker after the negotiated-version selection path.
    test_tls_downgrade_sentinel();
}
