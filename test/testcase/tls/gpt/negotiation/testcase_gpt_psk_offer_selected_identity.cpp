/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_offer_selected_identity.cpp
 * @author GPT
 * @desc   TLS 1.3 ServerHello PSK selected_identity encoding and validation.
 */

#include <array>
#include <chrono>

#include "testcase_gpt_common.hpp"

static void test_tls13_server_psk_selected_identity_encoding() {
    // Scenario under test: TLS 1.3 ServerHello PSK selected_identity encoding.
    // Action: read a two-byte selected_identity.
    // Expected: reject selected_identity bodies that are not exactly two bytes.
    _test_case.begin("TLS 1.3 ServerHello PSK selected_identity encoding");

    tls_session session;
    session.set_type(session_type_t::tls);
    tls_handshake_server_hello server_hello(&session);

    const std::array<binary_t, 3> malformed = {
        binary_t{0x00, 0x29, 0x00, 0x00},
        binary_t{0x00, 0x29, 0x00, 0x01, 0x00},
        binary_t{0x00, 0x29, 0x00, 0x03, 0x00, 0x00, 0x00},
    };
    for (const auto& wire : malformed) {
        tls_extension_server_psk extension(&server_hello);
        size_t pos = 0;
        return_t ret = extension.read(from_server, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject selected_identity bodies that are not exactly two bytes");
    }

    {
        const binary_t wire = {0x00, 0x29, 0x00, 0x02, 0x00, 0x01};
        tls_extension_server_psk extension(&server_hello);
        size_t pos = 0;
        return_t ret = extension.read(from_server, wire.data(), wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "read a two-byte selected_identity");
        if (errorcode_t::success == ret) {
            _test_case.assert(wire.size() == pos, __FUNCTION__, "consume the complete selected_identity extension");
            _test_case.assert(1 == extension.get_selected_identity(), __FUNCTION__, "decode selected_identity as a big-endian index");
        }
    }

    {
        const binary_t wire = {0x00, 0x29, 0x00, 0x02, 0x00, 0x00};
        tls_extension_server_psk extension(&server_hello);
        size_t pos = 0;
        return_t ret = extension.read(from_client, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject a ServerHello PSK extension from the client direction");
    }
}

static return_t prepare_tls13_psk_offer_client(tls_session& client, uint8 offered_mode, bool offer_unknown_suite, uint32 ticket_age_add, uint32 ticket_lifetime,
                                               const binary_t& ticket, const binary_t& resumption_psk) {
    client.set_type(session_type_t::tls);
    auto& protection = client.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    client.get_keyvalue().set(session_tls_version, tls1_3);
    client.update_session_status(session_status_server_finished);
    client.update_session_status(session_status_client_finished);
    client.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
    client.get_session_info(from_server).set_status(tls_handshake_type_t::finished);

    uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    auto& ticket_kv = client.get_session_info(from_server).get_keyvalue();
    ticket_kv.set(session_ticket_lifetime, ticket_lifetime);
    ticket_kv.set(session_ticket_age_add, ticket_age_add);
    ticket_kv.set(session_ticket_timestamp, now_ms - 25);
    protection.get_secrets().assign(tls_secret_t::new_session_ticket, ticket);
    protection.get_secrets().assign(tls_secret_t::resumption_early, resumption_psk);
    openssl_digest digest;
    binary_t empty;
    binary_t empty_hash;
    digest.digest("sha256", empty, empty_hash);
    protection.get_secrets().assign(tls_secret_t::empty_hash, empty_hash);

    auto client_hello = new tls_handshake_client_hello(&client);
    client_hello->add_ciphersuite(0x1301);
    client_hello->add_ciphersuite(0x1302);
    client_hello->add_ciphersuite(0x1303);
    if (offer_unknown_suite) {
        client_hello->add_ciphersuite(0xdead);
    }
    auto supported_versions = new tls_extension_client_supported_versions(client_hello);
    supported_versions->add(tls1_3);
    client_hello->get_extensions().add(supported_versions);
    auto psk_modes = new tls_extension_psk_key_exchange_modes(client_hello);
    psk_modes->add(offered_mode);
    client_hello->get_extensions().add(psk_modes);
    auto psk = new tls_extension_client_psk(client_hello);
    client_hello->get_extensions().add(psk);
    tls_record_handshake record(&client);
    record << client_hello;
    binary_t client_hello_wire;
    return record.write(from_client, client_hello_wire);
}

static binary_t make_tls13_psk_server_hello(uint16 selected_identity, uint16 cipher_suite, bool hello_retry_request) {
    binary_stream body;
    body.set_endian(true).append(uint16(0x0303));  // legacy_version
    if (hello_retry_request) {
        const byte_t hrr_random[32] = {
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
            0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
        };
        body.append(hrr_random, sizeof(hrr_random));
    } else {
        body.append(binary_t(32, 0));  // random
    }
    body.append(uint8(0))        // legacy_session_id_echo length
        .append(cipher_suite)    // cipher_suite
        .append(uint8(0))        // legacy_compression_method
        .append(uint16(0x000c))  // extensions length
        .append(uint16(0x002b))  // supported_versions
        .append(uint16(0x0002))
        .append(uint16(0x0304))  // TLS 1.3
        .append(uint16(0x0029))  // pre_shared_key
        .append(uint16(0x0002))
        .append(selected_identity);

    binary_stream handshake;
    handshake.set_endian(true).append(static_cast<uint8>(tls_handshake_type_t::server_hello)).append24(static_cast<uint32>(body.size())).append(body.get());
    return handshake.get();
}

static void test_tls13_server_psk_selected_identity_range_cases(const char* function_name, uint32 ticket_age_add, uint32 ticket_lifetime, const binary_t& ticket,
                                                                const binary_t& resumption_psk) {
    // Scenario under test: TLS 1.3 ServerHello selected_identity range and structural validation.
    // Action: test one- and two-identity boundaries, key-exchange mode mismatch, HRR prohibition, truncated extensions, and unknown suites.
    // Expected: reject invalid selections and malformed ServerHello without committing provisional PSK state.
    return_t ret = errorcode_t::success;
    auto verify_case = [&](uint16 offered_count, uint16 selected_identity, uint8 offered_mode, uint16 cipher_suite, bool hello_retry_request,
                           bool expect_illegal_parameter, const char* description) {
        tls_session client;
        return_t ret = prepare_tls13_psk_offer_client(client, offered_mode, false, ticket_age_add, ticket_lifetime, ticket, resumption_psk);
        _test_case.test(ret, function_name, "prepare a ClientHello with a PSK offer");
        if (errorcode_t::success != ret) {
            return;
        }

        client.get_keyvalue().set(session_client_psk_identity_count, offered_count);
        binary_t server_hello_wire = make_tls13_psk_server_hello(selected_identity, cipher_suite, hello_retry_request);
        tls_handshake_server_hello server_hello(&client);
        size_t pos = 0;
        ret = server_hello.read(from_server, server_hello_wire.data(), server_hello_wire.size(), pos);

        size_t illegal_parameter_count = test_count_fatal_alert(client, from_server, tls_alertdesc_t::illegal_parameter);
        _test_case.assert(expect_illegal_parameter ? (1 == illegal_parameter_count) : (0 == illegal_parameter_count), function_name, description);
        if (expect_illegal_parameter) {
            _test_case.assert(errorcode_t::success != ret, function_name, "reject an out-of-range selected_identity");
        } else if (errorcode_t::success == ret) {
            _test_case.assert(server_hello_wire.size() == pos, function_name, "consume the complete valid ServerHello");
        }
    };

    verify_case(1, 0, 0, 0x1301, false, false, "accept selected_identity zero for a one-identity psk_ke offer");
    verify_case(1, 1, 0, 0x1301, false, true, "reject selected_identity equal to the one-identity offer count");
    verify_case(1, 0, 1, 0x1301, false, true, "reject PSK selection without key_share when only psk_dhe_ke was offered");
    verify_case(1, 0, 0, 0x1302, false, true, "reject PSK selection when the selected cipher suite hash differs from the PSK hash");
    // The two-identity parser/count path is covered by the multi-identity
    // ClientHello test; set the recorded count here to isolate the SH boundary.
    verify_case(2, 1, 0, 0x1301, false, false, "accept the last valid index for a two-identity offer");
    verify_case(0, 0, 0, 0x1301, false, true, "reject a PSK selection when the recorded offer count is zero");
    verify_case(1, 0, 1, 0x1301, true, true, "reject pre_shared_key in HelloRetryRequest");

    // A complete ServerHello whose extension block ends with only one byte
    // of a new extension header is malformed, not a successfully parsed prefix.
    {
        tls_session truncated_client;
        ret = prepare_tls13_psk_offer_client(truncated_client, 0, false, ticket_age_add, ticket_lifetime, ticket, resumption_psk);
        _test_case.test(ret, function_name, "prepare a client for a truncated ServerHello extension vector");
        if (errorcode_t::success == ret) {
            binary_t truncated_wire = make_tls13_psk_server_hello(0, 0x1301, false);
            const size_t extension_length_offset = 4 + 2 + 32 + 1 + 2 + 1;
            truncated_wire[extension_length_offset + 1] = 0x0d;
            truncated_wire.push_back(0x00);
            uint32 truncated_body_size = t_narrow_cast(truncated_wire.size() - 4);
            truncated_wire[1] = static_cast<byte_t>(truncated_body_size >> 16);
            truncated_wire[2] = static_cast<byte_t>(truncated_body_size >> 8);
            truncated_wire[3] = static_cast<byte_t>(truncated_body_size);

            tls_handshake_server_hello truncated_reader(&truncated_client);
            size_t truncated_pos = 0;
            ret = truncated_reader.read(from_server, truncated_wire.data(), truncated_wire.size(), truncated_pos);
            size_t decode_error_count = test_count_fatal_alert(truncated_client, from_server, tls_alertdesc_t::decode_error);
            _test_case.assert(errorcode_t::bad_format == ret, function_name, "reject a complete ServerHello with a truncated trailing extension header");
            _test_case.assert(1 == decode_error_count, function_name, "report exactly one fatal decode_error for the truncated ServerHello extension header");
            _test_case.assert(0xffff == truncated_client.get_keyvalue().get(session_server_psk_selected_identity), function_name,
                              "do not commit the PSK selected_identity when ServerHello parsing fails");
            _test_case.assert(truncated_client.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early).empty(), function_name,
                              "roll back the provisional PSK Early Secret when ServerHello parsing fails");
        }
    }

    // A suite can be present in the recorded ClientHello offer yet still be
    // unknown to this implementation. Do not ignore the setter failure and
    // continue the key schedule with the session's previous cipher suite.
    {
        tls_session unknown_suite_client;
        ret = prepare_tls13_psk_offer_client(unknown_suite_client, 0, true, ticket_age_add, ticket_lifetime, ticket, resumption_psk);
        _test_case.test(ret, function_name, "prepare a client for an unknown selected cipher-suite test");
        if (errorcode_t::success == ret) {
            binary_t unknown_suite_wire = make_tls13_psk_server_hello(0, 0xdead, false);
            tls_handshake_server_hello unknown_suite_reader(&unknown_suite_client);
            size_t unknown_suite_pos = 0;
            ret = unknown_suite_reader.read(from_server, unknown_suite_wire.data(), unknown_suite_wire.size(), unknown_suite_pos);

            size_t illegal_parameter_count = test_count_fatal_alert(unknown_suite_client, from_server, tls_alertdesc_t::illegal_parameter);
            _test_case.assert(errorcode_t::handshake_failure == ret, function_name,
                              "reject a ServerHello cipher suite that cannot be resolved by the local implementation");
            _test_case.assert(1 == illegal_parameter_count, function_name, "report exactly one fatal illegal_parameter for an unusable selected cipher suite");
            _test_case.assert(0xffff == unknown_suite_client.get_keyvalue().get(session_server_psk_selected_identity), function_name,
                              "do not commit PSK selection after rejecting the unusable cipher suite");
            _test_case.assert(unknown_suite_client.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early).empty(), function_name,
                              "roll back the provisional PSK Early Secret after rejecting the unusable cipher suite");
        }
    }
}

static void test_tls13_server_psk_selected_identity_hash_compatibility(const char* function_name, uint32 ticket_age_add, uint32 ticket_lifetime, const binary_t& ticket,
                                                                       const binary_t& resumption_psk) {
    // Scenario under test: TLS 1.3 ServerHello selected_identity must match the selected ticket's cipher-suite hash.
    // Action: select a SHA-384 identity from a mixed-hash offer, test same-hash suite changes, and test a mismatched hash.
    // Expected: accept compatible ticket/hash combinations and reject an identity whose PSK hash differs from ServerHello.
    // A mixed-hash offer must validate the selected identity's suite hash,
    // rather than comparing every selection with the first ticket's hash.
    tls_session mixed_hash_client;
    return_t mixed_prepare = prepare_tls13_psk_offer_client(mixed_hash_client, 0, false, ticket_age_add, ticket_lifetime, ticket, resumption_psk);
    _test_case.test(mixed_prepare, function_name, "prepare a client for mixed-hash ServerHello selection");
    if (errorcode_t::success == mixed_prepare) {
        const uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
        tls13_resumption_ticket sha256_ticket;
        sha256_ticket.identity = {0x01};
        sha256_ticket.psk = binary_t(32, 0x11);
        sha256_ticket.lifetime = ticket_lifetime;
        sha256_ticket.timestamp = now_ms;
        sha256_ticket.cipher_suite = 0x1301;
        tls13_resumption_ticket sha256_ticket_second = sha256_ticket;
        sha256_ticket_second.identity = {0x02};
        sha256_ticket_second.cipher_suite = 0x1303;
        tls13_resumption_ticket sha384_ticket;
        sha384_ticket.identity = {0x03};
        sha384_ticket.psk = binary_t(48, 0x33);
        sha384_ticket.lifetime = ticket_lifetime;
        sha384_ticket.timestamp = now_ms;
        sha384_ticket.cipher_suite = 0x1302;
        mixed_hash_client.set_offered_resumption_tickets({sha256_ticket, sha256_ticket_second, sha384_ticket});
        mixed_hash_client.get_keyvalue().set(session_client_psk_identity_count, 3);

        binary_t mixed_hash_server_hello_wire = make_tls13_psk_server_hello(2, 0x1302, false);
        tls_handshake_server_hello mixed_hash_server_hello(&mixed_hash_client);
        size_t mixed_hash_pos = 0;
        return_t mixed_ret = mixed_hash_server_hello.read(from_server, mixed_hash_server_hello_wire.data(), mixed_hash_server_hello_wire.size(), mixed_hash_pos);
        _test_case.test(mixed_ret, function_name, "accept ServerHello selecting the SHA-384 identity from a mixed-hash offer");
        if (errorcode_t::success == mixed_ret) {
            _test_case.assert(mixed_hash_server_hello_wire.size() == mixed_hash_pos, function_name, "consume the complete mixed-hash ServerHello");
            _test_case.assert(2 == mixed_hash_client.get_keyvalue().get(session_server_psk_selected_identity), function_name,
                              "retain the selected SHA-384 identity index");
            _test_case.assert(48 == mixed_hash_client.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early).size(), function_name,
                              "restore the selected SHA-384 ticket before the key schedule");
        }

        // A ticket may resume under a different AEAD suite when the hash is unchanged.
        tls_session same_hash_different_suite_client;
        return_t same_hash_prepare = prepare_tls13_psk_offer_client(same_hash_different_suite_client, 0, false, ticket_age_add, ticket_lifetime, ticket, resumption_psk);
        _test_case.test(same_hash_prepare, function_name, "prepare a client for same-hash cipher-suite resumption");
        if (errorcode_t::success == same_hash_prepare) {
            same_hash_different_suite_client.set_offered_resumption_tickets({sha256_ticket});
            same_hash_different_suite_client.get_keyvalue().set(session_client_psk_identity_count, 1);
            binary_t same_hash_server_hello_wire = make_tls13_psk_server_hello(0, 0x1303, false);
            tls_handshake_server_hello same_hash_server_hello(&same_hash_different_suite_client);
            size_t same_hash_pos = 0;
            return_t same_hash_ret = same_hash_server_hello.read(from_server, same_hash_server_hello_wire.data(), same_hash_server_hello_wire.size(), same_hash_pos);
            _test_case.test(same_hash_ret, function_name, "accept a SHA-256 ticket with a different SHA-256 cipher suite");
            if (errorcode_t::success == same_hash_ret) {
                _test_case.assert(same_hash_server_hello_wire.size() == same_hash_pos, function_name, "consume the complete same-hash ServerHello");
                _test_case.assert(0x1303 == same_hash_different_suite_client.get_tls_protection().get_cipher_suite(), function_name,
                                  "retain the newly negotiated ChaCha20-Poly1305 suite");
                _test_case.assert(32 == same_hash_different_suite_client.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early).size(), function_name,
                                  "restore the SHA-256 ticket PSK for the negotiated suite");
            }
        }

        tls_session mismatched_hash_client;
        return_t mismatch_prepare = prepare_tls13_psk_offer_client(mismatched_hash_client, 0, false, ticket_age_add, ticket_lifetime, ticket, resumption_psk);
        _test_case.test(mismatch_prepare, function_name, "prepare a second client for mixed-hash suite mismatch validation");
        if (errorcode_t::success == mismatch_prepare) {
            mismatched_hash_client.set_offered_resumption_tickets({sha256_ticket, sha256_ticket_second, sha384_ticket});
            mismatched_hash_client.get_keyvalue().set(session_client_psk_identity_count, 3);
            binary_t mismatched_hash_server_hello_wire = make_tls13_psk_server_hello(2, 0x1301, false);
            tls_handshake_server_hello mismatched_hash_server_hello(&mismatched_hash_client);
            size_t mismatched_hash_pos = 0;
            return_t mismatch_ret =
                mismatched_hash_server_hello.read(from_server, mismatched_hash_server_hello_wire.data(), mismatched_hash_server_hello_wire.size(), mismatched_hash_pos);
            size_t illegal_parameter_count = test_count_fatal_alert(mismatched_hash_client, from_server, tls_alertdesc_t::illegal_parameter);
            _test_case.assert(errorcode_t::success != mismatch_ret, function_name, "reject a SHA-384 PSK selected with a SHA-256 cipher suite");
            _test_case.assert(1 == illegal_parameter_count, function_name, "report exactly one fatal illegal_parameter for the mixed-hash mismatch");
        }
    }
}

static void test_tls13_server_psk_selected_identity_range() {
    // Scenario under test: TLS 1.3 ServerHello selected_identity range and cipher-suite hash validation.
    // Action: exercise selection bounds, malformed ServerHello, and mixed-hash ticket compatibility.
    // Expected: commit only a valid selected identity and restore the matching ticket PSK.
    _test_case.begin("TLS 1.3 ServerHello PSK selected_identity range");

    constexpr uint32 ticket_age_add = 0x50607080;
    constexpr uint32 ticket_lifetime = 3600;
    const binary_t ticket = {0xaa, 0xbb, 0xcc};
    const binary_t resumption_psk(32, 0x11);
    test_tls13_server_psk_selected_identity_range_cases(__FUNCTION__, ticket_age_add, ticket_lifetime, ticket, resumption_psk);
    test_tls13_server_psk_selected_identity_hash_compatibility(__FUNCTION__, ticket_age_add, ticket_lifetime, ticket, resumption_psk);
}

void testcase_gpt_psk_offer_selected_identity() {
    test_tls13_server_psk_selected_identity_encoding();
    test_tls13_server_psk_selected_identity_range();
}
