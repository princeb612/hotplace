/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_ticket_age.cpp
 * @author GPT
 * @desc   TLS 1.3 PSK ticket-age calculation, expiration, and client fallback tests.
 */

#include <algorithm>
#include <chrono>
#include <utility>

#include "testcase_gpt_common.hpp"

static void test_tls13_psk_ticket_age_limit() {
    // Scenario under test: TLS 1.3 PSK ticket age is bounded by both advertised lifetime and the seven-day maximum.
    // Action: offer zero-lifetime, in-lifetime, expired, and seven-day boundary ages with deliberately invalid binders.
    // Expected: run binder validation only for eligible tickets; decline expired/zero-lifetime tickets and clear their resumption state.
    _test_case.begin("TLS 1.3 PSK ticket age seven-day limit");

    const uint32 max_ticket_lifetime = 7 * 24 * 60 * 60;
    struct test_vector {
        uint32 ticket_lifetime;
        uint32 ticket_age_ms;
        uint32 ticket_age_add;
        bool expect_binder_validation;
        const char* description;
    };
    const std::array<test_vector, 6> vectors = {
        {{0, 0, 0, false, "decline a zero-lifetime PSK"},
         {3600, 3600 * 1000, 0x10203040, true, "allow a ticket at its advertised lifetime boundary"},
         {3600, 3600 * 1000 + 1, 0x50607080, false, "decline a ticket beyond its advertised lifetime"},
         {max_ticket_lifetime + 3600, max_ticket_lifetime * 1000 - 1, 0x12345678, true, "allow an age immediately below seven days"},
         {max_ticket_lifetime + 3600, max_ticket_lifetime * 1000, 0x87654321, true, "allow an age exactly at seven days"},
         {max_ticket_lifetime + 3600, max_ticket_lifetime * 1000 + 1, 0xdeadbeef, false, "decline an age beyond seven days even with larger metadata"}}};

    for (const auto& vector : vectors) {
        tls_session session;
        session.set_type(session_type_t::tls);
        session.get_tls_protection().set_tls_version(tls1_3);
        session.get_tls_protection().set_cipher_suite(0x1301);
        session.get_tls_protection().set_flow(tls_flow_t::zero_rtt);
        session.get_keyvalue().set(session_tls_version, tls1_3);
        session.get_tls_protection().get_secrets().assign(tls_secret_t::new_session_ticket, binary_t{0xaa});
        session.get_tls_protection().get_secrets().assign(tls_secret_t::resumption_early, binary_t(32, 0x11));
        auto& kv = session.get_session_info(from_server).get_keyvalue();
        kv.set(session_ticket_lifetime, vector.ticket_lifetime);
        kv.set(session_ticket_age_add, vector.ticket_age_add);
        uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
        // The parser samples the wall clock after this fixture timestamp is set.
        // For an exact advertised/effective lifetime boundary, keep the server-side
        // issuance age one second inside the limit while preserving the exact
        // obfuscated_ticket_age in the wire vector. This isolates the age-vector
        // boundary from millisecond scheduling during the test.
        uint64 server_ticket_age_ms = vector.ticket_age_ms;
        uint64 effective_lifetime_ms = static_cast<uint64>((vector.ticket_lifetime > max_ticket_lifetime) ? max_ticket_lifetime : vector.ticket_lifetime) * 1000;
        // The parser samples the clock after this timestamp is set. Keep
        // near-boundary server-side ages one second inside the limit so
        // scheduling latency cannot expire a ticket whose wire age is still
        // within the intended inclusive seven-day boundary. The wire vector
        // below retains its exact boundary value for binder validation.
        if (vector.expect_binder_validation && (0 != effective_lifetime_ms) && (server_ticket_age_ms >= effective_lifetime_ms - 1000)) {
            server_ticket_age_ms -= 1000;
        }
        kv.set(session_ticket_timestamp, now_ms - server_ticket_age_ms);

        uint32 obfuscated_ticket_age = vector.ticket_age_ms + vector.ticket_age_add;
        binary_stream wire_builder;
        wire_builder.set_endian(true)
            .append(uint16(0x0029))  // pre_shared_key extension type
            .append(uint16(0x002c))  // extension body length
            .append(uint16(7))       // identities vector length
            .append(uint16(1))
            .append(uint8(0xaa))  // identity
            .append(obfuscated_ticket_age)
            .append(uint16(0x0021))  // binders vector length
            .append(uint8(0x20))     // binder length
            .append_n(32, 0x00);
        const binary_t& wire = wire_builder.get();

        tls_handshake_client_hello handshake(&session);
        size_t pos = 0;
        tls_extension* parsed = tls_extension::read(&handshake, from_client, wire.data(), wire.size(), pos);

        if (vector.expect_binder_validation) {
            // The deliberately invalid binder must be checked for an in-range ticket.
            _test_case.assert(nullptr == parsed, __FUNCTION__, vector.description);
            size_t decrypt_error_count = 0;
            decrypt_error_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::decrypt_error);
            _test_case.assert(1 == decrypt_error_count, __FUNCTION__, "validate the binder for a ticket within the seven-day limit");
        } else {
            _test_case.assert(nullptr != parsed, __FUNCTION__, vector.description);
            if (parsed) {
                parsed->release();
            }
            _test_case.assert(tls_flow_t::one_rtt == session.get_tls_protection().get_flow(), __FUNCTION__,
                              "fall back to a full handshake for an expired or zero-lifetime ticket");
            _test_case.assert(0 == session.get_keyvalue().get(session_tls_version), __FUNCTION__, "reset the prior negotiated version before a full handshake");
            _test_case.assert(session.get_tls_protection().get_secrets().get(tls_secret_t::new_session_ticket).empty(), __FUNCTION__,
                              "discard the expired or zero-lifetime ticket");
            _test_case.assert(session.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early).empty(), __FUNCTION__,
                              "discard the resumption PSK together with its expired ticket");
            _test_case.assert(0 == kv.get(session_ticket_lifetime), __FUNCTION__, "clear the expired ticket lifetime metadata");
            _test_case.assert(0 == kv.get(session_ticket_age_add), __FUNCTION__, "clear the expired ticket age_add metadata");
            _test_case.assert(0 == kv.get(session_ticket_timestamp), __FUNCTION__, "clear the expired ticket issuance timestamp");
        }
    }
}

static void test_tls13_psk_expired_clienthello_fallback() {
    // Scenario under test: a TLS 1.3 ClientHello carrying an expired PSK falls back to a full handshake.
    // Action: append an expired PSK identity to a valid ClientHello and process it on a previously established server session.
    // Expected: decline the expired identity, clear stale ticket metadata, and complete the fresh ClientHello state transition.
    _test_case.begin("TLS 1.3 expired PSK ClientHello full-handshake fallback");

    tls_session client;
    tls_session server;
    client.set_type(session_type_t::tls);
    server.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_3);
    server.get_tls_protection().set_tls_version(tls1_3);
    server.get_keyvalue().set(session_tls_version, tls1_3);
    // Model a fully completed TLS 1.3 handshake: the plaintext ClientHello
    // phase gate requires both Finished messages before accepting a new
    // ClientHello for a resumption attempt.
    server.update_session_status(session_status_server_finished);
    server.update_session_status(session_status_client_finished);
    server.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
    server.get_session_info(from_server).set_status(tls_handshake_type_t::finished);

    constexpr uint32 max_ticket_lifetime = 7 * 24 * 60 * 60;
    constexpr uint32 ticket_age_add = 0x50607080;
    constexpr uint32 expired_ticket_age_ms = max_ticket_lifetime * 1000 + 1;
    auto& server_kv = server.get_session_info(from_server).get_keyvalue();
    server_kv.set(session_ticket_lifetime, max_ticket_lifetime + 3600);
    server_kv.set(session_ticket_age_add, ticket_age_add);
    server.get_tls_protection().get_secrets().assign(tls_secret_t::new_session_ticket, binary_t{0xaa});

    binary_t client_hello;
    return_t ret = test_client_supportedversion_clienthello(&client, tls1_2, tls1_3, client_hello);
    _test_case.test(ret, __FUNCTION__, "construct a TLS 1.3-capable ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    // Locate the ClientHello extensions vector in the TLSPlaintext record.
    size_t pos = 9 + 2 + 32;
    if (pos >= client_hello.size()) {
        _test_case.assert(false, __FUNCTION__, "locate ClientHello session ID");
        return;
    }
    uint8 session_id_len = client_hello[pos++];
    pos += session_id_len;
    if (pos + 2 > client_hello.size()) {
        _test_case.assert(false, __FUNCTION__, "locate ClientHello cipher suites");
        return;
    }
    uint16 cipher_suites_len = test_read_u16(client_hello, pos);
    pos += 2 + cipher_suites_len;
    if (pos >= client_hello.size()) {
        _test_case.assert(false, __FUNCTION__, "locate ClientHello compression methods");
        return;
    }
    uint8 compression_methods_len = client_hello[pos++];
    pos += compression_methods_len;
    if (pos + 2 > client_hello.size()) {
        _test_case.assert(false, __FUNCTION__, "locate ClientHello extensions length");
        return;
    }

    size_t extensions_len_pos = pos;
    uint16 extensions_len = test_read_u16(client_hello, pos);
    pos += 2;
    if (pos + extensions_len != client_hello.size()) {
        _test_case.assert(false, __FUNCTION__, "validate ClientHello extension vector boundary");
        return;
    }

    uint32 obfuscated_ticket_age = expired_ticket_age_ms + ticket_age_add;
    binary_stream psk_extension_builder;
    psk_extension_builder.set_endian(true)
        .append(uint16(0x0029))  // pre_shared_key extension type
        .append(uint16(0x002c))  // extension body length
        .append(uint16(7))       // identities vector length
        .append(uint16(1))
        .append(uint8(0xaa))  // identity
        .append(obfuscated_ticket_age)
        .append(uint16(0x0021))  // binders vector length
        .append(uint8(0x20))     // binder length
        .append_n(32, 0x00);
    const binary_t& psk_extension = psk_extension_builder.get();

    binary_stream client_hello_builder;
    client_hello_builder.set_endian(true)
        .append(client_hello.data(), 3)
        .append(static_cast<uint16>(test_read_u16(client_hello, 3) + psk_extension.size()))
        .append(client_hello.data() + 5, 1)
        .append24(test_read_u24(client_hello, 6) + static_cast<uint32>(psk_extension.size()))
        .append(client_hello.data() + 9, extensions_len_pos - 9)
        .append(static_cast<uint16>(extensions_len + psk_extension.size()))
        .append(client_hello.data() + extensions_len_pos + 2, client_hello.size() - (extensions_len_pos + 2))
        .append(psk_extension);
    client_hello = client_hello_builder.get();

    tls_records records;
    ret = records.read(&server, from_client, client_hello);
    _test_case.test(ret, __FUNCTION__, "parse ClientHello with an expired PSK and complete full-handshake fallback");
    if (errorcode_t::success == ret) {
        _test_case.assert(tls_flow_t::one_rtt == server.get_tls_protection().get_flow(), __FUNCTION__, "keep the ClientHello on the full-handshake path");
        _test_case.assert(0 == server.get_keyvalue().get(session_tls_version), __FUNCTION__, "clear the prior negotiated version during full-handshake fallback");
        _test_case.assert(server.get_tls_protection().get_secrets().get(tls_secret_t::new_session_ticket).empty(), __FUNCTION__,
                          "discard the expired ticket before completing ClientHello processing");
        _test_case.assert(session_status_client_hello == (server.get_session_status() & session_status_client_hello), __FUNCTION__,
                          "complete ClientHello state transition after declining the expired PSK");
    }
}

static void test_tls13_client_ticket_age_fallback() {
    // Scenario under test: TLS 1.3 client enforces the advertised ticket lifetime and seven-day maximum before offering PSK.
    // Action: build ClientHello offers from tickets near or beyond each lifetime boundary, including zero lifetime and future timestamps.
    // Expected: retain only eligible tickets for resumption and omit expired, zero-lifetime, or future-dated tickets.
    _test_case.begin("TLS 1.3 client enforces advertised and seven-day ticket lifetime");

    constexpr uint32 max_ticket_lifetime = 7 * 24 * 60 * 60;
    struct test_vector {
        uint32 ticket_lifetime;
        uint64 ticket_age_ms;
        bool future_timestamp;
        bool expect_resumption;
        const char* description;
    };
    // These cases exercise the live ClientHello path, which samples the
    // wall clock after the fixture timestamp is written. Keep a ten-second
    // margin on either side so setup/runtime latency cannot move a vector
    // across the intended boundary. Exact equality remains inclusive in the
    // production <= comparisons; a live wall-clock test cannot pin that
    // comparison to a deterministic millisecond.
    const std::array<test_vector, 6> vectors = {{
        {3600, 3590 * 1000ULL, false, true, "retain a ticket ten seconds before its advertised lifetime"},
        {3600, 3610 * 1000ULL, false, false, "decline a ticket ten seconds beyond its advertised lifetime"},
        {max_ticket_lifetime + 3600, (max_ticket_lifetime - 10) * 1000ULL, false, true, "retain a ticket ten seconds before the seven-day limit"},
        {max_ticket_lifetime + 3600, (max_ticket_lifetime + 10) * 1000ULL, false, false, "decline a ticket ten seconds beyond seven days despite larger metadata"},
        {0, 0, false, false, "decline a zero-lifetime ticket"},
        {3600, 0, true, false, "decline a ticket with a future issuance timestamp"},
    }};

    // The valid-ticket cases serialize a PSK binder. Its binder key derivation
    // requires the hash of the empty transcript, just like the other PSK
    // ClientHello serialization tests.
    openssl_digest digest;
    binary_t empty;
    binary_t empty_hash;
    return_t digest_ret = digest.digest("sha256", empty, empty_hash);
    _test_case.test(digest_ret, __FUNCTION__, "prepare the empty transcript hash for PSK binder generation");
    if (errorcode_t::success != digest_ret) {
        return;
    }

    for (const auto& vector : vectors) {
        tls_session session;
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        session.get_keyvalue().set(session_tls_version, tls1_3);
        session.get_session_info(from_client).set_status(tls_handshake_type_t::finished);

        uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
        auto& ticket_kv = session.get_session_info(from_server).get_keyvalue();
        ticket_kv.set(session_ticket_lifetime, vector.ticket_lifetime);
        ticket_kv.set(session_ticket_age_add, 0x50607080);
        ticket_kv.set(session_ticket_timestamp, vector.future_timestamp ? now_ms + 1000 : now_ms - vector.ticket_age_ms);
        protection.get_secrets().assign(tls_secret_t::new_session_ticket, binary_t{0xaa});
        protection.get_secrets().assign(tls_secret_t::resumption_early, binary_t(32, 0x11));
        protection.get_secrets().assign(tls_secret_t::empty_hash, empty_hash);

        tls_handshake_client_hello client_hello(&session);
        client_hello.add_ciphersuite(0x1301);
        // This test covers PSK ticket eligibility, not 0-RTT data.
        // Keep pre_shared_key as the final ClientHello extension.
        auto psk_modes = new tls_extension_psk_key_exchange_modes(&client_hello);
        psk_modes->add(1);  // psk_dhe_ke
        client_hello.get_extensions().add(psk_modes);
        client_hello.get_extensions().add(tls_extension_type_t::pre_shared_key, from_client, &client_hello);

        binary_t encoded;
        return_t ret = client_hello.write(from_client, encoded);
        _test_case.test(ret, __FUNCTION__, vector.description);
        if (errorcode_t::success != ret) {
            continue;
        }

        if (vector.expect_resumption) {
            _test_case.assert(tls_flow_t::zero_rtt == protection.get_flow(), __FUNCTION__, "keep a ticket within both its advertised lifetime and seven-day maximum");
            _test_case.assert(!protection.get_secrets().get(tls_secret_t::new_session_ticket).empty(), __FUNCTION__, "retain a usable ticket");
            _test_case.assert(!protection.get_secrets().get(tls_secret_t::resumption_early).empty(), __FUNCTION__, "retain the resumption PSK for a usable ticket");
            _test_case.assert(vector.ticket_lifetime == ticket_kv.get(session_ticket_lifetime), __FUNCTION__, "preserve lifetime metadata for a usable ticket");
            _test_case.assert(0x50607080 == ticket_kv.get(session_ticket_age_add), __FUNCTION__, "preserve age_add metadata for a usable ticket");
        } else {
            _test_case.assert(tls_flow_t::one_rtt == protection.get_flow(), __FUNCTION__, "select a full handshake for an unusable ticket");
            _test_case.assert(protection.get_secrets().get(tls_secret_t::new_session_ticket).empty(), __FUNCTION__, "discard the unusable ticket");
            _test_case.assert(protection.get_secrets().get(tls_secret_t::resumption_early).empty(), __FUNCTION__, "discard the unusable ticket PSK");
            _test_case.assert(0 == ticket_kv.get(session_ticket_lifetime), __FUNCTION__, "clear unusable ticket lifetime metadata");
            _test_case.assert(0 == ticket_kv.get(session_ticket_age_add), __FUNCTION__, "clear unusable ticket age_add metadata");
            _test_case.assert(0 == ticket_kv.get(session_ticket_timestamp), __FUNCTION__, "clear unusable ticket issuance timestamp");
            _test_case.assert(0 == session.get_keyvalue().get(session_tls_version), __FUNCTION__, "clear the previous negotiated TLS version");
        }
    }
}

static void test_tls13_client_psk_writer_ticket_lifetime() {
    // Scenario under test: TLS 1.3 client PSK writer enforces ticket lifetime.
    // Action: serialize a PSK extension while the ticket remains within its effective lifetime.
    // Expected: emit no PSK extension for an expired or zero-lifetime ticket.
    _test_case.begin("TLS 1.3 client PSK writer enforces ticket lifetime");

    constexpr uint32 max_ticket_lifetime = 7 * 24 * 60 * 60;
    constexpr uint32 ticket_age_add = 0x50607080;
    const binary_t ticket = {0xaa, 0xbb, 0xcc};
    const binary_t resumption_psk(32, 0x11);

    auto verify_writer = [&](uint32 advertised_lifetime, uint64 ticket_age_ms, bool expect_success, const char* description) {
        tls_session session;
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        protection.get_secrets().assign(tls_secret_t::new_session_ticket, ticket);
        protection.get_secrets().assign(tls_secret_t::resumption_early, resumption_psk);

        uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
        auto& ticket_kv = session.get_session_info(from_server).get_keyvalue();
        ticket_kv.set(session_ticket_lifetime, advertised_lifetime);
        ticket_kv.set(session_ticket_age_add, ticket_age_add);
        ticket_kv.set(session_ticket_timestamp, now_ms - ticket_age_ms);

        tls_handshake_client_hello client_hello(&session);
        tls_extension_client_psk extension(&client_hello);
        binary_t wire;
        return_t ret = extension.write(from_client, wire);
        if (expect_success) {
            _test_case.test(ret, __FUNCTION__, description);
            if (errorcode_t::success == ret) {
                _test_case.assert(!wire.empty(), __FUNCTION__, "serialize a PSK extension while the ticket remains within its effective lifetime");
            }
        } else {
            _test_case.assert(errorcode_t::success != ret, __FUNCTION__, description);
            _test_case.assert(wire.empty(), __FUNCTION__, "emit no PSK extension for an expired or zero-lifetime ticket");
        }
    };

    verify_writer(3600, 3599000, true, "allow a PSK ticket before its advertised lifetime expires");
    verify_writer(3600, 3600001, false, "reject a PSK ticket one millisecond beyond its advertised lifetime");
    verify_writer(0, 0, false, "reject a zero-lifetime PSK ticket in the extension writer");
    verify_writer(max_ticket_lifetime + 3600, static_cast<uint64>(max_ticket_lifetime - 1) * 1000, true,
                  "allow a PSK ticket immediately before the seven-day cap when the advertised lifetime is longer");
    verify_writer(max_ticket_lifetime + 3600, static_cast<uint64>(max_ticket_lifetime) * 1000 + 1, false,
                  "reject a PSK ticket one millisecond beyond the seven-day cap even when the advertised lifetime is longer");
}

static void test_tls13_psk_ticket_age_add_wrap() {
    // Scenario under test: ticket_age_add obfuscation wraps modulo 2^32.
    // Action: serialize a ticket whose age_add is close to UINT32_MAX.
    // Expected: the wire value wraps, and subtracting age_add recovers the millisecond age.
    _test_case.begin("TLS 1.3 PSK ticket age_add wraps modulo 2^32");

    constexpr uint32 ticket_age_add = 0xfffffff0;
    const binary_t ticket = {0xaa, 0xbb, 0xcc};
    const binary_t resumption_psk(32, 0x11);

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    protection.get_secrets().assign(tls_secret_t::new_session_ticket, ticket);
    protection.get_secrets().assign(tls_secret_t::resumption_early, resumption_psk);

    uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    auto& ticket_kv = session.get_session_info(from_server).get_keyvalue();
    ticket_kv.set(session_ticket_lifetime, 3600);
    ticket_kv.set(session_ticket_age_add, ticket_age_add);
    ticket_kv.set(session_ticket_timestamp, now_ms - 1000);

    tls_handshake_client_hello client_hello(&session);
    tls_extension_client_psk extension(&client_hello);
    binary_t wire;
    return_t ret = extension.write(from_client, wire);
    _test_case.test(ret, __FUNCTION__, "serialize a PSK identity with a wrapping ticket_age_add");
    if (errorcode_t::success == ret) {
        constexpr size_t ticket_age_offset = 11;  // extension header + vector lengths + 3-byte identity
        _test_case.assert(wire.size() >= ticket_age_offset + sizeof(uint32), __FUNCTION__, "include the obfuscated ticket age");
        if (wire.size() >= ticket_age_offset + sizeof(uint32)) {
            uint32 obfuscated_ticket_age = (static_cast<uint32>(wire[ticket_age_offset]) << 24) | (static_cast<uint32>(wire[ticket_age_offset + 1]) << 16) |
                                           (static_cast<uint32>(wire[ticket_age_offset + 2]) << 8) | static_cast<uint32>(wire[ticket_age_offset + 3]);
            uint32 decoded_ticket_age = obfuscated_ticket_age - ticket_age_add;
            _test_case.assert(obfuscated_ticket_age < 60000, __FUNCTION__, "wrap the encoded age instead of saturating or widening it");
            _test_case.assert((decoded_ticket_age >= 1000) && (decoded_ticket_age < 60000), __FUNCTION__,
                              "recover the ticket age in milliseconds with modulo-2^32 subtraction");
        }
    }
}

void testcase_gpt_psk_ticket_age() {
    test_tls13_psk_ticket_age_limit();
    test_tls13_psk_expired_clienthello_fallback();
    test_tls13_client_ticket_age_fallback();
    test_tls13_client_psk_writer_ticket_lifetime();
    test_tls13_psk_ticket_age_add_wrap();
}
