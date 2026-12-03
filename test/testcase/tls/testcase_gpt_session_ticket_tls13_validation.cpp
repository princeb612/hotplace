/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_session_ticket_tls13_validation.cpp
 * @author GPT
 * @desc   TLS 1.3 NewSessionTicket lifetime, wire validation, and PSK-mode eligibility.
 */

#include <algorithm>
#include <chrono>
#include <memory>
#include <vector>

#include "testcase_gpt_common.hpp"

static void test_tls13_new_session_ticket_lifetime_boundaries(const char* function_name, uint32 max_ticket_lifetime) {
    // Scenario under test: TLS 1.3 NewSessionTicket lifetime boundaries.
    // Action: parse tickets with zero, boundary, and over-limit lifetimes.
    // Expected: cap cached lifetime at seven days and discard zero-lifetime tickets.
    const std::array<uint32, 4> lifetimes = {0, max_ticket_lifetime - 1, max_ticket_lifetime, max_ticket_lifetime + 1};

    for (uint32 lifetime : lifetimes) {
        binary_t wire = {0x04, 0x00, 0x00, 0x0e};
        wire.push_back((byte_t)(lifetime >> 24));
        wire.push_back((byte_t)(lifetime >> 16));
        wire.push_back((byte_t)(lifetime >> 8));
        wire.push_back((byte_t)lifetime);
        // Zero age_add, empty nonce, one-byte ticket identity, and empty extensions.
        wire.insert(wire.end(), {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xaa, 0x00, 0x00});

        tls_session session;
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        protection.get_secrets().assign(tls_secret_t::resumption_early, binary_t(32, 0x22));
        if (0 != lifetime) {
            protection.get_secrets().assign(tls_secret_t::res_master, binary_t(32, 0x11));
        }

        tls_handshake_new_session_ticket ticket(&session);
        size_t pos = 0;
        return_t ret = ticket.read(from_server, wire.data(), wire.size(), pos);
        _test_case.test(ret, function_name, "read NewSessionTicket lifetime boundary");
        if (errorcode_t::success != ret) {
            continue;
        }

        uint32 expected_lifetime = (lifetime > max_ticket_lifetime) ? max_ticket_lifetime : lifetime;
        uint32 stored_lifetime = t_narrow_cast(session.get_session_info(from_server).get_keyvalue().get(session_ticket_lifetime));
        _test_case.assert(expected_lifetime == stored_lifetime, function_name, "cap cached ticket lifetime at seven days");
        _test_case.assert(wire.size() == pos, function_name, "consume complete NewSessionTicket message");

        const binary_t& stored_ticket = session.get_tls_protection().get_secrets().get(tls_secret_t::new_session_ticket);
        if (0 == lifetime) {
            _test_case.assert(stored_ticket.empty(), function_name, "discard a zero-lifetime ticket immediately");
            _test_case.assert(binary_t(32, 0x22) == session.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early), function_name,
                              "leave the active early secret untouched when discarding a zero-lifetime ticket");
            const auto& ticket_kv = session.get_session_info(from_server).get_keyvalue();
            _test_case.assert(0 == ticket_kv.get(session_ticket_lifetime), function_name, "clear zero-lifetime ticket lifetime metadata");
            _test_case.assert(0 == ticket_kv.get(session_ticket_age_add), function_name, "clear zero-lifetime ticket age_add metadata");
            _test_case.assert(0 == ticket_kv.get(session_ticket_timestamp), function_name, "clear zero-lifetime ticket issuance timestamp");
        } else {
            _test_case.assert(binary_t{0xaa} == stored_ticket, function_name, "retain a nonzero-lifetime ticket");
        }
    }
}

static void test_tls13_new_session_ticket_rejects_empty_identity(const char* function_name) {
    // Scenario under test: TLS 1.3 NewSessionTicket with an empty ticket identity.
    // Action: parse a ticket whose opaque identity has zero length.
    // Expected: reject it without replacing previously cached metadata.
    // RFC 8446 requires a non-empty ticket identity (opaque<1..2^16-1>).
    // Reject an empty identity before changing any previously cached ticket metadata.
    {
        const binary_t empty_identity_ticket = {
            0x04, 0x00, 0x00, 0x0d,  // NewSessionTicket, 13-byte body
            0x00, 0x00, 0x0e, 0x10,  // lifetime = 3600
            0x01, 0x02, 0x03, 0x04,  // age_add
            0x00,                    // empty nonce
            0x00, 0x00,              // empty ticket identity (invalid)
            0x00, 0x00               // empty extensions
        };
        tls_session empty_identity_session;
        empty_identity_session.set_type(session_type_t::tls);
        auto& empty_identity_protection = empty_identity_session.get_tls_protection();
        empty_identity_protection.set_tls_version(tls1_3);
        empty_identity_protection.set_cipher_suite(0x1301);
        empty_identity_protection.get_secrets().assign(tls_secret_t::res_master, binary_t(32, 0x11));
        auto& empty_identity_kv = empty_identity_session.get_session_info(from_server).get_keyvalue();
        empty_identity_kv.set(session_ticket_lifetime, 1234);
        empty_identity_kv.set(session_ticket_age_add, 0x11223344);
        empty_identity_kv.set(session_ticket_timestamp, uint64(0x0102030405060708ULL));

        tls_handshake_new_session_ticket empty_identity_message(&empty_identity_session);
        size_t empty_identity_pos = 0;
        return_t empty_identity_ret = empty_identity_message.read(from_server, empty_identity_ticket.data(), empty_identity_ticket.size(), empty_identity_pos);
        _test_case.assert(errorcode_t::success != empty_identity_ret, function_name, "reject a NewSessionTicket with an empty ticket identity");
        _test_case.assert(empty_identity_session.get_resumption_tickets().empty(), function_name, "do not cache an empty ticket identity");
        _test_case.assert(empty_identity_protection.get_secrets().get(tls_secret_t::new_session_ticket).empty(), function_name,
                          "do not publish an empty ticket identity as the legacy ticket");
        _test_case.assert(1234 == empty_identity_kv.get(session_ticket_lifetime), function_name, "preserve prior lifetime metadata for an invalid empty identity");
        _test_case.assert(0x11223344 == empty_identity_kv.get(session_ticket_age_add), function_name, "preserve prior age_add metadata for an invalid empty identity");
        _test_case.assert(uint64(0x0102030405060708ULL) == empty_identity_kv.get(session_ticket_timestamp), function_name,
                          "preserve prior timestamp metadata for an invalid empty identity");
    }
}

static void test_tls13_new_session_ticket_rejects_missing_resumption_secret(const char* function_name) {
    // Scenario under test: TLS 1.3 NewSessionTicket when the resumption master secret is unavailable.
    // Action: parse a ticket with a valid identity but no derivable PSK.
    // Expected: reject it and preserve prior ticket metadata.
    // If the ticket PSK cannot be derived, do not publish its metadata
    // over a previously usable ticket's compatibility fields.
    {
        const binary_t valid_identity_missing_secret = {
            0x04, 0x00, 0x00, 0x0f,  // NewSessionTicket, 15-byte body
            0x00, 0x00, 0x0e, 0x10,  // lifetime = 3600
            0x01, 0x02, 0x03, 0x04,  // age_add
            0x01, 0x01,              // nonce length + nonce
            0x00, 0x01, 0xaa,        // one-byte ticket identity
            0x00, 0x00               // empty extensions
        };
        tls_session missing_secret_session;
        missing_secret_session.set_type(session_type_t::tls);
        auto& missing_secret_protection = missing_secret_session.get_tls_protection();
        missing_secret_protection.set_tls_version(tls1_3);
        missing_secret_protection.set_cipher_suite(0x1301);
        auto& missing_secret_kv = missing_secret_session.get_session_info(from_server).get_keyvalue();
        missing_secret_kv.set(session_ticket_lifetime, 1234);
        missing_secret_kv.set(session_ticket_age_add, 0x11223344);
        missing_secret_kv.set(session_ticket_timestamp, uint64(0x0102030405060708ULL));

        tls_handshake_new_session_ticket missing_secret_message(&missing_secret_session);
        size_t missing_secret_pos = 0;
        return_t missing_secret_ret =
            missing_secret_message.read(from_server, valid_identity_missing_secret.data(), valid_identity_missing_secret.size(), missing_secret_pos);
        _test_case.assert(errorcode_t::success != missing_secret_ret, function_name, "reject a NewSessionTicket when its resumption master secret is unavailable");
        _test_case.assert(missing_secret_session.get_resumption_tickets().empty(), function_name, "do not cache a ticket whose PSK could not be derived");
        _test_case.assert(missing_secret_protection.get_secrets().get(tls_secret_t::new_session_ticket).empty(), function_name,
                          "do not publish a ticket identity whose PSK could not be derived");
        _test_case.assert(1234 == missing_secret_kv.get(session_ticket_lifetime), function_name, "preserve prior lifetime metadata when PSK derivation fails");
        _test_case.assert(0x11223344 == missing_secret_kv.get(session_ticket_age_add), function_name, "preserve prior age_add metadata when PSK derivation fails");
        _test_case.assert(uint64(0x0102030405060708ULL) == missing_secret_kv.get(session_ticket_timestamp), function_name,
                          "preserve prior timestamp metadata when PSK derivation fails");
    }
}

static void test_tls13_new_session_ticket_rejects_malformed_early_data(const char* function_name) {
    // Scenario under test: TLS 1.3 NewSessionTicket with malformed early_data extension.
    // Action: parse an early_data extension with an invalid body length.
    // Expected: reject the ticket and preserve prior metadata.
    // A malformed early_data extension in NewSessionTicket must not be
    // silently accepted when the extension parser reports a format error.
    {
        // lifetime=3600, age_add=0, empty nonce, ticket={0xaa},
        // early_data extension with an invalid three-byte body (expects uint32).
        binary_t malformed_ticket_extension = {0x04, 0x00, 0x00, 0x15, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00,
                                               0x00, 0x01, 0xaa, 0x00, 0x07, 0x00, 0x2a, 0x00, 0x03, 0x00, 0x00, 0x00};
        tls_session malformed_session;
        malformed_session.set_type(session_type_t::tls);
        auto& malformed_protection = malformed_session.get_tls_protection();
        malformed_protection.set_tls_version(tls1_3);
        malformed_protection.set_cipher_suite(0x1301);
        malformed_protection.get_secrets().assign(tls_secret_t::res_master, binary_t(32, 0x11));
        auto& malformed_ticket_kv = malformed_session.get_session_info(from_server).get_keyvalue();
        malformed_ticket_kv.set(session_ticket_lifetime, 1234);
        malformed_ticket_kv.set(session_ticket_age_add, 0x11223344);
        malformed_ticket_kv.set(session_ticket_timestamp, uint64(0x0102030405060708ULL));

        tls_handshake_new_session_ticket malformed_ticket(&malformed_session);
        size_t malformed_pos = 0;
        return_t malformed_ret = malformed_ticket.read(from_server, malformed_ticket_extension.data(), malformed_ticket_extension.size(), malformed_pos);
        _test_case.assert(errorcode_t::success != malformed_ret, function_name, "reject a NewSessionTicket whose early_data extension body is malformed");
        _test_case.assert(malformed_session.get_resumption_tickets().empty(), function_name, "do not cache a ticket after its extension list fails to parse");
        _test_case.assert(1234 == malformed_ticket_kv.get(session_ticket_lifetime), function_name,
                          "preserve prior ticket lifetime metadata when extension parsing fails");
        _test_case.assert(0x11223344 == malformed_ticket_kv.get(session_ticket_age_add), function_name,
                          "preserve prior ticket age_add metadata when extension parsing fails");
        _test_case.assert(uint64(0x0102030405060708ULL) == malformed_ticket_kv.get(session_ticket_timestamp), function_name,
                          "preserve prior ticket timestamp when extension parsing fails");
    }
}

static void test_tls13_new_session_ticket_preserves_ticket_early_data_allowance(const char* function_name) {
    // Scenario under test: independent max_early_data_size values for multiple TLS 1.3 tickets.
    // Action: parse two tickets with distinct early-data allowances.
    // Expected: cache each allowance with its corresponding ticket identity.
    // Preserve the max_early_data_size advertised by each ticket independently.
    {
        auto make_early_data_ticket = [](uint8 nonce, uint8 identity, uint32 max_early_data_size) {
            binary_t wire = {0x04, 0x00, 0x00, 0x17};
            auto append_u32 = [&](uint32 value) {
                wire.push_back(static_cast<byte_t>(value >> 24));
                wire.push_back(static_cast<byte_t>(value >> 16));
                wire.push_back(static_cast<byte_t>(value >> 8));
                wire.push_back(static_cast<byte_t>(value));
            };
            append_u32(3600);
            append_u32(0x01020304);
            wire.push_back(1);
            wire.push_back(nonce);
            wire.push_back(0);
            wire.push_back(1);
            wire.push_back(identity);
            wire.push_back(0);
            wire.push_back(8);
            wire.push_back(0);
            wire.push_back(0x2a);
            wire.push_back(0);
            wire.push_back(4);
            append_u32(max_early_data_size);
            return wire;
        };

        tls_session early_data_session;
        early_data_session.set_type(session_type_t::tls);
        auto& early_data_protection = early_data_session.get_tls_protection();
        early_data_protection.set_tls_version(tls1_3);
        early_data_protection.set_cipher_suite(0x1301);
        early_data_protection.get_secrets().assign(tls_secret_t::res_master, binary_t(32, 0x11));

        const binary_t first_wire = make_early_data_ticket(0x11, 0xa1, 4096);
        const binary_t second_wire = make_early_data_ticket(0x22, 0xa2, 8192);
        tls_handshake_new_session_ticket first_ticket(&early_data_session);
        tls_handshake_new_session_ticket second_ticket(&early_data_session);
        size_t first_pos = 0;
        size_t second_pos = 0;
        return_t first_ret = first_ticket.read(from_server, first_wire.data(), first_wire.size(), first_pos);
        return_t second_ret = second_ticket.read(from_server, second_wire.data(), second_wire.size(), second_pos);
        _test_case.test(first_ret, function_name, "parse the first ticket's early-data allowance");
        _test_case.test(second_ret, function_name, "parse the second ticket's early-data allowance");
        _test_case.assert(first_wire.size() == first_pos, function_name, "consume the complete first early-data ticket");
        _test_case.assert(second_wire.size() == second_pos, function_name, "consume the complete second early-data ticket");

        tls_resumption_ticket cached_first;
        tls_resumption_ticket cached_second;
        bool found_first = early_data_session.find_resumption_ticket(binary_t{0xa1}, cached_first);
        bool found_second = early_data_session.find_resumption_ticket(binary_t{0xa2}, cached_second);
        _test_case.assert(found_first && found_second, function_name, "cache both tickets with their independent identities");
        if (found_first && found_second) {
            _test_case.assert(4096 == cached_first.max_early_data_size, function_name, "retain the first ticket's max_early_data_size");
            _test_case.assert(8192 == cached_second.max_early_data_size, function_name, "retain the second ticket's max_early_data_size");
        }
    }
}

static void test_tls13_new_session_ticket_rejects_truncated_body(const char* function_name) {
    // Scenario under test: truncated TLS 1.3 NewSessionTicket body.
    // Action: parse a body ending before ticket_nonce_len.
    // Expected: reject it without caching a partially decoded ticket.
    // The fixed and length-prefixed fields of NewSessionTicket must all be
    // present; a truncated body must not be treated as a partially decoded ticket.
    {
        // The body ends immediately after ticket_age_add, before ticket_nonce_len.
        binary_t truncated_ticket = {0x04, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02};
        tls_session truncated_session;
        truncated_session.set_type(session_type_t::tls);
        auto& truncated_protection = truncated_session.get_tls_protection();
        truncated_protection.set_tls_version(tls1_3);
        truncated_protection.set_cipher_suite(0x1301);

        tls_handshake_new_session_ticket truncated_message(&truncated_session);
        size_t truncated_pos = 0;
        return_t truncated_ret = truncated_message.read(from_server, truncated_ticket.data(), truncated_ticket.size(), truncated_pos);
        _test_case.assert(errorcode_t::success != truncated_ret, function_name, "reject a truncated NewSessionTicket body");
        _test_case.assert(truncated_session.get_resumption_tickets().empty(), function_name, "do not cache a partially decoded NewSessionTicket");
    }
}

static void test_tls13_new_session_ticket_serializes_bounded_lifetime(const char* function_name, uint32 max_ticket_lifetime) {
    // Scenario under test: serialized server-issued TLS 1.3 NewSessionTicket lifetime.
    // Action: serialize a NewSessionTicket and inspect its wire fields.
    // Expected: keep wire lifetime within seven days and omit early_data when unset.
    // Verify the server's generated NewSessionTicket on the serialized
    // handshake wire, not only the client-side lifetime handling.
    {
        tls_session session;
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        protection.get_secrets().assign(tls_secret_t::res_master, binary_t(32, 0x11));

        tls_handshake_new_session_ticket ticket(&session);
        binary_t wire;
        return_t ret = ticket.write(from_server, wire);
        _test_case.test(ret, function_name, "serialize a server-issued TLS 1.3 NewSessionTicket");
        if (errorcode_t::success == ret) {
            _test_case.assert(wire.size() >= 8, function_name, "emit a complete NewSessionTicket handshake header and lifetime");
            if (wire.size() >= 8) {
                uint32 body_size = (static_cast<uint32>(wire[1]) << 16) | (static_cast<uint32>(wire[2]) << 8) | wire[3];
                uint32 wire_lifetime = (static_cast<uint32>(wire[4]) << 24) | (static_cast<uint32>(wire[5]) << 16) | (static_cast<uint32>(wire[6]) << 8) | wire[7];
                _test_case.assert(static_cast<uint8>(tls_handshake_type_t::new_session_ticket) == wire[0], function_name,
                                  "serialize the NewSessionTicket handshake message type");
                _test_case.assert(wire.size() == 4 + body_size, function_name, "handshake length matches the serialized ticket body");
                _test_case.assert(wire_lifetime <= max_ticket_lifetime, function_name, "server does not advertise a ticket lifetime greater than seven days");
                uint32 stored_lifetime = t_narrow_cast(session.get_session_info(from_server).get_keyvalue().get(session_ticket_lifetime));
                _test_case.assert(wire_lifetime == stored_lifetime, function_name, "store the same ticket lifetime that was serialized on the wire");
                _test_case.assert((0x00 == wire[wire.size() - 2]) && (0x00 == wire[wire.size() - 1]), function_name,
                                  "omit the ticket early_data extension when no allowance is configured");
                auto issued_tickets = session.get_resumption_tickets();
                _test_case.assert(1 == issued_tickets.size(), function_name, "retain the server-issued ticket");
                if (1 == issued_tickets.size()) {
                    _test_case.assert(0 == issued_tickets.front().max_early_data_size, function_name,
                                      "keep the server-side ticket allowance at zero when early_data is absent");
                }
                _test_case.assert(0 == session.get_session_info(from_server).get_keyvalue().get(session_ticket_max_early_data_size), function_name,
                                  "keep the legacy ticket allowance at zero when early_data is absent");
            }
        }
    }
}

static void test_tls13_new_session_ticket_lifetime() {
    // Scenario under test: TLS 1.3 NewSessionTicket lifetime and cache integrity.
    // Action: exercise lifetime boundaries, malformed tickets, per-ticket early-data metadata, and serialization.
    // Expected: reject invalid tickets, preserve cache state, and enforce the seven-day lifetime cap.
    _test_case.begin("TLS 1.3 NewSessionTicket lifetime limit");

    const uint32 max_ticket_lifetime = 7 * 24 * 60 * 60;
    test_tls13_new_session_ticket_lifetime_boundaries(__FUNCTION__, max_ticket_lifetime);
    test_tls13_new_session_ticket_rejects_empty_identity(__FUNCTION__);
    test_tls13_new_session_ticket_rejects_missing_resumption_secret(__FUNCTION__);
    test_tls13_new_session_ticket_rejects_malformed_early_data(__FUNCTION__);
    test_tls13_new_session_ticket_preserves_ticket_early_data_allowance(__FUNCTION__);
    test_tls13_new_session_ticket_rejects_truncated_body(__FUNCTION__);
    test_tls13_new_session_ticket_serializes_bounded_lifetime(__FUNCTION__, max_ticket_lifetime);
}

static void test_tls13_new_session_ticket_rejects_malformed_early_data_length() {
    // Action: Action: parse early_data extension vectors with invalid declared lengths and payload sizes.
    // Scenario under test: NewSessionTicket early_data must contain exactly one uint32.
    // Expected: zero-, three-, and five-byte values are rejected with fatal decode_error.
    _test_case.begin("TLS 1.3 NewSessionTicket rejects malformed early_data lengths");

    const uint16 malformed_lengths[] = {0, 3, 5};
    for (size_t i = 0; i < (sizeof(malformed_lengths) / sizeof(malformed_lengths[0])); ++i) {
        const uint16 value_length = malformed_lengths[i];
        const uint16 extension_length = static_cast<uint16>(4 + value_length);
        const uint32 body_length = static_cast<uint32>(18 + value_length);
        binary_t wire = {0x04,
                         static_cast<byte_t>(body_length >> 16),
                         static_cast<byte_t>(body_length >> 8),
                         static_cast<byte_t>(body_length),
                         0x00,
                         0x00,
                         0x0e,
                         0x10,  // ticket_lifetime = 3600
                         0x00,
                         0x00,
                         0x00,
                         0x00,  // ticket_age_add
                         0x00,  // empty ticket_nonce
                         0x00,
                         0x01,
                         0xaa,  // one-byte ticket identity
                         static_cast<byte_t>(extension_length >> 8),
                         static_cast<byte_t>(extension_length),
                         0x00,
                         0x2a,
                         static_cast<byte_t>(value_length >> 8),
                         static_cast<byte_t>(value_length)};
        for (uint16 j = 0; j < value_length; ++j) {
            wire.push_back(0x11);
        }

        tls_session session;
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        protection.get_secrets().assign(tls_secret_t::res_master, binary_t(32, 0x11));

        tls_handshake_new_session_ticket ticket(&session);
        size_t pos = 0;
        return_t ret = ticket.read(from_server, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject an early_data value that is not exactly four bytes");

        size_t decode_error_count = test_count_fatal_alert(session, from_server, tls_alertdesc_t::decode_error);
        _test_case.assert(1 == decode_error_count, __FUNCTION__, "queue exactly one fatal decode_error for a malformed early_data value");
        _test_case.assert(session.get_resumption_tickets().empty(), __FUNCTION__, "do not cache a ticket with a malformed early_data value");
        _test_case.assert(session.get_tls_protection().get_secrets().get(tls_secret_t::new_session_ticket).empty(), __FUNCTION__,
                          "do not publish a malformed ticket identity");
    }
}

static void test_tls13_new_session_ticket_respects_advertised_psk_modes() {
    // Action: Action: vary the client's advertised PSK key-exchange modes before server ticket issuance.
    // Scenario under test: TLS 1.3 NewSessionTicket respects advertised PSK key-exchange modes.
    // Expected: decline ticket issuance when no advertised PSK mode is supported.
    _test_case.begin("TLS 1.3 NewSessionTicket respects advertised PSK key-exchange modes");

    tls_session session;
    session.set_type(session_type_t::tls);
    session.get_tls_protection().set_tls_version(tls1_3);
    session.get_tls_protection().set_cipher_suite(0x1301);
    session.get_tls_protection().get_secrets().assign(tls_secret_t::res_master, binary_t(32, 0x11));
    session.get_keyvalue().set(session_client_psk_modes_present, 1);
    session.get_keyvalue().set(session_client_psk_modes, 0);

    tls_handshake_new_session_ticket ticket(&session);
    binary_t wire;
    return_t ret = ticket.write(from_server, wire);
    _test_case.assert(errorcode_t::not_supported == ret, __FUNCTION__, "decline ticket issuance when no advertised PSK mode is supported");
    _test_case.assert(wire.empty(), __FUNCTION__, "emit no NewSessionTicket for incompatible advertised modes");
}

void testcase_gpt_session_ticket_tls13_validation() {
    test_tls13_new_session_ticket_rejects_malformed_early_data_length();
    test_tls13_new_session_ticket_respects_advertised_psk_modes();
    test_tls13_new_session_ticket_lifetime();
}
