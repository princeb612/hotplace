/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_extension.cpp
 * @author GPT
 * @desc   TLS 1.3 PSK extension framing, message-context validation, and state rollback.
 */

#include <algorithm>
#include <chrono>
#include <utility>

#include "testcase_gpt_common.hpp"
static void test_tls13_encrypted_extensions_write_failure_rolls_back_psk_state() {
    // Scenario under test: EncryptedExtensions serialization failure rolls back provisional early_data extension state.
    // Action: serialize early_data, force a later extension writer to fail, and inspect output, PSK secrets, and handshake state.
    // Expected: emit no partial extension vector, restore early_data acceptance state, and preserve the already-selected PSK schedule.
    _test_case.begin("TLS 1.3 EncryptedExtensions serialization failure rolls back extension state");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    protection.set_flow(tls_flow_t::zero_rtt);

    auto& secrets = protection.get_secrets();
    const binary_t resumption_early(32, 0x11);
    secrets.assign(tls_secret_t::resumption_early, resumption_early);
    const binary_t binder_hash(32, 0x22);
    const binary_t binder_key(32, 0x33);
    const binary_t binder_finished_key(32, 0x44);
    const binary_t binder_finished(32, 0x55);
    secrets.assign(tls_secret_t::resumption_binder_hash, binder_hash);
    secrets.assign(tls_secret_t::resumption_binder_key, binder_key);
    secrets.assign(tls_secret_t::resumption_finished_key, binder_finished_key);
    secrets.assign(tls_secret_t::resumption_finished, binder_finished);
    secrets.assign(tls_secret_t::c_e_traffic, binary_t(32, 0x66));
    secrets.assign(tls_secret_t::e_exp_master, binary_t(32, 0x77));
    secrets.assign(tls_secret_t::c_e_traffic_key, binary_t(16, 0x88));
    secrets.assign(tls_secret_t::c_e_traffic_iv, binary_t(12, 0x99));
    secrets.assign(tls_secret_t::c_hs_traffic, binary_t(32, 0xaa));

    auto& kv = session.get_keyvalue();
    kv.set(session_server_psk_selected_identity, 0);
    kv.set(session_server_psk_key_exchange_mode, 1);
    kv.set(session_server_psk_ticket_cipher_suite, 0x1301);

    tls13_resumption_ticket ticket;
    ticket.identity = {0xa1, 0xb2};
    ticket.psk = resumption_early;
    ticket.version = static_cast<uint16>(tls1_3);
    ticket.cipher_suite = 0x1301;
    ticket.max_early_data_size = 4096;
    session.set_offered_resumption_tickets({ticket});
    session.set_early_data_ticket(ticket);

    auto& early_state = session.get_session_info(from_server).get_keyvalue();
    early_state.set(session_early_data_offered, 1);
    early_state.set(session_early_data_offered_initial, 1);
    early_state.set(session_early_data_limit, 1024);
    early_state.set(session_early_data_accepted, 0);
    session.get_session_info(from_client).begin_protection();
    session.update_session_status(session_status_client_hello);
    session.update_session_status(session_status_server_hello);
    const uint32 original_session_status = session.get_session_status();

    // Prove the fixture is eligible: the direct early_data writer provisionally
    // marks acceptance, which the enclosing extension-vector writer must undo
    // if a later extension fails.
    tls_handshake_encrypted_extensions early_data_probe(&session);
    tls_extension_early_data early_data_probe_extension(&early_data_probe);
    binary_t early_data_probe_wire;
    return_t ret = early_data_probe_extension.write(from_server, early_data_probe_wire);
    _test_case.test(ret, __FUNCTION__, "serialize an eligible early_data indication");
    _test_case.assert(1 == early_state.get(session_early_data_accepted), __FUNCTION__, "observe the provisional early_data acceptance side effect");
    early_state.set(session_early_data_accepted, 0);

    tls_handshake_encrypted_extensions encrypted_extensions(&session);
    encrypted_extensions.get_extensions().add(new tls_extension_early_data(&encrypted_extensions));
    auto invalid_modes = new tls_extension_psk_key_exchange_modes(&encrypted_extensions);
    invalid_modes->add(1);
    encrypted_extensions.get_extensions().add(invalid_modes);

    binary_t wire;
    ret = encrypted_extensions.write(from_server, wire);
    // This failure is intentional: the following assertion verifies the expected error code.
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "return the extension serialization error");
    _test_case.assert(wire.empty(), __FUNCTION__, "do not emit a partial EncryptedExtensions message");

    _test_case.assert(tls_flow_t::zero_rtt == protection.get_flow(), __FUNCTION__, "preserve the active 0-RTT decision flow for a corrected retry");
    _test_case.assert(0 == kv.get(session_server_psk_selected_identity), __FUNCTION__, "preserve the selected PSK identity");
    _test_case.assert(1 == kv.get(session_server_psk_key_exchange_mode), __FUNCTION__, "preserve the selected PSK exchange mode");
    _test_case.assert(0x1301 == kv.get(session_server_psk_ticket_cipher_suite), __FUNCTION__, "preserve the selected ticket cipher suite");
    _test_case.assert(resumption_early == secrets.get(tls_secret_t::resumption_early), __FUNCTION__,
                      "preserve the PSK Early Secret after a retryable local write failure");
    _test_case.assert(binder_hash == secrets.get(tls_secret_t::resumption_binder_hash), __FUNCTION__, "preserve the binder transcript hash");
    _test_case.assert(binder_key == secrets.get(tls_secret_t::resumption_binder_key), __FUNCTION__, "preserve the binder key");
    _test_case.assert(binder_finished_key == secrets.get(tls_secret_t::resumption_finished_key), __FUNCTION__, "preserve the binder Finished key");
    _test_case.assert(binder_finished == secrets.get(tls_secret_t::resumption_finished), __FUNCTION__, "preserve the binder Finished value");
    _test_case.assert(false == secrets.get(tls_secret_t::c_hs_traffic).empty(), __FUNCTION__, "preserve the installed client handshake traffic secret");

    _test_case.assert(1 == session.get_offered_resumption_tickets().size(), __FUNCTION__, "preserve the offered-ticket snapshot");
    _test_case.assert(ticket.identity == session.get_early_data_ticket().identity, __FUNCTION__, "preserve the provisional early-data ticket");
    _test_case.assert(1 == early_state.get(session_early_data_offered), __FUNCTION__, "preserve the early-data offer state");
    _test_case.assert(1 == early_state.get(session_early_data_offered_initial), __FUNCTION__, "preserve the initial early-data offer state");
    _test_case.assert(1024 == early_state.get(session_early_data_limit), __FUNCTION__, "preserve the early-data allowance");
    _test_case.assert(0 == early_state.get(session_early_data_accepted), __FUNCTION__, "restore the pre-write early_data acceptance value");
    _test_case.assert(original_session_status == session.get_session_status(), __FUNCTION__, "preserve aggregate handshake status after the local write failure");
}

static void test_tls13_clienthello_extension_vector_message_boundary() {
    // Scenario under test: TLS 1.3 ClientHello extension vectors cannot consume bytes beyond their enclosing handshake message.
    // Action: declare extension lengths that cross the ClientHello boundary or contain truncated extension headers/bodies.
    // Expected: reject each malformed vector with bad_format and exactly one fatal decode_error without parsing trailing bytes.
    _test_case.begin("TLS 1.3 ClientHello extension vector stays inside its handshake message");

    tls_session session;
    session.set_type(session_type_t::tls);
    session.get_tls_protection().set_tls_version(tls1_3);

    tls_handshake_client_hello handshake(&session);
    binary_stream body_stream;
    body_stream.set_endian(true)
        .append(static_cast<uint16>(0x0303))   // legacy_version
        .append(binary_t(32, 0x00))            // random
        .append(static_cast<uint8>(0x00))      // legacy_session_id length
        .append(static_cast<uint16>(0x0002))   // cipher_suites length
        .append(static_cast<uint16>(0x1301))   // TLS_AES_128_GCM_SHA256
        .append(static_cast<uint8>(0x01))      // legacy_compression_methods length
        .append(static_cast<uint8>(0x00))      // null compression method
        .append(static_cast<uint16>(0x0004));  // extension vector claims four bytes outside ClientHello

    // These bytes follow the declared ClientHello message. They resemble an
    // empty unknown extension and must not be consumed as part of its vector.
    binary_stream wire_stream;
    wire_stream.set_endian(true)
        .append(static_cast<uint8>(tls_handshake_type_t::client_hello))
        .append24(0x2b)  // ClientHello handshake header: 43-byte body
        .append(body_stream.get())
        .append(binary_t{0xff, 0xff, 0x00, 0x00});
    binary_t wire = std::move(wire_stream.get());

    size_t pos = 0;
    return_t ret = handshake.read(from_client, wire.data(), wire.size(), pos);
    _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject an extension vector that crosses the ClientHello message boundary");
    _test_case.assert(0 == handshake.get_extensions().size(), __FUNCTION__, "do not parse trailing bytes as a ClientHello extension");

    size_t decode_error_count = 0;
    decode_error_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::decode_error);
    _test_case.assert(1 == decode_error_count, __FUNCTION__, "report exactly one fatal decode_error for the malformed ClientHello extension length");

    const std::array<binary_t, 2> truncated_extension_vectors = {
        binary_t{0xff},
        binary_t{0xff, 0xff, 0x00, 0x01},
    };
    for (const auto& extensions : truncated_extension_vectors) {
        tls_session truncated_session;
        truncated_session.set_type(session_type_t::tls);
        truncated_session.get_tls_protection().set_tls_version(tls1_3);
        tls_handshake_client_hello truncated_handshake(&truncated_session);

        binary_stream truncated_body_stream;
        truncated_body_stream.set_endian(true)
            .append(static_cast<uint16>(0x0303))  // legacy_version
            .append(binary_t(32, 0x00))           // random
            .append(static_cast<uint8>(0x00))     // legacy_session_id length
            .append(static_cast<uint16>(0x0002))  // cipher_suites length
            .append(static_cast<uint16>(0x1301))  // TLS_AES_128_GCM_SHA256
            .append(static_cast<uint8>(0x01))     // legacy_compression_methods length
            .append(static_cast<uint8>(0x00))     // null compression method
            .append(static_cast<uint16>(extensions.size()))
            .append(extensions);
        binary_t truncated_body = std::move(truncated_body_stream.get());

        binary_stream truncated_wire_stream;
        truncated_wire_stream.set_endian(true)
            .append(static_cast<uint8>(tls_handshake_type_t::client_hello))
            .append24(t_narrow_cast(truncated_body.size()))
            .append(truncated_body);
        binary_t truncated_wire = std::move(truncated_wire_stream.get());

        size_t truncated_pos = 0;
        return_t truncated_ret = truncated_handshake.read(from_client, truncated_wire.data(), truncated_wire.size(), truncated_pos);
        _test_case.assert(errorcode_t::bad_format == truncated_ret, __FUNCTION__, "reject a truncated extension header or body in a complete ClientHello");

        size_t truncated_decode_error_count = 0;
        truncated_decode_error_count = test_count_fatal_alert(truncated_session, from_client, tls_alertdesc_t::decode_error);
        _test_case.assert(1 == truncated_decode_error_count, __FUNCTION__, "report exactly one fatal decode_error for a truncated ClientHello extension");
    }
}

static void test_tls13_psk_modes_unknown_and_duplicate_values() {
    // Scenario under test: TLS 1.3 PSK key-exchange-modes ignores unknown values and tolerates duplicates.
    // Action: parse a non-empty PSK mode vector containing unknown or duplicate values.
    // Expected: consume the complete vector, ignore unknown values, and retain only distinct recognized modes.
    _test_case.begin("TLS 1.3 PSK key-exchange-modes ignores unknown values and tolerates duplicates");

    const std::array<std::pair<binary_t, uint8>, 3> cases = {{
        {binary_t{0x00, 0x2d, 0x00, 0x04, 0x03, 0x01, 0xfe, 0x01}, 0x02},
        {binary_t{0x00, 0x2d, 0x00, 0x03, 0x02, 0x01, 0x01}, 0x02},
        {binary_t{0x00, 0x2d, 0x00, 0x02, 0x01, 0xfe}, 0x00},
    }};

    for (const auto& test_case : cases) {
        tls_session session;
        session.set_type(session_type_t::tls);
        tls_handshake_client_hello handshake(&session);
        tls_extension_psk_key_exchange_modes extension(&handshake);
        size_t pos = 0;
        return_t ret = extension.read(from_client, test_case.first.data(), test_case.first.size(), pos);
        _test_case.test(ret, __FUNCTION__, "parse a non-empty PSK mode vector containing unknown or duplicate values");
        if (errorcode_t::success == ret) {
            _test_case.assert(test_case.first.size() == pos, __FUNCTION__, "consume the complete PSK mode extension");
            _test_case.assert(test_case.second == extension.get_modes(), __FUNCTION__, "retain only the distinct, recognized PSK modes");
        }
    }
}

static void test_tls13_psk_modes_malformed_length_alert() {
    // Scenario under test: TLS 1.3 psk_key_exchange_modes rejects empty and length-mismatched vectors.
    // Action: parse an empty vector and a vector whose declared element count exceeds its available bytes.
    // Expected: reject each malformed vector with bad_format and exactly one fatal decode_error.
    _test_case.begin("TLS 1.3 PSK key-exchange-modes malformed vector decode_error");

    const std::array<binary_t, 2> malformed_extensions = {
        binary_t{0x00, 0x2d, 0x00, 0x00},
        binary_t{0x00, 0x2d, 0x00, 0x02, 0x02, 0x01},
    };

    for (const auto& wire : malformed_extensions) {
        tls_session session;
        session.set_type(session_type_t::tls);
        tls_handshake_client_hello handshake(&session);
        tls_extension_psk_key_exchange_modes extension(&handshake);
        size_t pos = 0;
        return_t ret = extension.read(from_client, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject an empty or length-mismatched PSK mode vector");

        size_t decode_error_count = 0;
        decode_error_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::decode_error);
        _test_case.assert(1 == decode_error_count, __FUNCTION__, "report exactly one fatal decode_error for malformed PSK modes");
    }
}

static void test_tls13_psk_extension_message_context() {
    // Scenario under test: TLS 1.3 pre_shared_key is restricted to its permitted handshake-message context.
    // Action: parse pre_shared_key as an EncryptedExtensions extension.
    // Expected: reject the invalid context with one fatal illegal_parameter and do not commit PSK selection state.
    _test_case.begin("TLS 1.3 pre_shared_key extension message context");

    tls_session session;
    session.set_type(session_type_t::tls);
    tls_handshake_encrypted_extensions handshake(&session);
    tls_extension_server_psk extension(&handshake);
    const binary_t wire = {0x00, 0x29, 0x00, 0x02, 0x00, 0x00};
    size_t pos = 0;
    return_t ret = extension.read(from_server, wire.data(), wire.size(), pos);
    _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject pre_shared_key in EncryptedExtensions");

    size_t illegal_parameter_count = 0;
    illegal_parameter_count = test_count_fatal_alert(session, from_server, tls_alertdesc_t::illegal_parameter);
    _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "report exactly one fatal illegal_parameter for pre_shared_key outside ServerHello");
}

static void test_tls13_server_psk_extension_malformed_length_alert() {
    // Scenario under test: TLS 1.3 ServerHello PSK selected_identity must contain exactly two bytes.
    // Action: parse pre_shared_key extensions with one- and three-byte selected_identity bodies.
    // Expected: reject each malformed body with bad_format and exactly one fatal decode_error.
    _test_case.begin("TLS 1.3 ServerHello PSK selected_identity malformed length alert");

    const std::array<binary_t, 2> malformed_extensions = {
        binary_t{0x00, 0x29, 0x00, 0x01, 0x00},
        binary_t{0x00, 0x29, 0x00, 0x03, 0x00, 0x00, 0x00},
    };

    for (const auto& wire : malformed_extensions) {
        tls_session session;
        session.set_type(session_type_t::tls);
        tls_handshake_server_hello handshake(&session);
        tls_extension_server_psk extension(&handshake);
        size_t pos = 0;
        return_t ret = extension.read(from_server, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject a selected_identity body whose length is not exactly two bytes");

        size_t decode_error_count = 0;
        decode_error_count = test_count_fatal_alert(session, from_server, tls_alertdesc_t::decode_error);
        _test_case.assert(1 == decode_error_count, __FUNCTION__, "report exactly one fatal decode_error for a malformed ServerHello PSK extension");
    }
}

static void test_tls13_cert_with_extern_psk_rejects_resumption_identity() {
    // Scenario under test: RFC 9973 forbids resumption-ticket identities in a type-33 PSK offer.
    // Action: parse a syntactically valid PSK identity that matches a server-known resumption ticket.
    // Expected: abort before binder verification with exactly one fatal illegal_parameter.
    _test_case.begin("TLS 1.3 RFC 9973 rejects a known resumption identity");

    tls_session session;
    session.set_type(session_type_t::tls);
    session.get_tls_protection().set_tls_version(tls1_3);
    session.get_tls_protection().set_cipher_suite(0x1301);

    const uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    tls13_resumption_ticket ticket;
    ticket.identity = binary_t{0xaa, 0xbb};
    ticket.psk = binary_t(32, 0x31);
    ticket.version = static_cast<uint16>(tls1_3);
    ticket.cipher_suite = 0x1301;
    ticket.lifetime = 3600;
    ticket.timestamp = now_ms - 100;
    session.store_resumption_ticket(ticket);
    tls13_resumption_ticket stored_ticket;
    bool ticket_stored = session.find_resumption_ticket(ticket.identity, stored_ticket);
    _test_case.assert(ticket_stored, __FUNCTION__, "provision the matching resumption ticket in the server cache");
    if (false == ticket_stored) {
        return;
    }

    tls_handshake_client_hello handshake(&session);
    tls_extension_builder builder;
    tls_extension* profile = builder.set(&handshake).set(from_client).set(tls_extension_type_t::cert_with_extern_psk).build();
    _test_case.assert(nullptr != profile, __FUNCTION__, "build the RFC 9973 type-33 offer marker");
    if (nullptr == profile) {
        return;
    }
    handshake.get_extensions().add(profile);

    // One identity (aa bb), obfuscated_ticket_age zero, and one SHA-256-sized binder.
    const binary_t binder(32, 0x42);
    binary_stream wire_builder;
    wire_builder.set_endian(true).append(binary_t{0x00, 0x29, 0x00, 0x2d, 0x00, 0x08, 0x00, 0x02, 0xaa, 0xbb, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0x20}).append(binder);
    binary_t wire = wire_builder.get();

    tls_extension_client_psk psk(&handshake);
    size_t pos = 0;
    return_t ret = psk.read(from_client, wire.data(), wire.size(), pos);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__,
                      "reject a server-known resumption identity in a type-33 ClientHello before binder verification");
    size_t illegal_parameter_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::illegal_parameter);
    _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "report exactly one fatal illegal_parameter for a resumption identity in a type-33 offer");
    size_t decrypt_error_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::decrypt_error);
    _test_case.assert(0 == decrypt_error_count, __FUNCTION__, "do not attempt binder verification after identifying a forbidden resumption identity");
}

static void test_tls13_cert_with_extern_psk_extension_codec() {
    // Scenario under test: RFC 9973 type-33 is an empty extension restricted to ClientHello and ServerHello.
    // Action: serialize/parse valid offers and responses, then exercise invalid message context and non-empty payloads.
    // Expected: accept empty CH/SH markers; reject other messages with illegal_parameter and non-empty data with decode_error.
    _test_case.begin("TLS 1.3 RFC 9973 certificate-with-external-PSK extension codec");

    const binary_t expected_wire = {0x00, 0x21, 0x00, 0x00};
    auto roundtrip = [&](tls_handshake* handshake, tls_direction_t dir, const char* description) {
        tls_extension_builder builder;
        tls_extension* writer = builder.set(handshake).set(dir).set(tls_extension_type_t::cert_with_extern_psk).build();
        _test_case.assert(nullptr != writer, __FUNCTION__, "build the type-33 extension");
        if (nullptr == writer) {
            return;
        }

        binary_t wire;
        return_t ret = writer->write(dir, wire);
        _test_case.test(ret, __FUNCTION__, description);
        _test_case.assert(expected_wire == wire, __FUNCTION__, "serialize type 33 with an empty extension_data vector");
        writer->release();

        tls_extension* reader = builder.set(handshake).set(dir).set(tls_extension_type_t::cert_with_extern_psk).build();
        _test_case.assert(nullptr != reader, __FUNCTION__, "build a type-33 parser");
        if (nullptr == reader) {
            return;
        }
        size_t pos = 0;
        ret = reader->read(dir, wire.data(), wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "parse the empty type-33 extension in its permitted handshake message");
        _test_case.assert(wire.size() == pos, __FUNCTION__, "consume the complete type-33 extension");
        reader->release();
    };

    tls_session client_session;
    client_session.set_type(session_type_t::tls);
    tls_handshake_client_hello client_hello(&client_session);
    roundtrip(&client_hello, from_client, "serialize a ClientHello type-33 offer");

    tls_session server_session;
    server_session.set_type(session_type_t::tls);
    tls_handshake_server_hello server_hello(&server_session);
    roundtrip(&server_hello, from_server, "serialize a ServerHello type-33 acknowledgement");

    {
        tls_session session;
        session.set_type(session_type_t::tls);
        tls_handshake_encrypted_extensions handshake(&session);
        tls_extension_builder builder;
        tls_extension* extension = builder.set(&handshake).set(from_server).set(tls_extension_type_t::cert_with_extern_psk).build();
        _test_case.assert(nullptr != extension, __FUNCTION__, "build a type-33 parser for an invalid message context");
        if (extension) {
            size_t pos = 0;
            return_t ret = extension->read(from_server, expected_wire.data(), expected_wire.size(), pos);
            _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject type 33 in EncryptedExtensions");
            size_t alert_count = test_count_fatal_alert(session, from_server, tls_alertdesc_t::illegal_parameter);
            _test_case.assert(1 == alert_count, __FUNCTION__, "queue fatal illegal_parameter for type 33 outside ClientHello/ServerHello");
            extension->release();
        }
    }

    {
        tls_session session;
        session.set_type(session_type_t::tls);
        tls_handshake_client_hello handshake(&session);
        tls_extension_builder builder;
        tls_extension* extension = builder.set(&handshake).set(from_client).set(tls_extension_type_t::cert_with_extern_psk).build();
        const binary_t nonempty_wire = {0x00, 0x21, 0x00, 0x01, 0x00};
        _test_case.assert(nullptr != extension, __FUNCTION__, "build a type-33 parser for malformed extension_data");
        if (extension) {
            size_t pos = 0;
            return_t ret = extension->read(from_client, nonempty_wire.data(), nonempty_wire.size(), pos);
            _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject non-empty type-33 extension_data");
            size_t alert_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::decode_error);
            _test_case.assert(1 == alert_count, __FUNCTION__, "queue fatal decode_error for non-empty type-33 extension_data");
            extension->release();
        }
    }

    {
        tls_session session;
        session.set_type(session_type_t::tls);
        tls_handshake_client_hello handshake(&session);
        tls_extension_builder builder;
        tls_extension* extension = builder.set(&handshake).set(from_server).set(tls_extension_type_t::cert_with_extern_psk).build();
        binary_t wire;
        _test_case.assert(nullptr != extension, __FUNCTION__, "build a type-33 writer for a direction mismatch");
        if (extension) {
            return_t ret = extension->write(from_server, wire);
            _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse to serialize a ClientHello extension in the server direction");
            _test_case.assert(wire.empty(), __FUNCTION__, "emit no bytes for an invalid type-33 write context");
            extension->release();
        }
    }
}

static void test_tls13_cert_with_extern_psk_companion_extensions() {
    // Scenario under test: RFC 9973 companion-extension requirements and early_data exclusion.
    // Action: parse ClientHello/ServerHello offers with missing companions or early_data, then try invalid local writes.
    // Expected: peer input fails with missing_extension or illegal_parameter; local serialization emits no partial vector.
    _test_case.begin("TLS 1.3 RFC 9973 companion extensions and early_data exclusion");

    {
        tls_session session;
        session.set_type(session_type_t::tls);
        tls_handshake_client_hello handshake(&session);
        const binary_t wire = {0x00, 0x21, 0x00, 0x00};
        return_t ret = handshake.get_extensions().read(&handshake, from_client, wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a ClientHello type-33 offer without its required companion extensions");
        size_t alert_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::missing_extension);
        _test_case.assert(1 == alert_count, __FUNCTION__, "report exactly one fatal missing_extension for absent ClientHello companions");
    }

    {
        tls_session session;
        session.set_type(session_type_t::tls);
        tls_handshake_client_hello handshake(&session);
        const binary_t wire = {0x00, 0x21, 0x00, 0x00, 0x00, 0x29, 0x00, 0x00};
        return_t ret = handshake.get_extensions().read(&handshake, from_client, wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__,
                          "reject a type-33 ClientHello with missing companions before parsing its malformed PSK body");
        size_t alert_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::missing_extension);
        _test_case.assert(1 == alert_count, __FUNCTION__, "report exactly one fatal missing_extension before the PSK parser runs");
        size_t decode_error_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::decode_error);
        _test_case.assert(0 == decode_error_count, __FUNCTION__, "do not parse the malformed PSK body before checking profile companions");
    }

    {
        tls_session session;
        session.set_type(session_type_t::tls);
        tls_handshake_client_hello handshake(&session);
        const binary_t wire = {0x00, 0x21, 0x00, 0x00, 0x00, 0x2a, 0x00, 0x01, 0x00, 0x00, 0x29, 0x00, 0x00};
        return_t ret = handshake.get_extensions().read(&handshake, from_client, wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject type 33 with malformed early_data before parsing either extension body");
        size_t alert_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::illegal_parameter);
        _test_case.assert(1 == alert_count, __FUNCTION__, "report exactly one fatal illegal_parameter for type 33 with early_data");
        size_t decode_error_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::decode_error);
        _test_case.assert(0 == decode_error_count, __FUNCTION__, "do not parse malformed extension bodies when the forbidden pair is present");
    }

    {
        tls_session session;
        session.set_type(session_type_t::tls);
        tls_handshake_client_hello handshake(&session);
        const binary_t wire = {0x00, 0x2a, 0x00, 0x01, 0x00, 0x00, 0x21, 0x00, 0x00};
        return_t ret = handshake.get_extensions().read(&handshake, from_client, wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject the forbidden pair when early_data precedes type 33");
        size_t alert_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::illegal_parameter);
        _test_case.assert(1 == alert_count, __FUNCTION__, "report illegal_parameter regardless of extension order");
        size_t decode_error_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::decode_error);
        _test_case.assert(0 == decode_error_count, __FUNCTION__, "detect the forbidden pair before parsing the malformed early_data body");
    }

    {
        tls_session session;
        session.set_type(session_type_t::tls);
        tls_handshake_server_hello handshake(&session);
        const binary_t wire = {0x00, 0x21, 0x00, 0x00};
        return_t ret = handshake.get_extensions().read(&handshake, from_server, wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a ServerHello type-33 acknowledgement without key_share and pre_shared_key");
        size_t alert_count = test_count_fatal_alert(session, from_server, tls_alertdesc_t::missing_extension);
        _test_case.assert(1 == alert_count, __FUNCTION__, "report exactly one fatal missing_extension for absent ServerHello companions");
    }

    auto add_extension = [](tls_handshake* handshake, tls_direction_t dir, tls_extension_type_t type) {
        tls_extension_builder builder;
        tls_extension* extension = builder.set(handshake).set(dir).set(type).build();
        if (nullptr != extension) {
            handshake->get_extensions().add(extension);
        }
    };

    {
        tls_session session;
        session.set_type(session_type_t::tls);
        tls_handshake_client_hello handshake(&session);
        add_extension(&handshake, from_client, tls_extension_type_t::cert_with_extern_psk);
        binary_t wire;
        return_t ret = handshake.get_extensions().write(from_client, wire);
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse a local ClientHello type-33 offer without all companion extensions");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no partial ClientHello extension vector");
    }

    {
        tls_session session;
        session.set_type(session_type_t::tls);
        tls_handshake_client_hello handshake(&session);
        add_extension(&handshake, from_client, tls_extension_type_t::cert_with_extern_psk);
        add_extension(&handshake, from_client, tls_extension_type_t::early_data);
        binary_t wire;
        return_t ret = handshake.get_extensions().write(from_client, wire);
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse to serialize type 33 together with early_data");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no partial extension vector when early_data is forbidden");
    }

    {
        tls_session session;
        session.set_type(session_type_t::tls);
        tls_handshake_server_hello handshake(&session);
        add_extension(&handshake, from_server, tls_extension_type_t::cert_with_extern_psk);
        binary_t wire;
        return_t ret = handshake.get_extensions().write(from_server, wire);
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse a ServerHello type-33 acknowledgement without key_share and pre_shared_key");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no partial ServerHello extension vector");
    }
}

void testcase_gpt_psk_extensions() {
    test_tls13_encrypted_extensions_write_failure_rolls_back_psk_state();
    test_tls13_clienthello_extension_vector_message_boundary();
    test_tls13_psk_modes_unknown_and_duplicate_values();
    test_tls13_psk_modes_malformed_length_alert();
    test_tls13_psk_extension_message_context();
    test_tls13_server_psk_extension_malformed_length_alert();
    test_tls13_cert_with_extern_psk_rejects_resumption_identity();
    test_tls13_cert_with_extern_psk_extension_codec();
    test_tls13_cert_with_extern_psk_companion_extensions();
}
