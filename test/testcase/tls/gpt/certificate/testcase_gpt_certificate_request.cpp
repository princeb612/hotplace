/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_certificate_request.cpp
 * @author GPT
 * @desc   TLS CertificateRequest signature_algorithms and main-handshake policy tests.
 *
 * Scenario progression:
 *   1. Preserve the independent ClientHello and CertificateRequest signature
 *      scheme offers and reject malformed extension vectors.
 *   2. Enforce main-handshake ordering and reject CertificateRequest before
 *      ServerHello or after the server Certificate.
 *   3. Apply PSK selection rules: reject selected PSK for certificate
 *      authentication, while allowing a declined offer and supported type-33
 *      external-PSK negotiation.
 *   4. Validate post-handshake authentication offer, direction, and Finished
 *      state requirements, including TLS 1.2 compatibility boundaries.
 *
 * These tests exercise the CertificateRequest message contract. End-to-end
 * transcript and handshake-flight behavior is covered by handshake-flow tests.
 */

#include "testcase_gpt_common.hpp"

void test_tls13_certificate_request_signature_algorithms() {
    // Scenario under test: TLS 1.3 CertificateRequest keeps its signature-scheme offer separate from the ClientHello offer.
    // Action: serialize and parse valid and malformed CertificateRequest signature_algorithms extensions.
    // Expected: preserve both independent offer lists; reject a missing extension with missing_extension and malformed vectors with decode_error.
    _test_case.begin("TLS 1.3 CertificateRequest signature_algorithms context");

    tls_session writer;
    writer.get_tls_protection().set_tls_version(tls1_3);
    writer.get_tls_protection().set_cipher_suite(0x1301);  // TLS_AES_128_GCM_SHA256 selects SHA-256 for the transcript.
    writer.update_session_status(session_status_client_hello);
    writer.update_session_status(session_status_server_hello);
    writer.update_session_status(session_status_encrypted_extensions);
    writer.get_tls_protection().get_protection_context().add_signature_algorithm(tls_sigscheme_t::ecdsa_secp256r1_sha256);
    tls_handshake_certificate_request request(&writer);
    auto algorithms = new tls_extension_signature_algorithms(&request);
    algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256).add(tls_sigscheme_t::rsa_pss_rsae_sha384);
    request.get_extensions().add(algorithms);

    binary_t encoded;
    return_t ret = request.write(from_server, encoded);
    _test_case.test(ret, __FUNCTION__, "serialize CertificateRequest with signature_algorithms");
    if (errorcode_t::success != ret) {
        return;
    }
    auto& writer_context = writer.get_tls_protection().get_protection_context();
    _test_case.assert(writer_context.is_signature_algorithm_offered(tls_sigscheme_t::ecdsa_secp256r1_sha256), __FUNCTION__,
                      "preserve ClientHello offer while writing CertificateRequest");
    _test_case.assert(writer_context.is_certificate_request_signature_algorithm_offered(tls_sigscheme_t::rsa_pss_rsae_sha256), __FUNCTION__,
                      "record CertificateRequest offer on write");

    tls_session reader;
    reader.get_tls_protection().set_tls_version(tls1_3);
    reader.get_tls_protection().set_cipher_suite(0x1301);
    reader.update_session_status(session_status_client_hello);
    reader.update_session_status(session_status_server_hello);
    reader.update_session_status(session_status_encrypted_extensions);
    reader.get_tls_protection().get_protection_context().add_signature_algorithm(tls_sigscheme_t::ecdsa_secp256r1_sha256);
    size_t pos = 0;
    auto parsed = tls_handshake::read(&reader, from_server, encoded.data(), encoded.size(), pos);
    _test_case.assert(nullptr != parsed, __FUNCTION__, "parse CertificateRequest");
    if (nullptr == parsed) {
        return;
    }

    auto& context = reader.get_tls_protection().get_protection_context();
    _test_case.assert(context.has_signature_algorithms(), __FUNCTION__, "preserve original ClientHello algorithm list");
    _test_case.assert(context.is_signature_algorithm_offered(tls_sigscheme_t::ecdsa_secp256r1_sha256), __FUNCTION__,
                      "preserve ClientHello offer after CertificateRequest");
    _test_case.assert(context.has_certificate_request_signature_algorithms(), __FUNCTION__, "retain CertificateRequest algorithm list");
    _test_case.assert(context.is_certificate_request_signature_algorithm_offered(tls_sigscheme_t::rsa_pss_rsae_sha256), __FUNCTION__,
                      "retain first CertificateRequest algorithm");
    _test_case.assert(context.is_certificate_request_signature_algorithm_offered(tls_sigscheme_t::rsa_pss_rsae_sha384), __FUNCTION__,
                      "retain second CertificateRequest algorithm");
    _test_case.assert(false == context.is_certificate_request_signature_algorithm_offered(tls_sigscheme_t::rsa_pkcs1_sha256), __FUNCTION__,
                      "do not invent an unoffered algorithm");
    _test_case.assert(tls_sigscheme_t::ecdsa_secp256r1_sha256 == context.select_signature_algorithm(kty_ec, NID_X9_62_prime256v1, true), __FUNCTION__,
                      "server CertificateVerify still selects from ClientHello after CertificateRequest");
    _test_case.assert(tls_sigscheme_t::rsa_pss_rsae_sha256 == context.select_certificate_request_signature_algorithm(kty_rsa, nid_rsa, true), __FUNCTION__,
                      "client CertificateVerify selects from CertificateRequest");
    parsed->release();

    tls_session missing;
    missing.get_tls_protection().set_tls_version(tls1_3);
    missing.update_session_status(session_status_client_hello);
    missing.update_session_status(session_status_server_hello);
    missing.update_session_status(session_status_encrypted_extensions);
    binary_t malformed{0x0d, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00};
    pos = 0;
    parsed = tls_handshake::read(&missing, from_server, malformed.data(), malformed.size(), pos);
    _test_case.assert(nullptr == parsed, __FUNCTION__, "reject CertificateRequest without signature_algorithms");
    bool missing_extension = (0 != test_count_fatal_alert(missing, from_server, tls_alertdesc_t::missing_extension));
    _test_case.assert(missing_extension, __FUNCTION__, "queue missing_extension alert");

    const auto test_bad_vector = [&](const char* name, const binary_t& extension_body) -> void {
        // Scenario under test: CertificateRequest carries an empty, odd, truncated, or trailing-byte SignatureSchemeList.
        // Action: encode the supplied malformed extension body and parse the CertificateRequest.
        // Expected: reject the malformed vector and queue fatal decode_error.
        _test_case.begin(name);
        uint16 extensions_len = t_narrow_cast<uint16>(4 + extension_body.size());
        binary_stream body_builder;
        body_builder.set_endian(true)
            .append(uint8(0))  // empty certificate_request_context
            .append(extensions_len)
            .append(static_cast<uint16>(tls_extension_type_t::signature_algorithms))
            .append(t_narrow_cast<uint16>(extension_body.size()))
            .append(extension_body);
        const binary_t& body = body_builder.get();

        binary_stream message_builder;
        message_builder.set_endian(true).append(static_cast<byte_t>(tls_handshake_type_t::certificate_request)).append24(t_narrow_cast<uint32>(body.size())).append(body);
        const binary_t& message = message_builder.get();

        tls_session malformed_session;
        malformed_session.get_tls_protection().set_tls_version(tls1_3);
        malformed_session.update_session_status(session_status_client_hello);
        malformed_session.update_session_status(session_status_server_hello);
        malformed_session.update_session_status(session_status_encrypted_extensions);
        size_t malformed_pos = 0;
        auto malformed_handshake = tls_handshake::read(&malformed_session, from_server, message.data(), message.size(), malformed_pos);
        _test_case.assert(nullptr == malformed_handshake, __FUNCTION__, "reject malformed SignatureSchemeList");
        bool decode_error = (0 != test_count_fatal_alert(malformed_session, from_server, tls_alertdesc_t::decode_error));
        _test_case.assert(decode_error, __FUNCTION__, "queue decode_error alert");
    };

    test_bad_vector("CertificateRequest empty SignatureSchemeList", binary_t{0x00, 0x00});
    test_bad_vector("CertificateRequest odd SignatureSchemeList length", binary_t{0x00, 0x01, 0x08});
    test_bad_vector("CertificateRequest truncated SignatureSchemeList", binary_t{0x00, 0x04, 0x08, 0x04});
    test_bad_vector("CertificateRequest trailing SignatureSchemeList bytes", binary_t{0x00, 0x02, 0x08, 0x04, 0x00});

    // Scenario under test: CertificateRequest declares an extension vector longer than the bytes present.
    // Action: parse a CertificateRequest whose outer extensions length exceeds its encoded extension bytes.
    // Expected: reject the malformed message and queue fatal decode_error.
    _test_case.begin("CertificateRequest extension vector declared-length mismatch");
    binary_stream bad_body_builder;
    bad_body_builder.set_endian(true)
        .append(uint8(0))
        .append(uint16(8))  // declares 8 bytes; only 7 follow
        .append(static_cast<uint16>(tls_extension_type_t::signature_algorithms))
        .append(uint16(3))
        .append(binary_t{0x00, 0x01, 0x08});
    const binary_t& bad_body = bad_body_builder.get();

    binary_stream bad_message_builder;
    bad_message_builder.set_endian(true)
        .append(static_cast<byte_t>(tls_handshake_type_t::certificate_request))
        .append24(t_narrow_cast<uint32>(bad_body.size()))
        .append(bad_body);
    const binary_t& bad_message = bad_message_builder.get();
    tls_session bad_length_session;
    bad_length_session.get_tls_protection().set_tls_version(tls1_3);
    bad_length_session.update_session_status(session_status_client_hello);
    bad_length_session.update_session_status(session_status_server_hello);
    bad_length_session.update_session_status(session_status_encrypted_extensions);
    size_t bad_length_pos = 0;
    auto bad_length_handshake = tls_handshake::read(&bad_length_session, from_server, bad_message.data(), bad_message.size(), bad_length_pos);
    _test_case.assert(nullptr == bad_length_handshake, __FUNCTION__, "reject mismatched CertificateRequest extensions length");
    bool outer_decode_error = (0 != test_count_fatal_alert(bad_length_session, from_server, tls_alertdesc_t::decode_error));
    _test_case.assert(outer_decode_error, __FUNCTION__, "queue decode_error for outer extension length mismatch");

    tls_session no_extension_session;
    no_extension_session.get_tls_protection().set_tls_version(tls1_3);
    tls_handshake_certificate_request no_extension_request(&no_extension_session);
    binary_t no_extension_wire;
    ret = no_extension_request.write(from_server, no_extension_wire);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse to write CertificateRequest without signature_algorithms");
}

static void configure_tls13_main_handshake_certificate_request_session(tls_session& session, uint16 offered_identity_count, uint16 selected_identity,
                                                                       bool resumption_psk = false, bool type33_negotiated = false) {
    session.set_type(session_type_t::tls);
    session.get_tls_protection().set_tls_version(tls1_3);
    session.get_tls_protection().set_cipher_suite(0x1301);
    session.update_session_status(session_status_client_hello);
    session.update_session_status(session_status_server_hello);
    session.update_session_status(session_status_encrypted_extensions);
    auto& values = session.get_keyvalue();
    values.set(session_client_psk_identity_count, offered_identity_count);
    values.set(session_server_psk_selected_identity, selected_identity);
    values.set(session_server_psk_is_resumption, resumption_psk ? 1 : 0);
    values.set(session_client_cert_with_extern_psk_negotiated, type33_negotiated ? 1 : 0);
}

static void configure_tls13_post_handshake_certificate_request_session(tls_session& session, bool pha_offered, bool psk_selected) {
    session.set_type(session_type_t::tls);
    session.get_tls_protection().set_tls_version(tls1_3);
    session.get_tls_protection().set_cipher_suite(0x1301);
    session.update_session_status(session_status_server_finished);
    session.update_session_status(session_status_client_finished);
    session.get_keyvalue().set(session_client_post_handshake_auth, pha_offered ? 1 : 0);
    session.get_keyvalue().set(session_client_psk_identity_count, psk_selected ? 1 : 0);
    session.get_keyvalue().set(session_server_psk_selected_identity, psk_selected ? 0 : 0xffff);
    // These PSK-positive PHA fixtures model ticket resumption, not external PSK authentication.
    session.get_keyvalue().set(session_server_psk_is_resumption, psk_selected ? 1 : 0);
}

static return_t write_test_tls13_certificate_request(tls_session& session, binary_t& message, const binary_t& request_context = binary_t()) {
    tls_handshake_certificate_request request(&session);
    request.set_request_context(request_context);
    auto algorithms = new tls_extension_signature_algorithms(&request);
    algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
    request.get_extensions().add(algorithms);
    return request.write(from_server, message);
}

static return_t make_test_tls13_main_handshake_certificate_request(binary_t& message) {
    tls_session writer;
    configure_tls13_main_handshake_certificate_request_session(writer, 0, 0xffff);
    return write_test_tls13_certificate_request(writer, message);
}

static return_t make_test_tls13_post_handshake_certificate_request(binary_t& message) {
    tls_session writer;
    configure_tls13_post_handshake_certificate_request_session(writer, true, false);
    return write_test_tls13_certificate_request(writer, message, binary_t{0x50, 0x53, 0x4b, 0x31});
}

void test_tls13_certificate_request_rejects_selected_psk_on_read() {
    // Scenario under test: a TLS 1.3 main-handshake CertificateRequest follows a committed PSK selection.
    // Action: parse the request with selected_identity zero and nonzero under both PSK key-exchange modes.
    // Expected: reject every selected-PSK case with fatal unexpected_message while preserving protected-alert flush state.
    _test_case.begin("TLS 1.3 CertificateRequest reader rejects selected PSK in main handshake");

    binary_t request_message;
    return_t ret = make_test_tls13_main_handshake_certificate_request(request_message);
    _test_case.test(ret, __FUNCTION__, "construct a valid main-handshake CertificateRequest");
    if (errorcode_t::success != ret) {
        return;
    }

    // A PHA offer does not override the main-handshake PSK prohibition.
    {
        tls_session reader;
        configure_tls13_main_handshake_certificate_request_session(reader, 1, 0);
        reader.get_keyvalue().set(session_client_post_handshake_auth, 1);

        size_t pos = 0;
        auto parsed = tls_handshake::read(&reader, from_server, request_message.data(), request_message.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject CertificateRequest after PSK selected_identity zero is committed");
        if (nullptr != parsed) {
            parsed->release();
        }
        std::set<tls_alertdesc_t> fatal_alerts;
        size_t fatal_count = test_collect_fatal_alerts(reader, from_server, fatal_alerts);
        _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert for selected-PSK CertificateRequest");
        _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                          "use unexpected_message for selected-PSK CertificateRequest");
        _test_case.assert(0 != reader.get_session_status(), __FUNCTION__, "retain handshake/record-protection state until the socket flushes the protected fatal alert");
        reader.reset_session_status();
        _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "reset handshake status after protected fatal-alert flush cleanup");
    }

    // A nonzero selected identity is still a selected PSK. Exercise both
    // RFC 8446 key-exchange modes without mixing the two modes' fixtures.
    for (uint16 psk_mode = 0; psk_mode <= 1; ++psk_mode) {
        tls_session reader;
        configure_tls13_main_handshake_certificate_request_session(reader, 2, 1);
        reader.get_keyvalue().set(session_server_psk_key_exchange_mode, psk_mode);

        size_t pos = 0;
        auto parsed = tls_handshake::read(&reader, from_server, request_message.data(), request_message.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject CertificateRequest when selected_identity is one of two offered PSKs");
        if (nullptr != parsed) {
            parsed->release();
        }
        std::set<tls_alertdesc_t> fatal_alerts;
        size_t fatal_count = test_collect_fatal_alerts(reader, from_server, fatal_alerts);
        _test_case.assert(1 == fatal_count, __FUNCTION__, "queue one fatal alert for a nonzero selected identity");
        _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                          "use unexpected_message for a nonzero selected identity");
        _test_case.assert(0 != reader.get_session_status(), __FUNCTION__, "retain handshake/record-protection state until the socket flushes the protected fatal alert");
        reader.reset_session_status();
        _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "reset handshake status after protected fatal-alert flush cleanup");
    }
}

void test_tls13_certificate_request_rejects_selected_psk_on_write() {
    // Scenario under test: the server attempts to write a TLS 1.3 main-handshake CertificateRequest after PSK selection.
    // Action: serialize requests after selected_identity zero and nonzero under both PSK key-exchange modes.
    // Expected: refuse serialization with invalid_parameter and emit no handshake bytes.
    _test_case.begin("TLS 1.3 CertificateRequest writer refuses selected PSK in main handshake");

    {
        tls_session writer;
        configure_tls13_main_handshake_certificate_request_session(writer, 1, 0);
        binary_t message;
        return_t ret = write_test_tls13_certificate_request(writer, message);
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse CertificateRequest after PSK selected_identity zero is committed");
        _test_case.assert(message.empty(), __FUNCTION__, "emit no bytes for selected-PSK CertificateRequest");
    }

    for (uint16 psk_mode = 0; psk_mode <= 1; ++psk_mode) {
        tls_session writer;
        configure_tls13_main_handshake_certificate_request_session(writer, 2, 1);
        writer.get_keyvalue().set(session_server_psk_key_exchange_mode, psk_mode);
        binary_t message;
        return_t ret = write_test_tls13_certificate_request(writer, message);
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse CertificateRequest for selected_identity one of two offered PSKs");
        _test_case.assert(message.empty(), __FUNCTION__, "emit no bytes for a nonzero selected identity");
    }
}

void test_tls13_certificate_request_allows_type33_external_psk() {
    // Scenario under test: RFC 9973 type-33 negotiation enables client authentication with an external PSK.
    // Action: read and write a main-handshake CertificateRequest after external PSK selected_identity one.
    // Expected: permit the request only for the negotiated external-PSK profile; ticket PSKs remain excluded.
    _test_case.begin("TLS 1.3 CertificateRequest allows negotiated type-33 external PSK");

    binary_t request_message;
    return_t ret = make_test_tls13_main_handshake_certificate_request(request_message);
    _test_case.test(ret, __FUNCTION__, "construct a valid main-handshake CertificateRequest");
    if (errorcode_t::success != ret) {
        return;
    }

    {
        tls_session reader;
        configure_tls13_main_handshake_certificate_request_session(reader, 2, 1, false, true);
        size_t pos = 0;
        auto parsed = tls_handshake::read(&reader, from_server, request_message.data(), request_message.size(), pos);
        _test_case.assert(nullptr != parsed, __FUNCTION__, "accept CertificateRequest after negotiated type-33 external PSK selected_identity one");
        if (nullptr != parsed) {
            parsed->release();
        }
        _test_case.assert(1 == reader.get_keyvalue().get(session_tls13_main_handshake_certificate_request), __FUNCTION__,
                          "record the received request as main-handshake client authentication");
        _test_case.assert(0 == test_count_fatal_alerts(reader, from_server), __FUNCTION__, "do not queue a fatal alert for negotiated type-33 client authentication");
    }

    {
        tls_session writer;
        configure_tls13_main_handshake_certificate_request_session(writer, 2, 1, false, true);
        binary_t message;
        ret = write_test_tls13_certificate_request(writer, message);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "serialize CertificateRequest after negotiated type-33 external PSK selection");
        _test_case.assert(false == message.empty(), __FUNCTION__, "emit the permitted type-33 CertificateRequest");
        _test_case.assert(1 == writer.get_keyvalue().get(session_tls13_main_handshake_certificate_request), __FUNCTION__,
                          "record the sent request as main-handshake client authentication");
    }

    // Ticket-backed PSK selection still cannot use main-handshake CertificateRequest.
    {
        tls_session reader;
        configure_tls13_main_handshake_certificate_request_session(reader, 2, 1, true, false);
        size_t pos = 0;
        auto parsed = tls_handshake::read(&reader, from_server, request_message.data(), request_message.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject main-handshake CertificateRequest after ticket-PSK selection");
        if (nullptr != parsed) {
            parsed->release();
        }
        _test_case.assert(1 == test_count_fatal_alert(reader, from_server, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue fatal unexpected_message for ticket-PSK CertificateRequest");
    }

    {
        tls_session writer;
        configure_tls13_main_handshake_certificate_request_session(writer, 2, 1, true, false);
        binary_t message;
        ret = write_test_tls13_certificate_request(writer, message);
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse ticket-PSK main-handshake CertificateRequest");
        _test_case.assert(message.empty(), __FUNCTION__, "emit no bytes for ticket-PSK CertificateRequest");
    }
}

void test_tls13_certificate_request_allows_declined_psk() {
    // Scenario under test: the client offered PSK identities but the server declined resumption.
    // Action: read and write a main-handshake CertificateRequest with no selected_identity committed.
    // Expected: permit CertificateRequest processing and queue no fatal alert.
    _test_case.begin("TLS 1.3 CertificateRequest remains available when offered PSK is declined");

    binary_t request_message;
    return_t ret = make_test_tls13_main_handshake_certificate_request(request_message);
    _test_case.test(ret, __FUNCTION__, "construct a valid main-handshake CertificateRequest");
    if (errorcode_t::success != ret) {
        return;
    }

    {
        tls_session reader;
        configure_tls13_main_handshake_certificate_request_session(reader, 1, 0xffff);
        size_t pos = 0;
        auto parsed = tls_handshake::read(&reader, from_server, request_message.data(), request_message.size(), pos);
        _test_case.assert(nullptr != parsed, __FUNCTION__, "accept main-handshake CertificateRequest when the offered PSK was declined");
        if (nullptr != parsed) {
            parsed->release();
        }
        _test_case.assert(1 == reader.get_keyvalue().get(session_tls13_main_handshake_certificate_request), __FUNCTION__,
                          "record the received main-handshake CertificateRequest for ticket-order enforcement");
        _test_case.assert(0 == test_count_fatal_alerts(reader, from_server), __FUNCTION__, "do not queue a fatal alert when no PSK identity was selected");
    }

    {
        tls_session writer;
        configure_tls13_main_handshake_certificate_request_session(writer, 1, 0xffff);
        binary_t message;
        ret = write_test_tls13_certificate_request(writer, message);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "serialize main-handshake CertificateRequest when the offered PSK was declined");
        _test_case.assert(false == message.empty(), __FUNCTION__, "emit CertificateRequest when no PSK identity was selected");
        _test_case.assert(1 == writer.get_keyvalue().get(session_tls13_main_handshake_certificate_request), __FUNCTION__,
                          "record the sent main-handshake CertificateRequest for ticket-order enforcement");
    }
}

void test_tls13_certificate_request_allows_psk_post_handshake_when_offered() {
    // Scenario under test: a PSK-resumed TLS 1.3 connection negotiated post_handshake_auth.
    // Action: read and write a post-handshake CertificateRequest after both Finished messages.
    // Expected: permit the PSK-authenticated PHA request and emit no fatal alert.
    _test_case.begin("TLS 1.3 PSK post-handshake CertificateRequest is allowed when PHA was offered");

    binary_t request_message;
    return_t ret = make_test_tls13_post_handshake_certificate_request(request_message);
    _test_case.test(ret, __FUNCTION__, "construct a valid post-handshake CertificateRequest");
    if (errorcode_t::success != ret) {
        return;
    }

    {
        tls_session reader;
        configure_tls13_post_handshake_certificate_request_session(reader, true, true);
        size_t pos = 0;
        auto parsed = tls_handshake::read(&reader, from_server, request_message.data(), request_message.size(), pos);
        _test_case.assert(nullptr != parsed, __FUNCTION__, "accept PSK-authenticated post-handshake CertificateRequest when PHA was offered");
        if (nullptr != parsed) {
            parsed->release();
        }
        _test_case.assert(0 == reader.get_keyvalue().get(session_tls13_main_handshake_certificate_request), __FUNCTION__,
                          "do not classify a post-handshake CertificateRequest as main-handshake client authentication");
        _test_case.assert(0 == test_count_fatal_alerts(reader, from_server), __FUNCTION__, "do not queue a fatal alert for permitted post-handshake authentication");
    }

    {
        tls_session writer;
        configure_tls13_post_handshake_certificate_request_session(writer, true, true);
        binary_t message;
        ret = write_test_tls13_certificate_request(writer, message, binary_t{0x50, 0x53, 0x4b, 0x31});
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "serialize PSK-authenticated post-handshake CertificateRequest when PHA was offered");
        _test_case.assert(false == message.empty(), __FUNCTION__, "emit the permitted post-handshake CertificateRequest");
        _test_case.assert(0 == writer.get_keyvalue().get(session_tls13_main_handshake_certificate_request), __FUNCTION__,
                          "do not classify an outgoing PHA request as main-handshake client authentication");
    }
}

void test_tls13_certificate_request_rejects_psk_post_handshake_without_offer() {
    // Scenario under test: a PSK-resumed TLS 1.3 connection did not negotiate post_handshake_auth.
    // Action: read and write a post-handshake CertificateRequest despite the missing PHA offer.
    // Expected: reject both directions with fatal unexpected_message on read and no serialized bytes on write.
    _test_case.begin("TLS 1.3 PSK post-handshake CertificateRequest requires PHA offer");

    binary_t request_message;
    return_t ret = make_test_tls13_post_handshake_certificate_request(request_message);
    _test_case.test(ret, __FUNCTION__, "construct a valid post-handshake CertificateRequest");
    if (errorcode_t::success != ret) {
        return;
    }

    {
        tls_session reader;
        configure_tls13_post_handshake_certificate_request_session(reader, false, true);
        size_t pos = 0;
        auto parsed = tls_handshake::read(&reader, from_server, request_message.data(), request_message.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject PSK-authenticated post-handshake CertificateRequest when PHA was not offered");
        if (nullptr != parsed) {
            parsed->release();
        }
        std::set<tls_alertdesc_t> fatal_alerts;
        size_t fatal_count = test_collect_fatal_alerts(reader, from_server, fatal_alerts);
        _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert when PHA was not offered");
        _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                          "use unexpected_message when PHA was not offered");
        _test_case.assert(0 != reader.get_session_status(), __FUNCTION__, "retain handshake/record-protection state until the socket flushes the protected fatal alert");
        reader.reset_session_status();
        _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "reset handshake status after protected fatal-alert flush cleanup");
    }

    {
        tls_session writer;
        configure_tls13_post_handshake_certificate_request_session(writer, false, true);
        binary_t message;
        ret = write_test_tls13_certificate_request(writer, message, binary_t{0x50, 0x53, 0x4b, 0x32});
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse PSK-authenticated post-handshake CertificateRequest when PHA was not offered");
        _test_case.assert(message.empty(), __FUNCTION__, "emit no bytes for unoffered post-handshake authentication");
    }
}

void test_tls13_certificate_request_rejects_client_finished_without_server_finished() {
    // Scenario under test: client Finished is recorded but server Finished has not completed the main handshake.
    // Action: read and write a post-handshake CertificateRequest with only the client Finished state set.
    // Expected: reject the incomplete Finished pair with fatal unexpected_message on read and no write output.
    _test_case.begin("TLS 1.3 CertificateRequest rejects client-Finished-only handshake state");

    binary_t post_handshake_request_message;
    return_t ret = make_test_tls13_post_handshake_certificate_request(post_handshake_request_message);
    _test_case.test(ret, __FUNCTION__, "construct a valid post-handshake CertificateRequest");
    if (errorcode_t::success != ret) {
        return;
    }

    // The client Finished bit alone does not establish the post-handshake phase.
    {
        tls_session reader;
        configure_tls13_main_handshake_certificate_request_session(reader, 0, 0xffff);
        reader.update_session_status(session_status_client_finished);

        size_t pos = 0;
        auto parsed = tls_handshake::read(&reader, from_server, post_handshake_request_message.data(), post_handshake_request_message.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject a CertificateRequest when only client Finished is recorded");
        if (nullptr != parsed) {
            parsed->release();
        }
        std::set<tls_alertdesc_t> fatal_alerts;
        size_t fatal_count = test_collect_fatal_alerts(reader, from_server, fatal_alerts);
        _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert for the incomplete Finished pair");
        _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                          "use unexpected_message when client Finished precedes server Finished");
        _test_case.assert(0 != reader.get_session_status(), __FUNCTION__, "retain handshake/record-protection state until the socket flushes the protected fatal alert");
        reader.reset_session_status();
        _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "reset handshake status after protected fatal-alert flush cleanup");
    }

    {
        tls_session writer;
        configure_tls13_main_handshake_certificate_request_session(writer, 0, 0xffff);
        writer.update_session_status(session_status_client_finished);

        binary_t message;
        ret = write_test_tls13_certificate_request(writer, message, binary_t{0x50, 0x53, 0x4b, 0x31});
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse CertificateRequest when only client Finished is recorded");
        _test_case.assert(message.empty(), __FUNCTION__, "emit no bytes before server Finished completes the handshake");
    }
}

void test_tls13_certificate_request_rejects_server_finished_only_state() {
    // Scenario under test: server Finished is recorded but client Finished has not completed the main handshake.
    // Action: read and write a post-handshake CertificateRequest with only the server Finished state set.
    // Expected: reject before PHA begins with fatal unexpected_message on read and no write output.
    _test_case.begin("TLS 1.3 CertificateRequest rejects server-Finished-only state");

    binary_t post_handshake_request_message;
    return_t ret = make_test_tls13_post_handshake_certificate_request(post_handshake_request_message);
    _test_case.test(ret, __FUNCTION__, "construct a valid post-handshake CertificateRequest");
    if (errorcode_t::success != ret) {
        return;
    }

    {
        tls_session reader;
        reader.set_type(session_type_t::tls);
        reader.get_tls_protection().set_tls_version(tls1_3);
        reader.update_session_status(session_status_server_finished);
        reader.get_keyvalue().set(session_client_post_handshake_auth, 1);

        size_t pos = 0;
        auto parsed = tls_handshake::read(&reader, from_server, post_handshake_request_message.data(), post_handshake_request_message.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject post-handshake CertificateRequest before client Finished");
        if (nullptr != parsed) {
            parsed->release();
        }
        _test_case.assert(1 == test_count_fatal_alert(reader, from_server, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue fatal unexpected_message before both Finished messages");
        _test_case.assert(0 != reader.get_session_status(), __FUNCTION__, "retain handshake/record-protection state until the socket flushes the protected fatal alert");
        reader.reset_session_status();
        _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "reset handshake status after protected fatal-alert flush cleanup");
    }

    {
        tls_session writer;
        writer.set_type(session_type_t::tls);
        writer.get_tls_protection().set_tls_version(tls1_3);
        writer.update_session_status(session_status_server_finished);
        writer.get_keyvalue().set(session_client_post_handshake_auth, 1);

        binary_t message;
        ret = write_test_tls13_certificate_request(writer, message, binary_t{0x50, 0x48, 0x41, 0x31});
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse post-handshake CertificateRequest before client Finished");
        _test_case.assert(message.empty(), __FUNCTION__, "emit no bytes before handshake completion");
    }
}

void test_tls13_certificate_request_post_handshake_offer_gate() {
    // Scenario under test: post-handshake CertificateRequest is permitted only when the client offered PHA.
    // Action: exercise read and write paths with PHA absent and present, before a response is active.
    // Expected: reject unoffered requests and accept offered requests in both directions.
    _test_case.begin("TLS 1.3 CertificateRequest post-handshake PHA offer gate");

    binary_t request_message;
    return_t ret = make_test_tls13_post_handshake_certificate_request(request_message);
    _test_case.test(ret, __FUNCTION__, "construct a valid post-handshake CertificateRequest");
    if (errorcode_t::success != ret) {
        return;
    }

    {
        tls_session reader;
        configure_tls13_post_handshake_certificate_request_session(reader, false, false);
        size_t pos = 0;
        auto parsed = tls_handshake::read(&reader, from_server, request_message.data(), request_message.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject post-handshake CertificateRequest when PHA was not offered");
        if (nullptr != parsed) {
            parsed->release();
        }
        std::set<tls_alertdesc_t> fatal_alerts;
        size_t fatal_count = test_collect_fatal_alerts(reader, from_server, fatal_alerts);
        _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert when PHA was not offered");
        _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                          "use unexpected_message for a post-handshake request without an offer");
        _test_case.assert(0 != reader.get_session_status(), __FUNCTION__, "retain handshake/record-protection state until the socket flushes the protected fatal alert");
        reader.reset_session_status();
        _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "reset handshake status after protected fatal-alert flush cleanup");
    }

    {
        tls_session writer;
        configure_tls13_post_handshake_certificate_request_session(writer, false, false);
        binary_t message;
        ret = write_test_tls13_certificate_request(writer, message, binary_t{0x50, 0x50, 0x48, 0x31});
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse post-handshake CertificateRequest when PHA was not offered");
        _test_case.assert(message.empty(), __FUNCTION__, "emit no bytes for an unoffered post-handshake request");
    }

    {
        tls_session reader;
        configure_tls13_post_handshake_certificate_request_session(reader, true, false);
        size_t pos = 0;
        auto parsed = tls_handshake::read(&reader, from_server, request_message.data(), request_message.size(), pos);
        _test_case.assert(nullptr != parsed, __FUNCTION__, "accept post-handshake CertificateRequest when PHA was offered");
        if (nullptr != parsed) {
            parsed->release();
        }
        _test_case.assert(0 == test_count_fatal_alerts(reader, from_server), __FUNCTION__, "do not queue an alert for an offered PHA request");
    }

    {
        tls_session writer;
        configure_tls13_post_handshake_certificate_request_session(writer, true, false);
        binary_t message;
        ret = write_test_tls13_certificate_request(writer, message, binary_t{0x50, 0x50, 0x48, 0x32});
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "serialize post-handshake CertificateRequest when PHA was offered");
        _test_case.assert(false == message.empty(), __FUNCTION__, "emit the permitted post-handshake request");
    }
}

void test_tls13_certificate_request_direction_and_tls12_compatibility() {
    // Scenario under test: TLS 1.3 CertificateRequest direction rules must not break TLS 1.2 compatibility.
    // Action: parse a TLS 1.2 CertificateRequest in its permitted direction and exercise the TLS 1.3 direction gate.
    // Expected: retain valid TLS 1.2 behavior and reject a TLS 1.3 request in the wrong direction.
    _test_case.begin("TLS 1.3 CertificateRequest direction and TLS 1.2 compatibility");

    binary_t request_message;
    return_t ret = make_test_tls13_main_handshake_certificate_request(request_message);
    _test_case.test(ret, __FUNCTION__, "construct a valid TLS 1.3 main-handshake CertificateRequest");
    if (errorcode_t::success != ret) {
        return;
    }

    {
        const binary_t tls12_request{0x0d, 0x00, 0x00, 0x08, 0x01, 0x01, 0x00, 0x02, 0x04, 0x01, 0x00, 0x00};
        tls_session reader;
        reader.set_type(session_type_t::tls);
        reader.get_tls_protection().set_tls_version(tls1_2);
        reader.update_session_status(session_status_server_finished);

        size_t pos = 0;
        auto parsed = tls_handshake::read(&reader, from_server, tls12_request.data(), tls12_request.size(), pos);
        _test_case.assert(nullptr != parsed, __FUNCTION__, "retain TLS 1.2 CertificateRequest handling");
        if (nullptr != parsed) {
            parsed->release();
        }
        _test_case.assert(0 == test_count_fatal_alerts(reader, from_server), __FUNCTION__, "do not apply TLS 1.3 gates to TLS 1.2");
    }

    {
        tls_session reader;
        reader.set_type(session_type_t::tls);
        reader.get_tls_protection().set_tls_version(tls1_3);
        size_t pos = 0;
        auto parsed = tls_handshake::read(&reader, from_client, request_message.data(), request_message.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject a client-originated TLS 1.3 CertificateRequest");
        if (nullptr != parsed) {
            parsed->release();
        }
        _test_case.assert(1 == test_count_fatal_alert(reader, from_client, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue fatal unexpected_message for a client-originated CertificateRequest");
    }

    {
        tls_session writer;
        writer.set_type(session_type_t::tls);
        writer.get_tls_protection().set_tls_version(tls1_3);
        tls_handshake_certificate_request request(&writer);
        auto algorithms = new tls_extension_signature_algorithms(&request);
        algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
        request.get_extensions().add(algorithms);
        binary_t message;
        ret = request.write(from_client, message);
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse to serialize a client-originated TLS 1.3 CertificateRequest");
        _test_case.assert(message.empty(), __FUNCTION__, "emit no bytes for a client-originated CertificateRequest");
    }
}

void test_tls13_certificate_request_rejects_after_server_certificate() {
    // Scenario under test: TLS 1.3 main-handshake CertificateRequest arrives after the server Certificate.
    // Action: parse a valid CertificateRequest after setting the server Certificate state.
    // Expected: reject it with exactly one fatal unexpected_message while retaining record-protection state for fatal-alert delivery.
    _test_case.begin("TLS 1.3 main-handshake CertificateRequest must precede server Certificate");

    binary_t request_message;
    return_t ret = make_test_tls13_main_handshake_certificate_request(request_message);
    _test_case.test(ret, __FUNCTION__, "construct a valid main-handshake CertificateRequest");
    if (errorcode_t::success != ret) {
        return;
    }

    {
        tls_session reader;
        configure_tls13_main_handshake_certificate_request_session(reader, 0, 0xffff);
        reader.update_session_status(session_status_server_cert);

        size_t pos = 0;
        auto parsed = tls_handshake::read(&reader, from_server, request_message.data(), request_message.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject CertificateRequest received after the server Certificate");
        if (nullptr != parsed) {
            parsed->release();
        }
        std::set<tls_alertdesc_t> fatal_alerts;
        size_t fatal_count = test_collect_fatal_alerts(reader, from_server, fatal_alerts);
        _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert for the out-of-order CertificateRequest");
        _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                          "use unexpected_message when CertificateRequest follows the server Certificate");
        _test_case.assert(0 != reader.get_session_status(), __FUNCTION__, "retain handshake/record-protection state until the socket flushes the protected fatal alert");
        reader.reset_session_status();
        _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "reset handshake status after protected fatal-alert flush cleanup");
    }

    {
        tls_session writer;
        configure_tls13_main_handshake_certificate_request_session(writer, 0, 0xffff);
        writer.update_session_status(session_status_server_cert);

        binary_t message;
        ret = write_test_tls13_certificate_request(writer, message);
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse to serialize CertificateRequest after the server Certificate");
        _test_case.assert(message.empty(), __FUNCTION__, "emit no bytes for the out-of-order CertificateRequest");
    }
}

void test_tls13_certificate_request_rejects_before_server_hello() {
    // Scenario: a TLS 1.3 client has sent ClientHello but has not received ServerHello.
    // Action: parse and attempt to serialize an otherwise valid main-handshake CertificateRequest.
    // Expected: reject the peer message with one fatal unexpected_message and emit no local bytes.
    _test_case.begin("TLS 1.3 CertificateRequest is rejected before ServerHello");

    binary_t request_message;
    return_t ret = make_test_tls13_main_handshake_certificate_request(request_message);
    _test_case.test(ret, __FUNCTION__, "construct a valid TLS 1.3 main-handshake CertificateRequest");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session reader;
    reader.set_type(session_type_t::tls);
    reader.get_tls_protection().set_tls_version(tls1_3);
    reader.get_tls_protection().set_cipher_suite(0x1301);
    reader.update_session_status(session_status_client_hello);

    size_t pos = 0;
    auto parsed = tls_handshake::read(&reader, from_server, request_message.data(), request_message.size(), pos);
    _test_case.assert(nullptr == parsed, __FUNCTION__, "reject CertificateRequest before ServerHello");
    if (nullptr != parsed) {
        parsed->release();
    }

    std::set<tls_alertdesc_t> fatal_alerts;
    size_t fatal_count = test_collect_fatal_alerts(reader, from_server, fatal_alerts);
    _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert for pre-ServerHello CertificateRequest");
    _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                      "use unexpected_message for pre-ServerHello CertificateRequest");
    _test_case.assert(session_status_client_hello == reader.get_session_status(), __FUNCTION__, "retain the handshake state until the protected fatal alert is flushed");

    tls_session writer;
    writer.set_type(session_type_t::tls);
    writer.get_tls_protection().set_tls_version(tls1_3);
    writer.get_tls_protection().set_cipher_suite(0x1301);
    writer.update_session_status(session_status_client_hello);

    binary_t message;
    ret = write_test_tls13_certificate_request(writer, message);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse to serialize CertificateRequest before ServerHello");
    _test_case.assert(message.empty(), __FUNCTION__, "emit no CertificateRequest bytes before ServerHello");
}

void test_tls12_certificate_request_rejects_before_server_hello() {
    // Scenario: a TLS 1.2 client has sent ClientHello but has not received ServerHello.
    // Action: parse an otherwise valid server CertificateRequest at that point.
    // Expected: reject the out-of-order handshake message with one fatal unexpected_message.
    _test_case.begin("TLS 1.2 CertificateRequest is rejected before ServerHello");

    const binary_t tls12_request{0x0d, 0x00, 0x00, 0x08, 0x01, 0x01, 0x00, 0x02, 0x04, 0x01, 0x00, 0x00};
    tls_session reader;
    reader.set_type(session_type_t::tls);
    reader.get_tls_protection().set_tls_version(tls1_2);
    reader.update_session_status(session_status_client_hello);

    size_t pos = 0;
    auto parsed = tls_handshake::read(&reader, from_server, tls12_request.data(), tls12_request.size(), pos);
    _test_case.assert(nullptr == parsed, __FUNCTION__, "reject CertificateRequest before ServerHello");
    if (nullptr != parsed) {
        parsed->release();
    }

    std::set<tls_alertdesc_t> fatal_alerts;
    size_t fatal_count = test_collect_fatal_alerts(reader, from_server, fatal_alerts);
    _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert for pre-ServerHello CertificateRequest");
    _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                      "use unexpected_message for pre-ServerHello CertificateRequest");
    _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "terminate the invalid unfinished handshake");

    tls_session writer;
    writer.set_type(session_type_t::tls);
    writer.get_tls_protection().set_tls_version(tls1_2);
    writer.get_tls_protection().set_cipher_suite(0x002f);  // TLS_RSA_WITH_AES_128_CBC_SHA selects the TLS 1.2 transcript hash.
    writer.update_session_status(session_status_client_hello);
    tls_handshake_certificate_request request(&writer);
    auto algorithms = new tls_extension_signature_algorithms(&request);
    algorithms->add(tls_sigscheme_t::rsa_pkcs1_sha256);
    request.get_extensions().add(algorithms);

    binary_t message;
    return_t ret = request.write(from_server, message);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse to serialize CertificateRequest before ServerHello");
    _test_case.assert(message.empty(), __FUNCTION__, "emit no CertificateRequest bytes before ServerHello");
}
