/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_certificate.cpp
 * @author GPT
 * @desc   TLS 1.3 CertificateRequest, CertificateVerify, and certificate-authentication policy tests.
 */

#include "testcase_gpt_common.hpp"

static void test_tls13_certificate_verify_signature_policy() {
    // Scenario under test: TLS 1.3 CertificateVerify signature scheme policy.
    // Action: evaluate offered, compatible, and selectable signature schemes.
    // Expected: recognize offered scheme.
    _test_case.begin("TLS 1.3 CertificateVerify signature scheme policy");

    protection_context context;
    context.add_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha256)
        .add_signature_algorithm(tls_sigscheme_t::rsa_pss_rsae_sha256)
        .add_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha384)
        .add_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha512)
        .add_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha1)
        .add_signature_algorithm(tls_sigscheme_t::rsa_pss_pss_sha256)
        .add_signature_algorithm(tls_sigscheme_t::ecdsa_secp256r1_sha256)
        .add_signature_algorithm(tls_sigscheme_t::ecdsa_secp384r1_sha384)
        .add_certificate_request_signature_algorithm(tls_sigscheme_t::ecdsa_secp256r1_sha256);

    _test_case.assert(context.is_signature_algorithm_offered(tls_sigscheme_t::rsa_pkcs1_sha256), __FUNCTION__, "recognize offered scheme");
    _test_case.assert(false == context.is_signature_algorithm_offered(tls_sigscheme_t::rsa_pss_rsae_sha384), __FUNCTION__, "reject unoffered scheme");

    _test_case.assert(false == context.is_signature_algorithm_compatible(tls_sigscheme_t::rsa_pkcs1_sha256, kty_rsa, nid_rsa, true), __FUNCTION__,
                      "TLS 1.3 rejects RSA-PKCS1 CertificateVerify");
    _test_case.assert(false == context.is_signature_algorithm_compatible(tls_sigscheme_t::rsa_pkcs1_sha384, kty_rsa, nid_rsa, true), __FUNCTION__,
                      "TLS 1.3 rejects RSA-PKCS1 SHA-384 CertificateVerify");
    _test_case.assert(false == context.is_signature_algorithm_compatible(tls_sigscheme_t::rsa_pkcs1_sha512, kty_rsa, nid_rsa, true), __FUNCTION__,
                      "TLS 1.3 rejects RSA-PKCS1 SHA-512 CertificateVerify");
    _test_case.assert(false == context.is_signature_algorithm_compatible(tls_sigscheme_t::rsa_pkcs1_sha1, kty_rsa, nid_rsa, true), __FUNCTION__,
                      "TLS 1.3 rejects SHA-1 CertificateVerify");
    _test_case.assert(false == context.is_signature_algorithm_compatible(tls_sigscheme_t::rsa_pkcs1_sha1, kty_rsa, nid_rsa, false), __FUNCTION__,
                      "disabled SHA-1 remains unsupported outside TLS 1.3");
    _test_case.assert(context.is_signature_algorithm_compatible(tls_sigscheme_t::rsa_pkcs1_sha256, kty_rsa, nid_rsa, false), __FUNCTION__,
                      "retain legacy RSA-PKCS1 compatibility outside TLS 1.3");
    _test_case.assert(context.is_signature_algorithm_compatible(tls_sigscheme_t::rsa_pss_rsae_sha256, kty_rsa, nid_rsa, true), __FUNCTION__,
                      "accept RSAE-PSS with RSA key");
    _test_case.assert(context.is_signature_algorithm_allowed(tls_sigscheme_t::rsa_pss_rsae_sha256, kty_rsa, nid_rsa, true), __FUNCTION__,
                      "allow offered compatible RSAE-PSS scheme");
    _test_case.assert(false == context.is_signature_algorithm_allowed(tls_sigscheme_t::rsa_pss_rsae_sha384, kty_rsa, nid_rsa, true), __FUNCTION__,
                      "reject unoffered RSAE-PSS scheme");
    _test_case.assert(context.is_signature_algorithm_compatible(tls_sigscheme_t::rsa_pss_rsae_sha384, kty_rsa, nid_rsa, true), __FUNCTION__,
                      "retain locally valid server fallback scheme outside the peer offer");
    _test_case.assert(false == context.is_signature_algorithm_compatible(tls_sigscheme_t::rsa_pss_pss_sha256, kty_rsa, nid_rsa, true), __FUNCTION__,
                      "reject PSS-key scheme with rsaEncryption key");
    _test_case.assert(context.is_signature_algorithm_compatible(tls_sigscheme_t::rsa_pss_pss_sha256, kty_rsapss, NID_rsassaPss, true), __FUNCTION__,
                      "accept PSS-key scheme with RSASSA-PSS key");
    _test_case.assert(false == context.is_signature_algorithm_compatible(tls_sigscheme_t::ecdsa_secp384r1_sha384, kty_ec, NID_X9_62_prime256v1, true), __FUNCTION__,
                      "reject ECDSA curve mismatch");
    _test_case.assert(context.is_signature_algorithm_compatible(tls_sigscheme_t::ecdsa_secp256r1_sha256, kty_ec, NID_X9_62_prime256v1, true), __FUNCTION__,
                      "accept matching ECDSA curve");
    _test_case.assert(context.is_signature_algorithm_compatible(tls_sigscheme_t::ed25519, kty_eddsa, NID_ED25519, true), __FUNCTION__,
                      "accept Ed25519 key type and identifier");
    _test_case.assert(context.is_signature_algorithm_compatible(tls_sigscheme_t::ed448, kty_eddsa, NID_ED448, true), __FUNCTION__,
                      "accept Ed448 key type and identifier");
    _test_case.assert(tls_sigscheme_t::rsa_pss_rsae_sha256 == context.select_signature_algorithm(kty_rsa, nid_rsa, true), __FUNCTION__,
                      "select first TLS 1.3-compatible RSA scheme");
    _test_case.assert(context.has_certificate_request_signature_algorithms(), __FUNCTION__, "retain separate CertificateRequest offer");
    _test_case.assert(context.is_certificate_request_signature_algorithm_offered(tls_sigscheme_t::ecdsa_secp256r1_sha256), __FUNCTION__,
                      "recognize CertificateRequest scheme");
    _test_case.assert(false == context.is_certificate_request_signature_algorithm_offered(tls_sigscheme_t::rsa_pss_rsae_sha256), __FUNCTION__,
                      "do not mix ClientHello offer into CertificateRequest offer");
    _test_case.assert(context.is_certificate_request_signature_algorithm_allowed(tls_sigscheme_t::ecdsa_secp256r1_sha256, kty_ec, NID_X9_62_prime256v1, true),
                      __FUNCTION__, "allow offered compatible client CertificateVerify scheme");
    _test_case.assert(false == context.is_certificate_request_signature_algorithm_allowed(tls_sigscheme_t::rsa_pss_rsae_sha256, kty_rsa, nid_rsa, true), __FUNCTION__,
                      "reject unoffered client CertificateVerify scheme");
    _test_case.assert(tls_sigscheme_t::ecdsa_secp256r1_sha256 == context.select_certificate_request_signature_algorithm(kty_ec, NID_X9_62_prime256v1, true), __FUNCTION__,
                      "select client CertificateVerify scheme from CertificateRequest");
    protection_context no_offer;
    _test_case.assert(tls_sigscheme_t::unknown == no_offer.select_signature_algorithm(kty_rsa, nid_rsa, true), __FUNCTION__,
                      "do not select a server scheme when ClientHello has no offer");
    _test_case.assert(tls_sigscheme_t::unknown == no_offer.select_certificate_request_signature_algorithm(kty_rsa, nid_rsa, true), __FUNCTION__,
                      "do not select a client scheme when CertificateRequest has no offer");
}

static void test_tls13_certificate_verify_signature_failure() {
    // Scenario under test: TLS 1.3 CertificateVerify invalid signature queues decrypt_error.
    // Action: create valid CertificateVerify signature.
    // Expected: generate RSA test key.
    _test_case.begin("TLS 1.3 CertificateVerify invalid signature queues decrypt_error");

    EVP_PKEY_CTX* keygen = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    EVP_PKEY* pkey = nullptr;
    bool key_generated =
        (nullptr != keygen) && (1 == EVP_PKEY_keygen_init(keygen)) && (1 == EVP_PKEY_CTX_set_rsa_keygen_bits(keygen, 2048)) && (1 == EVP_PKEY_keygen(keygen, &pkey));
    if (nullptr != keygen) {
        EVP_PKEY_CTX_free(keygen);
    }
    _test_case.assert(key_generated, __FUNCTION__, "generate RSA test key");
    if (false == key_generated) {
        if (nullptr != pkey) {
            EVP_PKEY_free(pkey);
        }
        return;
    }

    const tls_sigscheme_t expected_scheme = tls_sigscheme_t::rsa_pss_rsae_sha256;

    // No peer signature_algorithms offer means the local endpoint cannot
    // select a CertificateVerify scheme. The fatal alert must be reflected
    // by a severe handshake_failure return code, not warning not_supported.
    tls_session unsupported_signer;
    unsupported_signer.get_tls_protection().set_tls_version(tls1_3);
    unsupported_signer.get_tls_protection().get_key().add(pkey, KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
    testable_tls_handshake_certificate_verify unsupported_handshake(&unsupported_signer);
    binary_t unsupported_body;
    return_t unsupported_ret = unsupported_handshake.write_for_test(from_server, unsupported_body);
    _test_case.assert(errorcode_t::handshake_failure == unsupported_ret, __FUNCTION__, "map unsupported CertificateVerify signing to severe handshake_failure");
    std::set<tls_alertdesc_t> unsupported_alerts;
    test_collect_fatal_alerts(unsupported_signer, from_server, unsupported_alerts);
    _test_case.assert(unsupported_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::handshake_failure}, __FUNCTION__,
                      "queue exactly fatal handshake_failure when no signing scheme is selectable");

    tls_session signer;
    signer.get_tls_protection().set_tls_version(tls1_3);
    signer.get_tls_protection().get_protection_context().add_signature_algorithm(expected_scheme);

    testable_tls_handshake_certificate_verify signing_handshake(&signer);
    tls_sigscheme_t scheme = tls_sigscheme_t::unknown;
    binary_t signature;
    return_t ret = signing_handshake.sign_for_test(pkey, from_server, scheme, signature);
    _test_case.test(ret, __FUNCTION__, "create valid CertificateVerify signature");
    _test_case.assert(expected_scheme == scheme, __FUNCTION__, "select offered RSA-PSS scheme");
    if (errorcode_t::success != ret) {
        EVP_PKEY_free(pkey);
        return;
    }

    tls_session verifier;
    verifier.get_tls_protection().set_tls_version(tls1_3);
    verifier.get_tls_protection().get_protection_context().add_signature_algorithm(expected_scheme);
    testable_tls_handshake_certificate_verify verifying_handshake(&verifier);

    ret = verifying_handshake.verify_for_test(pkey, from_server, scheme, signature);
    _test_case.test(ret, __FUNCTION__, "accept an intact CertificateVerify signature");
    std::set<tls_alertdesc_t> valid_alerts;
    test_collect_fatal_alerts(verifier, from_server, valid_alerts);
    _test_case.assert(valid_alerts.empty(), __FUNCTION__, "do not queue a fatal alert for a valid signature");

    binary_t tampered_signature(signature);
    if (tampered_signature.empty()) {
        _test_case.assert(false, __FUNCTION__, "generated signature is non-empty");
        EVP_PKEY_free(pkey);
        return;
    }
    tampered_signature[0] ^= 0x01;

    tls_session tampered_verifier;
    tampered_verifier.get_tls_protection().set_tls_version(tls1_3);
    tampered_verifier.get_tls_protection().get_protection_context().add_signature_algorithm(expected_scheme);
    testable_tls_handshake_certificate_verify tampered_handshake(&tampered_verifier);

    ret = tampered_handshake.verify_for_test(pkey, from_server, scheme, tampered_signature);
    _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject a modified CertificateVerify signature");

    std::set<tls_alertdesc_t> fatal_alerts;
    test_collect_fatal_alerts(tampered_verifier, from_server, fatal_alerts);
    _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decrypt_error}, __FUNCTION__, "queue only fatal decrypt_error");

    // Exercise the actual CertificateVerify handshake reader, not only verify_certverify().
    const auto make_wire_message = [&](const binary_t& wire_signature) -> binary_t {
        binary_t message;
        message.push_back((byte_t)tls_handshake_type_t::certificate_verify);
        message.push_back(0);
        message.push_back(0);
        message.push_back(0);
        binary_append(message, (uint16)scheme, hton16);
        binary_append(message, (uint16)wire_signature.size(), hton16);
        binary_append(message, wire_signature);
        uint32 body_size = (uint32)(message.size() - 4);
        message[1] = (byte_t)(body_size >> 16);
        message[2] = (byte_t)(body_size >> 8);
        message[3] = (byte_t)body_size;
        return message;
    };

    tls_session wire_valid_verifier;
    wire_valid_verifier.get_tls_protection().set_tls_version(tls1_3);
    wire_valid_verifier.get_tls_protection().get_protection_context().add_signature_algorithm(expected_scheme);
    wire_valid_verifier.update_session_status(session_status_server_cert);
    wire_valid_verifier.get_tls_protection().get_key().add(pkey, KID_TLS_SERVER_CERTIFICATE_PUBLIC, crypto_use_t::use_sig, true);
    binary_t valid_wire_message = make_wire_message(signature);
    size_t wire_pos = 0;
    auto parsed = tls_handshake::read(&wire_valid_verifier, from_server, valid_wire_message.data(), valid_wire_message.size(), wire_pos);
    _test_case.assert(nullptr != parsed, __FUNCTION__, "accept intact signature through CertificateVerify reader");
    if (nullptr != parsed) {
        parsed->release();
    }
    std::set<tls_alertdesc_t> wire_valid_alerts;
    test_collect_fatal_alerts(wire_valid_verifier, from_server, wire_valid_alerts);
    _test_case.assert(wire_valid_alerts.empty(), __FUNCTION__, "valid CertificateVerify reader path queues no fatal alert");

    tls_session wire_verifier;
    wire_verifier.get_tls_protection().set_tls_version(tls1_3);
    wire_verifier.get_tls_protection().get_protection_context().add_signature_algorithm(expected_scheme);
    wire_verifier.update_session_status(session_status_server_cert);
    wire_verifier.get_tls_protection().get_key().add(pkey, KID_TLS_SERVER_CERTIFICATE_PUBLIC, crypto_use_t::use_sig, true);
    binary_t tampered_wire_message = make_wire_message(tampered_signature);
    wire_pos = 0;
    parsed = tls_handshake::read(&wire_verifier, from_server, tampered_wire_message.data(), tampered_wire_message.size(), wire_pos);
    _test_case.assert(nullptr == parsed, __FUNCTION__, "reject modified signature through CertificateVerify reader");
    std::set<tls_alertdesc_t> wire_fatal_alerts;
    size_t wire_fatal_alert_count = 0;
    wire_fatal_alert_count = test_collect_fatal_alerts(wire_verifier, from_server, wire_fatal_alerts);
    _test_case.assert(wire_fatal_alert_count == 1 && wire_fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decrypt_error}, __FUNCTION__,
                      "CertificateVerify reader queues exactly one fatal decrypt_error");

    EVP_PKEY_free(pkey);
}

static void test_tls13_certificate_request_signature_algorithms() {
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
        binary_t body{0x00};  // empty certificate_request_context
        uint16 extensions_len = (uint16)(4 + extension_body.size());
        binary_append(body, extensions_len, hton16);
        binary_append(body, (uint16)tls_extension_type_t::signature_algorithms, hton16);
        binary_append(body, (uint16)extension_body.size(), hton16);
        binary_append(body, extension_body);

        binary_t message;
        message.push_back((byte_t)tls_handshake_type_t::certificate_request);
        message.push_back((byte_t)(body.size() >> 16));
        message.push_back((byte_t)(body.size() >> 8));
        message.push_back((byte_t)body.size());
        binary_append(message, body);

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
    binary_t bad_body{0x00};
    binary_append(bad_body, (uint16)8, hton16);  // declares 8 bytes; only 7 follow
    binary_append(bad_body, (uint16)tls_extension_type_t::signature_algorithms, hton16);
    binary_append(bad_body, (uint16)3, hton16);
    binary_append(bad_body, binary_t{0x00, 0x01, 0x08});
    binary_t bad_message{(byte_t)tls_handshake_type_t::certificate_request, 0x00, 0x00, (byte_t)bad_body.size()};
    binary_append(bad_message, bad_body);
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

static void test_tls12_client_hello_signature_algorithms_vector() {
    // Scenario under test: TLS 1.2 ClientHello signature_algorithms vector structure.
    // Action: parse one valid pair and malformed empty, odd, truncated, and trailing-byte vectors.
    // Expected: accept one complete pair and reject every malformed vector with decode_error.
    const auto make_client_hello = [](const binary_t& signature_algorithms) -> binary_t {
        binary_t extension;
        binary_append(extension, (uint16)tls_extension_type_t::signature_algorithms, hton16);
        binary_append(extension, (uint16)signature_algorithms.size(), hton16);
        binary_append(extension, signature_algorithms);

        binary_t body{0x03, 0x03};          // TLS 1.2 legacy_version.
        body.insert(body.end(), 32, 0x5a);  // Random.
        body.push_back(0);                  // Empty session_id.
        binary_append(body, (uint16)2, hton16);
        binary_append(body, (uint16)0x002f, hton16);  // TLS_RSA_WITH_AES_128_CBC_SHA.
        body.push_back(1);
        body.push_back(0);  // null compression.
        binary_append(body, (uint16)extension.size(), hton16);
        binary_append(body, extension);

        binary_t message;
        message.push_back((byte_t)tls_handshake_type_t::client_hello);
        message.push_back((byte_t)(body.size() >> 16));
        message.push_back((byte_t)(body.size() >> 8));
        message.push_back((byte_t)body.size());
        binary_append(message, body);
        return message;
    };

    // A complete SHA256/RSA pair is accepted and retained in the ClientHello offer.
    {
        _test_case.begin("TLS 1.2 ClientHello accepts one complete SignatureAndHashAlgorithm pair");
        tls_session session;
        session.get_tls_protection().set_tls_version(tls1_2);
        binary_t wire = make_client_hello(binary_t{0x00, 0x02, 0x04, 0x01});
        size_t pos = 0;
        auto parsed = tls_handshake::read(&session, from_client, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr != parsed, __FUNCTION__, "accept a complete two-byte signature algorithm pair");
        if (nullptr != parsed) {
            auto& context = session.get_tls_protection().get_protection_context();
            _test_case.assert(context.is_signature_algorithm_offered(tls_sigscheme_t::rsa_pkcs1_sha256), __FUNCTION__, "retain the parsed RSA/SHA-256 offer");
            _test_case.assert(wire.size() == pos, __FUNCTION__, "consume exactly the complete ClientHello");
            parsed->release();
        }
    }

    const auto test_bad_vector = [&](const char* name, const binary_t& signature_algorithms) -> void {
        // Scenario under test: TLS 1.2 ClientHello carries an empty, odd, truncated, or trailing-byte signature_algorithms vector.
        // Action: encode the supplied malformed vector and parse the ClientHello with a fresh session.
        // Expected: reject with one fatal decode_error and do not commit a partial signature-scheme offer.
        _test_case.begin(name);
        tls_session session;
        session.get_tls_protection().set_tls_version(tls1_2);
        binary_t wire = make_client_hello(signature_algorithms);
        size_t pos = 0;
        auto parsed = tls_handshake::read(&session, from_client, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject malformed TLS 1.2 ClientHello signature_algorithms vector");
        auto& context = session.get_tls_protection().get_protection_context();
        _test_case.assert(false == context.is_signature_algorithm_offered(tls_sigscheme_t::rsa_pkcs1_sha256), __FUNCTION__,
                          "do not commit a complete pair from a malformed signature_algorithms vector");
        size_t decode_error_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::decode_error);
        _test_case.assert(1 == decode_error_count, __FUNCTION__, "queue exactly one fatal decode_error");
    };

    test_bad_vector("TLS 1.2 ClientHello rejects an empty signature_algorithms vector", binary_t{0x00, 0x00});
    test_bad_vector("TLS 1.2 ClientHello rejects an odd signature_algorithms vector", binary_t{0x00, 0x01, 0x04});
    test_bad_vector("TLS 1.2 ClientHello rejects a truncated signature_algorithms vector", binary_t{0x00, 0x04, 0x04, 0x01});
    test_bad_vector("TLS 1.2 ClientHello rejects trailing bytes beyond the declared signature_algorithms vector", binary_t{0x00, 0x02, 0x04, 0x01, 0x00});
}

static void test_tls13_pha_certificate_context_and_empty_decline() {
    // Scenario under test: TLS 1.3 PHA Certificate response context and empty-list decline.
    // Action: serialize and parse an empty client Certificate against a pending request.
    // Expected: echo the exact request_context and retain the request until Finished.

    _test_case.begin("TLS 1.3 PHA Certificate echoes context and permits empty decline");

    const binary_t request_context{0x50, 0x48};
    const auto configure_pha_session = [&](tls_session& session) -> void {
        session.set_type(session_type_t::tls);
        session.get_tls_protection().set_tls_version(tls1_3);
        session.get_tls_protection().set_cipher_suite(0x1301);
        session.update_session_status(session_status_client_hello);
        session.update_session_status(session_status_server_hello);
        session.update_session_status(session_status_encrypted_extensions);
        session.update_session_status(session_status_server_finished);
        session.update_session_status(session_status_client_finished);
    };

    {
        tls_session writer;
        configure_pha_session(writer);
        _test_case.assert(writer.register_certificate_request_context(request_context, true), __FUNCTION__, "register pending PHA request");
        tls_handshake_certificate certificate(&writer);
        certificate.set_request_context(request_context);

        binary_t wire;
        return_t ret = certificate.write(from_client, wire);
        _test_case.test(ret, __FUNCTION__, "serialize an empty client Certificate as an authentication decline");
        const binary_t expected{(byte_t)tls_handshake_type_t::certificate, 0x00, 0x00, 0x06, 0x02, 0x50, 0x48, 0x00, 0x00, 0x00};
        _test_case.assert(expected == wire, __FUNCTION__, "echo request_context and encode an empty certificate_list");
        _test_case.assert(writer.has_pending_certificate_request_context(request_context), __FUNCTION__, "keep the PHA request pending until its Finished response");
    }

    {
        tls_session reader;
        configure_pha_session(reader);
        _test_case.assert(reader.register_certificate_request_context(request_context, true), __FUNCTION__, "register expected PHA request context");
        const binary_t wire{(byte_t)tls_handshake_type_t::certificate, 0x00, 0x00, 0x06, 0x02, 0x50, 0x48, 0x00, 0x00, 0x00};
        size_t pos = 0;
        auto parsed = tls_handshake::read(&reader, from_client, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr != parsed, __FUNCTION__, "accept empty client Certificate with matching pending context");
        if (nullptr != parsed) {
            auto certificate = static_cast<tls_handshake_certificate*>(parsed);
            _test_case.assert(request_context == certificate->get_request_context(), __FUNCTION__, "retain the echoed request_context");
            parsed->release();
        }
        _test_case.assert(reader.has_pending_certificate_request_context(request_context), __FUNCTION__,
                          "do not complete the request before the mandatory Finished message");
        _test_case.assert(reader.is_pha_certificate_response_active(), __FUNCTION__, "record the active PHA response after Certificate");
        _test_case.assert(false == reader.pha_certificate_response_has_certificate(), __FUNCTION__, "record that the PHA Certificate response declined authentication");
        _test_case.assert(0 == test_count_fatal_alerts(reader, from_client), __FUNCTION__, "do not queue a fatal alert for an empty client Certificate");

        // CertificateVerify is omitted when the Certificate list is empty.
        const binary_t certificate_verify_wire{(byte_t)tls_handshake_type_t::certificate_verify, 0x00, 0x00, 0x04, 0x08, 0x04, 0x00, 0x00};
        pos = 0;
        auto certificate_verify = tls_handshake::read(&reader, from_client, certificate_verify_wire.data(), certificate_verify_wire.size(), pos);
        _test_case.assert(nullptr == certificate_verify, __FUNCTION__, "reject CertificateVerify after an empty PHA Certificate");
        if (nullptr != certificate_verify) {
            certificate_verify->release();
        }
        std::set<tls_alertdesc_t> certificate_verify_alerts;
        size_t certificate_verify_alert_count = test_collect_fatal_alerts(reader, from_client, certificate_verify_alerts);
        _test_case.assert(1 == certificate_verify_alert_count && certificate_verify_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message},
                          __FUNCTION__, "queue exactly fatal unexpected_message for CertificateVerify after an empty PHA Certificate");
        _test_case.assert(reader.get_pending_certificate_request_contexts() == std::vector<binary_t>{request_context}, __FUNCTION__,
                          "retain pending PHA request context until the protected fatal alert is flushed");
        _test_case.assert(reader.is_pha_certificate_response_active(), __FUNCTION__, "retain active PHA response state until the protected fatal alert is flushed");
        _test_case.assert(0 != reader.get_session_status(), __FUNCTION__, "preserve handshake status until the protected fatal alert is flushed");

        // Direct parser coverage has no socket layer; model its post-flush cleanup.
        reader.reset_session_status();
        _test_case.assert(reader.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "retire pending PHA request contexts after fatal-alert flush cleanup");
        _test_case.assert(false == reader.is_pha_certificate_response_active(), __FUNCTION__, "clear active PHA response state after fatal-alert flush cleanup");
        _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "reset handshake status after fatal-alert flush cleanup");
    }

    {
        tls_session writer;
        configure_pha_session(writer);
        _test_case.assert(writer.register_certificate_request_context(request_context, true), __FUNCTION__, "register pending PHA request for writer-side ordering test");
        tls_handshake_certificate certificate(&writer);
        certificate.set_request_context(request_context);
        binary_t certificate_wire;
        return_t ret = certificate.write(from_client, certificate_wire);
        _test_case.test(ret, __FUNCTION__, "serialize empty PHA Certificate before writer-side CertificateVerify test");
        if (errorcode_t::success != ret) {
            return;
        }

        tls_handshake_certificate_verify certificate_verify(&writer);
        binary_t certificate_verify_wire;
        ret = certificate_verify.write(from_client, certificate_verify_wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "refuse to serialize CertificateVerify after an empty PHA Certificate");
        _test_case.assert(certificate_verify_wire.empty(), __FUNCTION__, "emit no CertificateVerify bytes after an empty PHA Certificate");
        std::set<tls_alertdesc_t> writer_alerts;
        size_t writer_alert_count = test_collect_fatal_alerts(writer, from_client, writer_alerts);
        _test_case.assert(1 == writer_alert_count && writer_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                          "queue exactly fatal unexpected_message for writer-side CertificateVerify ordering");
        _test_case.assert(writer.get_pending_certificate_request_contexts().empty(), __FUNCTION__,
                          "retire pending PHA request contexts after the writer-side fatal ordering violation");
        _test_case.assert(false == writer.is_pha_certificate_response_active(), __FUNCTION__,
                          "clear writer-side active PHA response state after the fatal ordering violation");
        _test_case.assert(0 == writer.get_session_status(), __FUNCTION__, "reset writer-side handshake status after the fatal ordering violation");
    }

    {
        tls_session reader;
        configure_pha_session(reader);
        _test_case.assert(reader.register_certificate_request_context(request_context, true), __FUNCTION__, "register the expected context before mismatch test");
        const binary_t mismatched_wire{(byte_t)tls_handshake_type_t::certificate, 0x00, 0x00, 0x06, 0x02, 0x4e, 0x4f, 0x00, 0x00, 0x00};
        size_t pos = 0;
        auto parsed = tls_handshake::read(&reader, from_client, mismatched_wire.data(), mismatched_wire.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject a Certificate whose request_context does not match a pending request");
        if (nullptr != parsed) {
            parsed->release();
        }
        std::set<tls_alertdesc_t> fatal_alerts;
        size_t fatal_count = test_collect_fatal_alerts(reader, from_client, fatal_alerts);
        _test_case.assert(1 == fatal_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}, __FUNCTION__,
                          "queue exactly one fatal illegal_parameter for a mismatched PHA request_context");
        _test_case.assert(reader.get_pending_certificate_request_contexts() == std::vector<binary_t>{request_context}, __FUNCTION__,
                          "retain the pending PHA request context until the protected fatal alert is flushed");
        _test_case.assert(false == reader.is_pha_certificate_response_active(), __FUNCTION__, "do not activate a PHA response for a mismatched request_context");
        _test_case.assert(0 != (reader.get_session_status() & session_status_server_hello), __FUNCTION__,
                          "preserve TLS 1.3 one-RTT protection until the protected fatal alert is flushed");
        _test_case.assert(0 != reader.get_session_status(), __FUNCTION__, "preserve handshake status until the protected fatal alert is flushed");

        // Direct parser coverage has no socket layer; model its post-flush cleanup.
        reader.reset_session_status();
        _test_case.assert(reader.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "retire pending PHA request contexts after fatal-alert flush cleanup");
        _test_case.assert(false == reader.is_pha_certificate_response_active(), __FUNCTION__, "clear active PHA response state after fatal-alert flush cleanup");
        _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "reset handshake status after fatal-alert flush cleanup");
    }

    // Malformed TLS 1.3 PHA Certificate bodies must keep one-RTT state
    // available until the socket layer serializes the queued protected alert.
    {
        tls_session reader;
        configure_pha_session(reader);
        _test_case.assert(reader.register_certificate_request_context(request_context, true), __FUNCTION__, "register PHA request before truncated Certificate body");
        const binary_t truncated_wire{(byte_t)tls_handshake_type_t::certificate, 0x00, 0x00, 0x05, 0x02, 0x50, 0x48, 0x00, 0x00};
        size_t pos = 0;
        auto parsed = tls_handshake::read(&reader, from_client, truncated_wire.data(), truncated_wire.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject a PHA Certificate with a truncated certificate_list length");
        if (nullptr != parsed) {
            parsed->release();
        }
        std::set<tls_alertdesc_t> alerts;
        size_t count = test_collect_fatal_alerts(reader, from_client, alerts);
        _test_case.assert(1 == count && alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decode_error}, __FUNCTION__,
                          "queue exactly fatal decode_error for a truncated PHA Certificate body");
        _test_case.assert(reader.get_pending_certificate_request_contexts() == std::vector<binary_t>{request_context}, __FUNCTION__,
                          "retain the pending PHA request after truncated body rejection until alert flush");
        _test_case.assert(0 != (reader.get_session_status() & session_status_server_hello), __FUNCTION__,
                          "retain TLS 1.3 one-RTT protection after truncated body rejection");
        reader.reset_session_status();
        _test_case.assert(reader.get_pending_certificate_request_contexts().empty(), __FUNCTION__,
                          "retire the pending request after modeled protected-alert flush cleanup");
        _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "reset session status after modeled alert flush cleanup");
    }

    {
        tls_session reader;
        configure_pha_session(reader);
        _test_case.assert(reader.register_certificate_request_context(request_context, true), __FUNCTION__, "register PHA request before malformed certificate entry");
        const binary_t malformed_list_wire{(byte_t)tls_handshake_type_t::certificate, 0x00, 0x00, 0x07, 0x02, 0x50, 0x48, 0x00, 0x00, 0x01, 0x00};
        size_t pos = 0;
        auto parsed = tls_handshake::read(&reader, from_client, malformed_list_wire.data(), malformed_list_wire.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject a PHA Certificate with a certificate entry shorter than its length field");
        if (nullptr != parsed) {
            parsed->release();
        }
        std::set<tls_alertdesc_t> alerts;
        size_t count = test_collect_fatal_alerts(reader, from_client, alerts);
        _test_case.assert(1 == count && alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decode_error}, __FUNCTION__,
                          "queue exactly fatal decode_error for a malformed PHA certificate_list entry");
        _test_case.assert(reader.get_pending_certificate_request_contexts() == std::vector<binary_t>{request_context}, __FUNCTION__,
                          "retain the pending PHA request after certificate_list rejection until alert flush");
        _test_case.assert(0 != (reader.get_session_status() & session_status_server_hello), __FUNCTION__,
                          "retain TLS 1.3 one-RTT protection after certificate_list rejection");
        reader.reset_session_status();
        _test_case.assert(reader.get_pending_certificate_request_contexts().empty(), __FUNCTION__,
                          "retire the pending request after modeled protected-alert flush cleanup");
        _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "reset session status after modeled alert flush cleanup");
    }

    // A malformed PHA Finished body must retain one-RTT protection until
    // the socket layer serializes the protected fatal alert.
    {
        tls_session reader;
        configure_pha_session(reader);
        _test_case.assert(reader.register_certificate_request_context(request_context, true), __FUNCTION__, "register PHA request before malformed Finished body");
        const binary_t certificate_wire{(byte_t)tls_handshake_type_t::certificate, 0x00, 0x00, 0x06, 0x02, 0x50, 0x48, 0x00, 0x00, 0x00};
        size_t pos = 0;
        auto certificate = tls_handshake::read(&reader, from_client, certificate_wire.data(), certificate_wire.size(), pos);
        _test_case.assert(nullptr != certificate, __FUNCTION__, "accept empty PHA Certificate before malformed Finished");
        if (nullptr != certificate) {
            certificate->release();
        }
        _test_case.assert(reader.is_pha_certificate_response_active(), __FUNCTION__, "activate PHA response before malformed Finished parsing");

        const binary_t malformed_finished_wire{(byte_t)tls_handshake_type_t::finished, 0x00, 0x00, 0x01, 0x00};
        pos = 0;
        auto finished = tls_handshake::read(&reader, from_client, malformed_finished_wire.data(), malformed_finished_wire.size(), pos);
        _test_case.assert(nullptr == finished, __FUNCTION__, "reject a PHA Finished body shorter than verify_data");
        if (nullptr != finished) {
            finished->release();
        }
        std::set<tls_alertdesc_t> alerts;
        size_t count = test_collect_fatal_alerts(reader, from_client, alerts);
        _test_case.assert(1 == count && alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decode_error}, __FUNCTION__,
                          "queue exactly fatal decode_error for a truncated PHA Finished body");
        _test_case.assert(reader.get_pending_certificate_request_contexts() == std::vector<binary_t>{request_context}, __FUNCTION__,
                          "retain the pending PHA request until the protected Finished-decode alert is flushed");
        _test_case.assert(reader.is_pha_certificate_response_active(), __FUNCTION__,
                          "retain active PHA response state until the protected Finished-decode alert is flushed");
        _test_case.assert(0 != (reader.get_session_status() & session_status_server_hello), __FUNCTION__,
                          "retain TLS 1.3 one-RTT protection after malformed PHA Finished");
        reader.reset_session_status();
        _test_case.assert(reader.get_pending_certificate_request_contexts().empty(), __FUNCTION__,
                          "retire the pending PHA request after modeled protected-alert flush cleanup");
        _test_case.assert(false == reader.is_pha_certificate_response_active(), __FUNCTION__,
                          "clear active PHA response state after modeled protected-alert flush cleanup");
        _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "reset session status after modeled protected-alert flush cleanup");
    }

    {
        tls_session writer;
        configure_pha_session(writer);
        tls_handshake_certificate certificate(&writer);
        certificate.set_request_context(request_context);
        binary_t wire;
        return_t ret = certificate.write(from_client, wire);
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse to serialize a PHA response without a pending request");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no bytes when no pending request matches");
    }
}

static void test_tls13_pha_certificate_request_signature_policy_correlation() {
    // Scenario under test: multiple outstanding PHA requests retain independent signature policies.
    // Action: issue two requests with different RSA-PSS schemes and sign/verify responses out of order.
    // Expected: each CertificateVerify is constrained by the request_context echoed in its Certificate.
    _test_case.begin("TLS 1.3 PHA CertificateRequest signature policy correlation");

    EVP_PKEY_CTX* keygen = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    EVP_PKEY* pkey = nullptr;
    bool key_generated =
        (nullptr != keygen) && (1 == EVP_PKEY_keygen_init(keygen)) && (1 == EVP_PKEY_CTX_set_rsa_keygen_bits(keygen, 2048)) && (1 == EVP_PKEY_keygen(keygen, &pkey));
    if (nullptr != keygen) {
        EVP_PKEY_CTX_free(keygen);
    }
    _test_case.assert(key_generated, __FUNCTION__, "generate RSA key for PHA CertificateVerify");
    if (false == key_generated) {
        if (nullptr != pkey) {
            EVP_PKEY_free(pkey);
        }
        return;
    }

    const binary_t first_context{0xa1, 0x01};
    const binary_t second_context{0xb2, 0x02};
    const tls_sigscheme_t first_scheme = tls_sigscheme_t::rsa_pss_rsae_sha256;
    const tls_sigscheme_t second_scheme = tls_sigscheme_t::rsa_pss_rsae_sha384;
    const auto configure_pha_session = [&](tls_session& session) -> void {
        session.set_type(session_type_t::tls);
        session.get_tls_protection().set_tls_version(tls1_3);
        session.get_tls_protection().set_cipher_suite(0x1301);
        session.update_session_status(session_status_client_hello);
        session.update_session_status(session_status_server_hello);
        session.update_session_status(session_status_encrypted_extensions);
        session.update_session_status(session_status_server_finished);
        session.update_session_status(session_status_client_finished);
        session.get_keyvalue().set(session_client_post_handshake_auth, 1);
    };
    const auto write_request = [&](tls_session& session, const binary_t& context, tls_sigscheme_t scheme, binary_t& wire) -> return_t {
        tls_handshake_certificate_request request(&session);
        request.set_request_context(context);
        auto algorithms = new tls_extension_signature_algorithms(&request);
        algorithms->add(scheme);
        request.get_extensions().add(algorithms);
        return request.write(from_server, wire);
    };

    tls_session signer;
    configure_pha_session(signer);
    binary_t first_request;
    binary_t second_request;
    return_t ret = write_request(signer, first_context, first_scheme, first_request);
    _test_case.test(ret, __FUNCTION__, "write first PHA CertificateRequest with RSA-PSS-SHA256");
    if (errorcode_t::success != ret) {
        EVP_PKEY_free(pkey);
        return;
    }
    ret = write_request(signer, second_context, second_scheme, second_request);
    _test_case.test(ret, __FUNCTION__, "write second PHA CertificateRequest with RSA-PSS-SHA384");
    if (errorcode_t::success != ret) {
        EVP_PKEY_free(pkey);
        return;
    }

    tls_sigscheme_t second_selected = tls_sigscheme_t::unknown;
    binary_t second_signature;
    signer.set_pha_certificate_response(second_context, true);
    testable_tls_handshake_certificate_verify second_signer(&signer);
    ret = second_signer.sign_for_test(pkey, from_client, second_selected, second_signature);
    _test_case.test(ret, __FUNCTION__, "answer the second request before the first request");
    _test_case.assert(second_scheme == second_selected, __FUNCTION__, "select the second request's SHA384 scheme");

    tls_sigscheme_t first_selected = tls_sigscheme_t::unknown;
    binary_t first_signature;
    signer.set_pha_certificate_response(first_context, true);
    testable_tls_handshake_certificate_verify first_signer(&signer);
    ret = first_signer.sign_for_test(pkey, from_client, first_selected, first_signature);
    _test_case.test(ret, __FUNCTION__, "answer the first request after the second response");
    _test_case.assert(first_scheme == first_selected, __FUNCTION__, "select the first request's SHA256 scheme instead of the latest request's SHA384 scheme");

    tls_session verifier;
    configure_pha_session(verifier);
    size_t pos = 0;
    auto parsed = tls_handshake::read(&verifier, from_server, first_request.data(), first_request.size(), pos);
    _test_case.assert(nullptr != parsed, __FUNCTION__, "parse the first PHA CertificateRequest");
    if (nullptr == parsed) {
        EVP_PKEY_free(pkey);
        return;
    }
    parsed->release();

    pos = 0;
    parsed = tls_handshake::read(&verifier, from_server, second_request.data(), second_request.size(), pos);
    _test_case.assert(nullptr != parsed, __FUNCTION__, "parse the second PHA CertificateRequest");
    if (nullptr == parsed) {
        EVP_PKEY_free(pkey);
        return;
    }
    parsed->release();

    verifier.set_pha_certificate_response(second_context, true);
    testable_tls_handshake_certificate_verify second_verifier(&verifier);
    ret = second_verifier.verify_for_test(pkey, from_client, second_selected, second_signature);
    _test_case.test(ret, __FUNCTION__, "verify the second response before the first response");

    verifier.set_pha_certificate_response(first_context, true);
    testable_tls_handshake_certificate_verify first_verifier(&verifier);
    ret = first_verifier.verify_for_test(pkey, from_client, first_selected, first_signature);
    _test_case.test(ret, __FUNCTION__, "verify the first response after the second response");

    verifier.set_pha_certificate_response(first_context, true);
    testable_tls_handshake_certificate_verify mismatched_verifier(&verifier);
    ret = mismatched_verifier.verify_for_test(pkey, from_client, second_scheme, first_signature);
    _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject a scheme offered only by the other outstanding request");
    std::set<tls_alertdesc_t> fatal_alerts;
    size_t fatal_count = test_collect_fatal_alerts(verifier, from_client, fatal_alerts);
    _test_case.assert(1 == fatal_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}, __FUNCTION__,
                      "queue exactly fatal illegal_parameter for a CertificateVerify scheme outside its correlated request");
    _test_case.assert(verifier.get_pending_certificate_request_contexts() == std::vector<binary_t>{first_context, second_context}, __FUNCTION__,
                      "retain pending PHA request contexts until the protected fatal alert is flushed");
    _test_case.assert(verifier.is_pha_certificate_response_active(), __FUNCTION__, "retain active PHA response state until the protected fatal alert is flushed");
    _test_case.assert(0 != verifier.get_session_status(), __FUNCTION__, "preserve handshake status until the protected fatal alert is flushed");

    // The direct verifier test has no socket layer to flush the alert. Model the
    // socket's post-flush retirement step explicitly, then verify full cleanup.
    verifier.reset_session_status();
    _test_case.assert(verifier.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "retire pending PHA request contexts after fatal-alert flush cleanup");
    _test_case.assert(false == verifier.is_pha_certificate_response_active(), __FUNCTION__, "clear active PHA response state after fatal-alert flush cleanup");
    _test_case.assert(0 == verifier.get_session_status(), __FUNCTION__, "reset handshake status after fatal-alert flush cleanup");

    // Scenario under test: an active PHA response has lost its correlated signature policy.
    // Expected: reject CertificateVerify with missing_extension and retire the unusable PHA response.
    tls_session missing_policy_verifier;
    configure_pha_session(missing_policy_verifier);
    bool registered_without_policy = missing_policy_verifier.register_certificate_request_context(second_context, true);
    _test_case.assert(registered_without_policy, __FUNCTION__, "register PHA request context without a signature-policy entry");
    missing_policy_verifier.set_pha_certificate_response(second_context, true);
    testable_tls_handshake_certificate_verify missing_policy_handshake(&missing_policy_verifier);
    ret = missing_policy_handshake.verify_for_test(pkey, from_client, second_scheme, second_signature);
    _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject PHA CertificateVerify when its correlated signature policy is missing");
    std::set<tls_alertdesc_t> missing_policy_alerts;
    size_t missing_policy_alert_count = test_collect_fatal_alerts(missing_policy_verifier, from_client, missing_policy_alerts);
    _test_case.assert(1 == missing_policy_alert_count && missing_policy_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::missing_extension}, __FUNCTION__,
                      "queue exactly fatal missing_extension for a missing PHA signature policy");
    _test_case.assert(missing_policy_verifier.get_pending_certificate_request_contexts() == std::vector<binary_t>{second_context}, __FUNCTION__,
                      "retain pending PHA request context until the protected fatal alert is flushed");
    _test_case.assert(missing_policy_verifier.is_pha_certificate_response_active(), __FUNCTION__,
                      "retain active PHA response until the protected fatal alert is flushed");
    _test_case.assert(0 != missing_policy_verifier.get_session_status(), __FUNCTION__, "preserve handshake status until the protected fatal alert is flushed");

    // The direct verifier test has no socket layer to flush the alert. Model the
    // socket's post-flush retirement step explicitly, then verify full cleanup.
    missing_policy_verifier.reset_session_status();
    _test_case.assert(missing_policy_verifier.get_pending_certificate_request_contexts().empty(), __FUNCTION__,
                      "retire pending PHA request context after fatal-alert flush cleanup");
    _test_case.assert(false == missing_policy_verifier.is_pha_certificate_response_active(), __FUNCTION__, "clear active PHA response after fatal-alert flush cleanup");
    _test_case.assert(0 == missing_policy_verifier.get_session_status(), __FUNCTION__, "reset handshake status after fatal-alert flush cleanup");

    // Scenario under test: a cryptographically invalid PHA CertificateVerify must
    // retain response state until the socket layer serializes the protected alert.
    tls_session signature_failure_verifier;
    configure_pha_session(signature_failure_verifier);
    pos = 0;
    parsed = tls_handshake::read(&signature_failure_verifier, from_server, second_request.data(), second_request.size(), pos);
    _test_case.assert(nullptr != parsed, __FUNCTION__, "parse PHA CertificateRequest before testing signature failure");
    if (nullptr != parsed) {
        parsed->release();
    }
    signature_failure_verifier.set_pha_certificate_response(second_context, true);
    const uint32 status_before_signature_failure = signature_failure_verifier.get_session_status();
    binary_t invalid_pha_signature(second_signature);
    if (false == invalid_pha_signature.empty()) {
        invalid_pha_signature[0] ^= 0x01;
    }
    testable_tls_handshake_certificate_verify signature_failure_handshake(&signature_failure_verifier);
    ret = signature_failure_handshake.verify_for_test(pkey, from_client, second_scheme, invalid_pha_signature);
    _test_case.assert(errorcode_t::verification_failure == ret, __FUNCTION__, "report cryptographic PHA CertificateVerify failure");
    std::set<tls_alertdesc_t> signature_failure_alerts;
    size_t signature_failure_alert_count = test_collect_fatal_alerts(signature_failure_verifier, from_client, signature_failure_alerts);
    _test_case.assert(1 == signature_failure_alert_count && signature_failure_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decrypt_error}, __FUNCTION__,
                      "queue exactly fatal decrypt_error for invalid PHA CertificateVerify signature");
    _test_case.assert(signature_failure_verifier.get_pending_certificate_request_contexts() == std::vector<binary_t>{second_context}, __FUNCTION__,
                      "retain pending PHA request context until protected fatal alert is flushed");
    _test_case.assert(signature_failure_verifier.is_pha_certificate_response_active(), __FUNCTION__, "retain active PHA response until protected fatal alert is flushed");
    _test_case.assert(status_before_signature_failure != 0 && status_before_signature_failure == signature_failure_verifier.get_session_status(), __FUNCTION__,
                      "preserve handshake status until protected fatal alert is flushed");

    EVP_PKEY_free(pkey);
}

static void test_tls13_empty_certificate_list_direction_policy() {
    // Scenario under test: TLS 1.3 empty Certificate list direction policy.
    // Action: construct CertificateRequest for client authentication.
    // Expected: reject an empty server Certificate list.
    _test_case.begin("TLS 1.3 empty Certificate list direction policy");

    const binary_t empty_certificate_message{(byte_t)tls_handshake_type_t::certificate, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00};

    tls_session server_reader;
    server_reader.get_tls_protection().set_tls_version(tls1_3);
    server_reader.update_session_status(session_status_client_hello);
    server_reader.update_session_status(session_status_server_hello);
    server_reader.update_session_status(session_status_encrypted_extensions);

    size_t pos = 0;
    auto parsed = tls_handshake::read(&server_reader, from_server, empty_certificate_message.data(), empty_certificate_message.size(), pos);
    _test_case.assert(nullptr == parsed, __FUNCTION__, "reject an empty server Certificate list");

    std::set<tls_alertdesc_t> fatal_alerts;
    size_t fatal_alert_count = test_collect_fatal_alerts(server_reader, from_server, fatal_alerts);
    _test_case.assert(1 == fatal_alert_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decode_error}, __FUNCTION__,
                      "queue exactly one fatal decode_error");
    _test_case.assert(0 == server_reader.get_session_status(), __FUNCTION__, "reset handshake state and do not mark server certificate state after rejection");

    tls_session request_writer;
    request_writer.get_tls_protection().set_tls_version(tls1_3);
    request_writer.get_tls_protection().set_cipher_suite(0x1301);
    request_writer.update_session_status(session_status_client_hello);
    request_writer.update_session_status(session_status_server_hello);
    request_writer.update_session_status(session_status_encrypted_extensions);
    tls_handshake_certificate_request request(&request_writer);
    auto algorithms = new tls_extension_signature_algorithms(&request);
    algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
    request.get_extensions().add(algorithms);
    binary_t request_message;
    return_t ret = request.write(from_server, request_message);
    _test_case.test(ret, __FUNCTION__, "construct CertificateRequest for client authentication");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session client_reader;
    client_reader.get_tls_protection().set_tls_version(tls1_3);
    client_reader.get_tls_protection().set_cipher_suite(0x1301);
    client_reader.update_session_status(session_status_client_hello);
    client_reader.update_session_status(session_status_server_hello);
    client_reader.update_session_status(session_status_encrypted_extensions);

    pos = 0;
    auto parsed_request = tls_handshake::read(&client_reader, from_server, request_message.data(), request_message.size(), pos);
    _test_case.assert(nullptr != parsed_request, __FUNCTION__, "receive CertificateRequest before client Certificate");
    if (nullptr == parsed_request) {
        return;
    }
    parsed_request->release();

    pos = 0;
    parsed = tls_handshake::read(&client_reader, from_client, empty_certificate_message.data(), empty_certificate_message.size(), pos);
    _test_case.assert(nullptr != parsed, __FUNCTION__, "allow an empty client Certificate list in response to CertificateRequest");
    if (nullptr != parsed) {
        parsed->release();
    }
    _test_case.assert(0 != (client_reader.get_session_status() & session_status_client_cert), __FUNCTION__, "complete the client Certificate message state transition");
    size_t client_fatal_alert_count = test_count_fatal_alerts(client_reader, from_client);
    _test_case.assert(0 == client_fatal_alert_count, __FUNCTION__, "do not queue a fatal alert for an empty client Certificate list");
}

static return_t write_tls13_client_hello_with_pha_offer(tls_session& session, bool offer) {
    tls_handshake_client_hello hello(&session);
    hello.add_ciphersuite(0x1301);
    auto versions = new tls_extension_client_supported_versions(&hello);
    versions->add(tls1_3);
    hello.get_extensions().add(versions);
    if (offer) {
        hello.get_extensions().add(new tls_extension_unknown(tls_extension_type_t::post_handshake_auth, &hello));
    }
    binary_t wire;
    return hello.write(from_client, wire);
}

static void test_tls13_client_hello2_pha_offer_consistency(const char* function_name, bool initial_offer, bool retry_offer, bool expect_success,
                                                           const char* initial_description, const char* retry_description, const char* outcome_description,
                                                           const char* state_description) {
    // Scenario under test: ClientHello2 post_handshake_auth offer consistency.
    // Action: compare initial and retry ClientHello extension offers.
    // Expected: reject changed offers and preserve a consistent offer.

    tls_session client;
    client.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_3);
    // The ClientHello's offered suite does not configure the local transcript
    // hash. This fixture exercises HRR consistency, so initialize the selected
    // TLS 1.3 suite explicitly before either ClientHello is serialized.
    client.get_tls_protection().set_cipher_suite(0x1301);

    return_t ret = write_tls13_client_hello_with_pha_offer(client, initial_offer);
    _test_case.test(ret, function_name, initial_description);
    if (errorcode_t::success != ret) {
        return;
    }

    client.get_tls_protection().set_flow(tls_flow_t::hello_retry_request);
    ret = write_tls13_client_hello_with_pha_offer(client, retry_offer);
    if (expect_success) {
        _test_case.test(ret, function_name, retry_description);
        if (errorcode_t::success == ret) {
            _test_case.assert(1 == client.get_keyvalue().get(session_client_post_handshake_auth), function_name, state_description);
        }
        return;
    }

    _test_case.assert(errorcode_t::handshake_failure == ret, function_name, retry_description);
    std::set<tls_alertdesc_t> fatal_alerts;
    size_t fatal_count = test_collect_fatal_alerts(client, from_client, fatal_alerts);
    _test_case.assert(1 == fatal_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}, function_name, outcome_description);
    _test_case.assert((initial_offer ? 1 : 0) == client.get_keyvalue().get(session_client_post_handshake_auth), function_name, state_description);
}

static void test_tls13_certificate_request_must_follow_encrypted_extensions(const char* function_name, const binary_t& request_message) {
    // Scenario under test: RFC 8446 4.3.2 requires a main-handshake CertificateRequest to follow EncryptedExtensions.
    // Action: receive and serialize CertificateRequest before EncryptedExtensions.
    // Expected: the client rejects the out-of-order message and the server emits no bytes.

    {
        tls_session reader;
        reader.set_type(session_type_t::tls);
        reader.get_tls_protection().set_tls_version(tls1_3);
        reader.update_session_status(session_status_client_hello);
        reader.update_session_status(session_status_server_hello);

        size_t pos = 0;
        auto parsed = tls_handshake::read(&reader, from_server, request_message.data(), request_message.size(), pos);
        _test_case.assert(nullptr == parsed, function_name, "reject CertificateRequest received before EncryptedExtensions");
        if (nullptr != parsed) {
            parsed->release();
        }
        std::set<tls_alertdesc_t> fatal_alerts;
        size_t fatal_count = test_collect_fatal_alerts(reader, from_server, fatal_alerts);
        _test_case.assert(1 == fatal_count, function_name, "queue exactly one fatal alert for out-of-order CertificateRequest");
        _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, function_name,
                          "use unexpected_message for CertificateRequest received before EncryptedExtensions");
        _test_case.assert(0 != reader.get_session_status(), __FUNCTION__, "retain handshake/record-protection state until the socket flushes the protected fatal alert");
        reader.reset_session_status();
        _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "reset handshake status after protected fatal-alert flush cleanup");
    }

    {
        tls_session writer;
        writer.set_type(session_type_t::tls);
        writer.get_tls_protection().set_tls_version(tls1_3);
        writer.update_session_status(session_status_client_hello);
        writer.update_session_status(session_status_server_hello);

        tls_handshake_certificate_request request(&writer);
        auto algorithms = new tls_extension_signature_algorithms(&request);
        algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
        request.get_extensions().add(algorithms);
        binary_t message;
        return_t ret = request.write(from_server, message);
        _test_case.assert(errorcode_t::invalid_parameter == ret, function_name, "refuse to serialize CertificateRequest before EncryptedExtensions");
        _test_case.assert(message.empty(), function_name, "emit no bytes for out-of-order CertificateRequest");
    }
}

static void configure_tls13_main_handshake_certificate_request_session(tls_session& session, uint16 offered_identity_count, uint16 selected_identity) {
    session.set_type(session_type_t::tls);
    session.get_tls_protection().set_tls_version(tls1_3);
    session.get_tls_protection().set_cipher_suite(0x1301);
    session.update_session_status(session_status_client_hello);
    session.update_session_status(session_status_server_hello);
    session.update_session_status(session_status_encrypted_extensions);
    session.get_keyvalue().set(session_client_psk_identity_count, offered_identity_count);
    session.get_keyvalue().set(session_server_psk_selected_identity, selected_identity);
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

static void test_tls13_certificate_request_rejects_selected_psk_on_read() {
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

static void test_tls13_certificate_request_rejects_selected_psk_on_write() {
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

static void test_tls13_certificate_request_allows_declined_psk() {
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
        _test_case.assert(0 == test_count_fatal_alerts(reader, from_server), __FUNCTION__, "do not queue a fatal alert when no PSK identity was selected");
    }

    {
        tls_session writer;
        configure_tls13_main_handshake_certificate_request_session(writer, 1, 0xffff);
        binary_t message;
        ret = write_test_tls13_certificate_request(writer, message);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "serialize main-handshake CertificateRequest when the offered PSK was declined");
        _test_case.assert(false == message.empty(), __FUNCTION__, "emit CertificateRequest when no PSK identity was selected");
    }
}

static void test_tls13_certificate_request_allows_psk_post_handshake_when_offered() {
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
        _test_case.assert(0 == test_count_fatal_alerts(reader, from_server), __FUNCTION__, "do not queue a fatal alert for permitted post-handshake authentication");
    }

    {
        tls_session writer;
        configure_tls13_post_handshake_certificate_request_session(writer, true, true);
        binary_t message;
        ret = write_test_tls13_certificate_request(writer, message, binary_t{0x50, 0x53, 0x4b, 0x31});
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "serialize PSK-authenticated post-handshake CertificateRequest when PHA was offered");
        _test_case.assert(false == message.empty(), __FUNCTION__, "emit the permitted post-handshake CertificateRequest");
    }
}

static void test_tls13_certificate_request_rejects_psk_post_handshake_without_offer() {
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

static void test_tls13_certificate_request_rejects_client_finished_without_server_finished() {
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

static void test_tls13_certificate_request_rejects_server_finished_only_state() {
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

static void test_tls13_certificate_request_post_handshake_offer_gate() {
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

static void test_tls13_certificate_request_direction_and_tls12_compatibility() {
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

static void test_tls13_post_handshake_certificate_request_context_rules(const char* function_name, const binary_t& request_message) {
    // Scenario under test: TLS 1.3 CertificateRequest request_context rules.
    // Action: serialize and parse main-handshake and post-handshake request contexts.
    // Expected: enforce main-handshake context format and reject reused post-handshake contexts.

    return_t ret = errorcode_t::success;
    binary_t empty_post_handshake_message;
    {
        tls_session empty_context_writer;
        empty_context_writer.set_type(session_type_t::tls);
        empty_context_writer.get_tls_protection().set_tls_version(tls1_3);
        empty_context_writer.get_tls_protection().set_cipher_suite(0x1301);
        empty_context_writer.update_session_status(session_status_server_finished);
        empty_context_writer.update_session_status(session_status_client_finished);
        empty_context_writer.get_keyvalue().set(session_client_post_handshake_auth, 1);
        tls_handshake_certificate_request empty_post_handshake_request(&empty_context_writer);
        auto empty_post_algorithms = new tls_extension_signature_algorithms(&empty_post_handshake_request);
        empty_post_algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
        empty_post_handshake_request.get_extensions().add(empty_post_algorithms);
        ret = empty_post_handshake_request.write(from_server, empty_post_handshake_message);
        _test_case.test(ret, function_name, "construct a post-handshake CertificateRequest with an empty request context");
        if (errorcode_t::success == ret) {
            _test_case.assert(1 == empty_context_writer.get_pending_certificate_request_contexts().size(), function_name,
                              "track the written post-handshake request context as pending");
            tls_session reader;
            reader.set_type(session_type_t::tls);
            reader.get_tls_protection().set_tls_version(tls1_3);
            reader.get_tls_protection().set_cipher_suite(0x1301);
            reader.get_keyvalue().set(session_client_post_handshake_auth, 1);
            reader.update_session_status(session_status_server_finished);
            reader.update_session_status(session_status_client_finished);
            size_t pos = 0;
            auto parsed = tls_handshake::read(&reader, from_server, empty_post_handshake_message.data(), empty_post_handshake_message.size(), pos);
            _test_case.assert(nullptr != parsed, function_name, "accept an empty request_context when it is unique within the connection");
            _test_case.assert(1 == reader.get_pending_certificate_request_contexts().size(), function_name,
                              "track the received post-handshake request context as pending");
            if (nullptr != parsed) {
                parsed->release();
            }
            size_t fatal_count = test_count_fatal_alerts(reader, from_server);
            _test_case.assert(0 == fatal_count, function_name, "do not require a non-empty post-handshake request_context when unique");
        }
    }

    {
        tls_session duplicate_writer;
        duplicate_writer.set_type(session_type_t::tls);
        duplicate_writer.get_tls_protection().set_tls_version(tls1_3);
        duplicate_writer.get_tls_protection().set_cipher_suite(0x1301);
        duplicate_writer.update_session_status(session_status_client_hello);
        duplicate_writer.update_session_status(session_status_server_hello);
        duplicate_writer.update_session_status(session_status_encrypted_extensions);
        tls_handshake_certificate_request first(&duplicate_writer);
        auto first_algorithms = new tls_extension_signature_algorithms(&first);
        first_algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
        first.get_extensions().add(first_algorithms);
        binary_t first_message;
        ret = first.write(from_server, first_message);
        _test_case.test(ret, function_name, "serialize the first empty CertificateRequest context");
        if (errorcode_t::success == ret) {
            tls_handshake_certificate_request duplicate(&duplicate_writer);
            auto duplicate_algorithms = new tls_extension_signature_algorithms(&duplicate);
            duplicate_algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
            duplicate.get_extensions().add(duplicate_algorithms);
            binary_t duplicate_message;
            ret = duplicate.write(from_server, duplicate_message);
            _test_case.assert(errorcode_t::invalid_parameter == ret, function_name, "refuse to serialize a duplicate CertificateRequest context");
            _test_case.assert(duplicate_message.empty(), function_name, "do not emit bytes for a duplicate CertificateRequest context");
        }
    }

    {
        tls_session duplicate_reader;
        duplicate_reader.set_type(session_type_t::tls);
        duplicate_reader.get_tls_protection().set_tls_version(tls1_3);
        duplicate_reader.get_tls_protection().set_cipher_suite(0x1301);
        duplicate_reader.update_session_status(session_status_client_hello);
        duplicate_reader.update_session_status(session_status_server_hello);
        duplicate_reader.update_session_status(session_status_encrypted_extensions);
        size_t pos = 0;
        auto first = tls_handshake::read(&duplicate_reader, from_server, request_message.data(), request_message.size(), pos);
        _test_case.assert(nullptr != first, function_name, "accept the first empty CertificateRequest context");
        if (nullptr != first) {
            first->release();
        }
        duplicate_reader.get_keyvalue().set(session_client_post_handshake_auth, 1);
        duplicate_reader.update_session_status(session_status_server_finished);
        duplicate_reader.update_session_status(session_status_client_finished);
        pos = 0;
        auto duplicate = tls_handshake::read(&duplicate_reader, from_server, empty_post_handshake_message.data(), empty_post_handshake_message.size(), pos);
        _test_case.assert(nullptr == duplicate, function_name, "reject a post-handshake CertificateRequest that reuses the main-handshake context");
        if (nullptr != duplicate) {
            duplicate->release();
        }
        size_t illegal_parameter_count = test_count_fatal_alert(duplicate_reader, from_server, tls_alertdesc_t::illegal_parameter);
        _test_case.assert(1 == illegal_parameter_count, function_name, "queue fatal illegal_parameter for a duplicate request_context");
    }

    {
        tls_session main_context_writer;
        main_context_writer.set_type(session_type_t::tls);
        main_context_writer.get_tls_protection().set_tls_version(tls1_3);
        main_context_writer.update_session_status(session_status_client_hello);
        main_context_writer.update_session_status(session_status_server_hello);
        main_context_writer.update_session_status(session_status_encrypted_extensions);
        tls_handshake_certificate_request nonempty_main_request(&main_context_writer);
        nonempty_main_request.set_request_context(binary_t{0x4d, 0x41, 0x49, 0x4e});
        auto main_algorithms = new tls_extension_signature_algorithms(&nonempty_main_request);
        main_algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
        nonempty_main_request.get_extensions().add(main_algorithms);
        binary_t rejected_main_message;
        ret = nonempty_main_request.write(from_server, rejected_main_message);
        _test_case.assert(errorcode_t::invalid_parameter == ret, function_name, "refuse to serialize a non-empty main-handshake request_context");
        _test_case.assert(rejected_main_message.empty(), function_name, "do not emit a malformed main-handshake CertificateRequest");

        binary_t nonempty_main_message = request_message;
        nonempty_main_message.insert(nonempty_main_message.begin() + 5, {0x4d, 0x41, 0x49, 0x4e});
        nonempty_main_message[4] = 4;
        uint32 main_body_size =
            (static_cast<uint32>(nonempty_main_message[1]) << 16) | (static_cast<uint32>(nonempty_main_message[2]) << 8) | static_cast<uint32>(nonempty_main_message[3]);
        main_body_size += 4;
        nonempty_main_message[1] = static_cast<byte_t>((main_body_size >> 16) & 0xff);
        nonempty_main_message[2] = static_cast<byte_t>((main_body_size >> 8) & 0xff);
        nonempty_main_message[3] = static_cast<byte_t>(main_body_size & 0xff);
        {
            tls_session reader;
            reader.set_type(session_type_t::tls);
            reader.get_tls_protection().set_tls_version(tls1_3);
            reader.update_session_status(session_status_client_hello);
            reader.update_session_status(session_status_server_hello);
            reader.update_session_status(session_status_encrypted_extensions);
            size_t pos = 0;
            auto parsed = tls_handshake::read(&reader, from_server, nonempty_main_message.data(), nonempty_main_message.size(), pos);
            _test_case.assert(nullptr == parsed, function_name, "reject a non-empty request_context in main-handshake CertificateRequest");
            if (nullptr != parsed) {
                parsed->release();
            }
            size_t decode_error_count = test_count_fatal_alert(reader, from_server, tls_alertdesc_t::decode_error);
            _test_case.assert(1 == decode_error_count, function_name, "queue fatal decode_error for a non-empty main-handshake request_context");
        }
    }
}

static void test_tls13_post_handshake_certificate_request_offer_lifecycle(const char* function_name) {
    // Scenario under test: ClientHello post_handshake_auth offer lifecycle.
    // Action: serialize ClientHello messages with and without the extension.
    // Expected: record the current offer and clear stale offer state when omitted.

    return_t ret = errorcode_t::success;
    {
        tls_session client;
        client.set_type(session_type_t::tls);
        client.get_tls_protection().set_tls_version(tls1_3);

        tls_handshake_client_hello offered(&client);
        offered.add_ciphersuite(0x1301);
        auto offered_versions = new tls_extension_client_supported_versions(&offered);
        offered_versions->add(tls1_3);
        offered.get_extensions().add(offered_versions);
        offered.get_extensions().add(new tls_extension_unknown(tls_extension_type_t::post_handshake_auth, &offered));
        binary_t offered_client_hello;
        ret = offered.write(from_client, offered_client_hello);
        _test_case.test(ret, function_name, "serialize ClientHello with post_handshake_auth");
        if (errorcode_t::success != ret) {
            return;
        }
        _test_case.assert(1 == client.get_keyvalue().get(session_client_post_handshake_auth), function_name, "remember the extension actually offered by the client");

        tls_session server;
        server.set_type(session_type_t::tls);
        size_t server_pos = 0;
        auto server_parsed = tls_handshake::read(&server, from_client, offered_client_hello.data(), offered_client_hello.size(), server_pos);
        _test_case.assert(nullptr != server_parsed, function_name, "parse ClientHello with post_handshake_auth on the server side");
        if (nullptr == server_parsed) {
            return;
        }
        server_parsed->release();
        _test_case.assert(1 == server.get_keyvalue().get(session_client_post_handshake_auth), function_name,
                          "server records the client's actual post_handshake_auth offer");

        tls_handshake_client_hello not_offered(&client);
        not_offered.add_ciphersuite(0x1301);
        auto plain_versions = new tls_extension_client_supported_versions(&not_offered);
        plain_versions->add(tls1_3);
        not_offered.get_extensions().add(plain_versions);
        binary_t plain_client_hello;
        ret = not_offered.write(from_client, plain_client_hello);
        _test_case.test(ret, function_name, "serialize a subsequent ClientHello without post_handshake_auth");
        if (errorcode_t::success != ret) {
            return;
        }
        _test_case.assert(0 == client.get_keyvalue().get(session_client_post_handshake_auth), function_name,
                          "clear a previous offer when the new ClientHello omits the extension");

        tls_session server_without_offer;
        server_without_offer.set_type(session_type_t::tls);
        size_t plain_server_pos = 0;
        auto plain_server_parsed = tls_handshake::read(&server_without_offer, from_client, plain_client_hello.data(), plain_client_hello.size(), plain_server_pos);
        _test_case.assert(nullptr != plain_server_parsed, function_name, "parse ClientHello without post_handshake_auth on the server side");
        if (nullptr == plain_server_parsed) {
            return;
        }
        plain_server_parsed->release();
        _test_case.assert(0 == server_without_offer.get_keyvalue().get(session_client_post_handshake_auth), function_name,
                          "server records the absence of the client's post_handshake_auth offer");
    }
}

static void test_tls13_post_handshake_certificate_request_malformed_offer(const char* function_name) {
    // Scenario under test: malformed post_handshake_auth extension body.
    // Action: corrupt the empty marker extension into a non-empty body.
    // Expected: reject it with decode_error and do not record a valid offer.

    return_t ret = errorcode_t::success;
    // The extension is an empty marker. A non-empty body must not be treated as a valid offer.
    {
        tls_session client;
        client.set_type(session_type_t::tls);
        client.get_tls_protection().set_tls_version(tls1_3);
        tls_handshake_client_hello offered(&client);
        offered.add_ciphersuite(0x1301);
        auto versions = new tls_extension_client_supported_versions(&offered);
        versions->add(tls1_3);
        offered.get_extensions().add(versions);
        offered.get_extensions().add(new tls_extension_unknown(tls_extension_type_t::post_handshake_auth, &offered));
        binary_t malformed_client_hello;
        ret = offered.write(from_client, malformed_client_hello);
        _test_case.test(ret, function_name, "construct a valid ClientHello before corrupting the PHA extension length");
        if (errorcode_t::success != ret) {
            return;
        }

        size_t extension_length_pos = 4 + 2 + 32;
        uint8 session_id_length = malformed_client_hello[extension_length_pos];
        extension_length_pos += 1 + session_id_length;
        uint16 cipher_suites_length = t_binary_to_integer<uint16>(&malformed_client_hello[extension_length_pos], sizeof(uint16));
        extension_length_pos += sizeof(uint16) + cipher_suites_length;
        uint8 compression_methods_length = malformed_client_hello[extension_length_pos];
        extension_length_pos += 1 + compression_methods_length;
        size_t extension_data_pos = extension_length_pos + sizeof(uint16);

        size_t post_handshake_auth_pos = malformed_client_hello.size();
        for (size_t i = extension_data_pos; i + 4 <= malformed_client_hello.size(); ++i) {
            if ((0x00 == malformed_client_hello[i]) && (0x31 == malformed_client_hello[i + 1]) && (0x00 == malformed_client_hello[i + 2]) &&
                (0x00 == malformed_client_hello[i + 3])) {
                post_handshake_auth_pos = i;
                break;
            }
        }
        _test_case.assert(malformed_client_hello.size() != post_handshake_auth_pos, function_name, "locate the empty post_handshake_auth extension");
        if (malformed_client_hello.size() == post_handshake_auth_pos) {
            return;
        }

        malformed_client_hello.insert(malformed_client_hello.begin() + post_handshake_auth_pos + 4, 0x00);
        // The inserted byte belongs to post_handshake_auth itself. Update the
        // extension's own length, not only the enclosing ClientHello length.
        malformed_client_hello[post_handshake_auth_pos + 2] = 0x00;
        malformed_client_hello[post_handshake_auth_pos + 3] = 0x01;
        uint16 extension_length = t_binary_to_integer<uint16>(&malformed_client_hello[extension_length_pos], sizeof(uint16)) + 1;
        malformed_client_hello[extension_length_pos] = (byte_t)(extension_length >> 8);
        malformed_client_hello[extension_length_pos + 1] = (byte_t)extension_length;
        uint32 handshake_length = ((uint32)malformed_client_hello[1] << 16) | ((uint32)malformed_client_hello[2] << 8) | malformed_client_hello[3];
        ++handshake_length;
        malformed_client_hello[1] = (byte_t)(handshake_length >> 16);
        malformed_client_hello[2] = (byte_t)(handshake_length >> 8);
        malformed_client_hello[3] = (byte_t)handshake_length;

        tls_session server;
        server.set_type(session_type_t::tls);
        size_t server_pos = 0;
        auto parsed = tls_handshake::read(&server, from_client, malformed_client_hello.data(), malformed_client_hello.size(), server_pos);
        _test_case.assert(nullptr == parsed, function_name, "reject a non-empty post_handshake_auth extension");
        if (nullptr != parsed) {
            parsed->release();
        }
        size_t decode_error_count = test_count_fatal_alert(server, from_client, tls_alertdesc_t::decode_error);
        _test_case.assert(1 == decode_error_count, function_name, "queue fatal decode_error for a non-empty post_handshake_auth extension");
        _test_case.assert(0 == server.get_keyvalue().get(session_client_post_handshake_auth), function_name,
                          "do not record a malformed post_handshake_auth extension as an offer");
    }
}

static void test_tls13_post_handshake_certificate_request_direction_and_hrr(const char* function_name) {
    // Scenario under test: post_handshake_auth extension direction policy.
    // Action: attempt to send the extension in server EncryptedExtensions.
    // Expected: reject server-originated post_handshake_auth.

    return_t ret = errorcode_t::success;
    // post_handshake_auth is permitted only in a client-originated ClientHello.
    {
        tls_session server;
        server.set_type(session_type_t::tls);
        tls_handshake_encrypted_extensions encrypted_extensions(&server);
        encrypted_extensions.get_extensions().add(new tls_extension_unknown(tls_extension_type_t::post_handshake_auth, &encrypted_extensions));
        binary_t wire;
        ret = encrypted_extensions.write(from_server, wire);
        _test_case.assert(errorcode_t::invalid_parameter == ret, function_name, "do not serialize post_handshake_auth from a server EncryptedExtensions");

        binary_t server_extension{0x00, 0x31, 0x00, 0x00};
        size_t pos = 0;
        auto parsed = tls_extension::read(&encrypted_extensions, from_server, server_extension.data(), server_extension.size(), pos);
        _test_case.assert(nullptr == parsed, function_name, "reject server-sent post_handshake_auth in EncryptedExtensions");
        size_t illegal_parameter_count = test_count_fatal_alert(server, from_server, tls_alertdesc_t::illegal_parameter);
        _test_case.assert(1 == illegal_parameter_count, function_name, "queue fatal illegal_parameter for server-sent post_handshake_auth");
    }
}

static void test_tls13_post_handshake_certificate_request_hrr_consistency(const char* function_name) {
    // Scenario under test: post_handshake_auth consistency across HelloRetryRequest.
    // Action: compare ClientHello2 offer with ClientHello1 offer.
    // Expected: reject changed offers and accept an unchanged offer.

    // ClientHello2 must preserve the post_handshake_auth offer from ClientHello1.
    test_tls13_client_hello2_pha_offer_consistency(function_name, true, false, false, "write initial ClientHello with post_handshake_auth before HRR",
                                                   "reject ClientHello2 that removes the original post_handshake_auth offer",
                                                   "reject inconsistent ClientHello2 with one fatal illegal_parameter",
                                                   "retain the original PHA offer after rejecting inconsistent ClientHello2");
    test_tls13_client_hello2_pha_offer_consistency(function_name, false, true, false, "write initial ClientHello without post_handshake_auth before HRR",
                                                   "reject ClientHello2 that adds a new post_handshake_auth offer",
                                                   "reject inconsistent ClientHello2 with one fatal illegal_parameter",
                                                   "do not promote a CH2-only PHA extension into an initial offer");
    test_tls13_client_hello2_pha_offer_consistency(function_name, true, true, true, "write initial ClientHello with post_handshake_auth for valid HRR retry",
                                                   "accept ClientHello2 that preserves post_handshake_auth", "",
                                                   "preserve the original PHA offer across a valid HRR retry");
}

static void test_tls13_post_handshake_certificate_request_composer() {
    // Objective: compose a protected server PHA CertificateRequest and a client empty-Certificate/Finished decline.
    // Inputs/preconditions: completed one-RTT certificate-authenticated TLS 1.3 peers; the client offered
    // post_handshake_auth, and the request uses a caller-supplied request_context.
    // Execution: deliver and parse the request, compose the client decline, then authenticate it at the server.
    // Expected: request-scoped signature policy is retained and the matched request retires on both peers.
    // Exclusions: non-empty client certificate response, socket orchestration, resumed-PSK PHA, and external-PSK policy.
    _test_case.begin("TLS 1.3 post-handshake CertificateRequest composer");

    tls_session writer;
    tls_session reader;
    writer.set_type(session_type_t::tls);
    reader.set_type(session_type_t::tls);
    test_configure_tls13_inner_plaintext_session(writer, true, true);
    test_configure_tls13_inner_plaintext_session(reader, true, true);
    writer.get_keyvalue().set(session_client_post_handshake_auth, 1);
    reader.get_keyvalue().set(session_client_post_handshake_auth, 1);

    const binary_t request_context{0x70, 0x68, 0x61, 0x01};
    binary_t wire;
    auto composer = writer.get_tls_composer();
    return_t ret = composer->request_post_handshake_auth(
        request_context,
        [](tls_handshake_certificate_request* request) -> return_t {
            auto algorithms = new tls_extension_signature_algorithms(request);
            algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
            request->get_extensions().add(algorithms);
            return errorcode_t::success;
        },
        [&](tls_session*, binary_t& output) -> return_t {
            wire = output;
            return errorcode_t::success;
        });
    _test_case.test(ret, __FUNCTION__, "compose and deliver a protected PHA CertificateRequest");
    if (errorcode_t::success != ret) {
        return;
    }

    _test_case.assert(false == wire.empty() && (tls_content_type_t::application_data == static_cast<tls_content_type_t>(wire[0])), __FUNCTION__,
                      "encapsulate the post-handshake request in a protected TLS 1.3 application_data record");
    _test_case.assert(1 == writer.get_recordno(from_server), __FUNCTION__, "consume one server application record number");
    _test_case.assert(1 == writer.get_pending_certificate_request_contexts().size(), __FUNCTION__, "register one pending request context at the server");
    _test_case.assert(writer.has_pending_certificate_request_context(request_context), __FUNCTION__, "retain the exact request context at the server");

    tls_records incoming;
    ret = incoming.read(&reader, from_server, wire);
    _test_case.test(ret, __FUNCTION__, "authenticate and parse the composed CertificateRequest at the client");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == incoming.size(), __FUNCTION__, "emit exactly one protected TLS record");
    _test_case.assert(1 == reader.get_recordno(from_server), __FUNCTION__, "consume one client read record number");
    _test_case.assert(1 == reader.get_pending_certificate_request_contexts().size(), __FUNCTION__, "register one pending request context at the client");
    _test_case.assert(reader.has_pending_certificate_request_context(request_context), __FUNCTION__, "preserve the exact echoed request context");
    std::vector<tls_sigscheme_t> actual_algorithms;
    const bool has_request_policy = reader.get_certificate_request_signature_algorithms(request_context, actual_algorithms);
    _test_case.assert(has_request_policy && (actual_algorithms == std::vector<tls_sigscheme_t>{tls_sigscheme_t::rsa_pss_rsae_sha256}), __FUNCTION__,
                      "retain the request-scoped signature policy after parsing");

    // The empty-Certificate decline is a complete PHA response: Certificate
    // followed by Finished under the client application traffic secret.
    writer.update_session_status(session_status_server_cert_verified);
    reader.update_session_status(session_status_server_cert_verified);
    writer.update_session_status(session_status_client_hello);
    writer.update_session_status(session_status_encrypted_extensions);
    reader.update_session_status(session_status_client_hello);
    reader.update_session_status(session_status_encrypted_extensions);
    const binary_t client_application_traffic_secret(32, 0x5a);
    writer.get_tls_protection().get_secrets().assign(tls_secret_t::c_ap_traffic, client_application_traffic_secret);
    reader.get_tls_protection().get_secrets().assign(tls_secret_t::c_ap_traffic, client_application_traffic_secret);

    binary_t response_wire;
    ret = reader.get_tls_composer()->decline_post_handshake_auth(request_context, [&](tls_session*, binary_t& output) -> return_t {
        response_wire = output;
        return errorcode_t::success;
    });
    _test_case.test(ret, __FUNCTION__, "compose the client empty-Certificate and Finished PHA decline");
    if (errorcode_t::success == ret) {
        _test_case.assert(false == response_wire.empty() && (tls_content_type_t::application_data == static_cast<tls_content_type_t>(response_wire[0])), __FUNCTION__,
                          "protect the complete PHA decline in an application_data record");
        _test_case.assert(1 == reader.get_recordno(from_client), __FUNCTION__, "consume one client application record number");
        _test_case.assert(false == reader.is_pha_certificate_response_active(), __FUNCTION__, "retire the client PHA response after Finished");
        _test_case.assert(reader.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "retire the matched client request context");

        tls_records response_records;
        ret = response_records.read(&writer, from_client, response_wire);
        _test_case.test(ret, __FUNCTION__, "authenticate the empty-Certificate and Finished response at the server");
        if (errorcode_t::success == ret) {
            _test_case.assert(1 == response_records.size(), __FUNCTION__, "send Certificate and Finished in one protected record");
            _test_case.assert(1 == writer.get_recordno(from_client), __FUNCTION__, "consume one server read record number");
            _test_case.assert(false == writer.is_pha_certificate_response_active(), __FUNCTION__, "retire the server PHA response after Finished");
            _test_case.assert(writer.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "retire the matched server request context");
            _test_case.assert(0 == test_count_fatal_alerts(writer, from_client), __FUNCTION__, "accept a valid empty-Certificate PHA decline without a fatal alert");
        }
    }

    binary_t duplicate_response_wire;
    return_t duplicate_ret = reader.get_tls_composer()->decline_post_handshake_auth(request_context, [&](tls_session*, binary_t& output) -> return_t {
        duplicate_response_wire = output;
        return errorcode_t::success;
    });
    _test_case.assert(errorcode_t::bad_request == duplicate_ret, __FUNCTION__, "reject a second response after the request context has been retired");
    _test_case.assert(duplicate_response_wire.empty(), __FUNCTION__, "emit no bytes for a retired request context");
    _test_case.assert(false == reader.is_terminal(), __FUNCTION__, "keep the session nonterminal when refusing an unstarted duplicate response");

    {
        tls_session no_offer;
        no_offer.set_type(session_type_t::tls);
        test_configure_tls13_inner_plaintext_session(no_offer, true, true);
        binary_t rejected_wire;
        ret = no_offer.get_tls_composer()->request_post_handshake_auth(
            request_context,
            [](tls_handshake_certificate_request* request) -> return_t {
                auto algorithms = new tls_extension_signature_algorithms(request);
                algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                request->get_extensions().add(algorithms);
                return errorcode_t::success;
            },
            [&](tls_session*, binary_t& output) -> return_t {
                rejected_wire = output;
                return errorcode_t::success;
            });
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "refuse PHA composition when the client did not offer post_handshake_auth");
        _test_case.assert(rejected_wire.empty(), __FUNCTION__, "emit no bytes when the client did not offer PHA");
    }

    {
        tls_session incomplete;
        incomplete.set_type(session_type_t::tls);
        test_configure_tls13_inner_plaintext_session(incomplete, true, false);
        incomplete.get_keyvalue().set(session_client_post_handshake_auth, 1);
        binary_t rejected_wire;
        ret = incomplete.get_tls_composer()->request_post_handshake_auth(
            request_context,
            [](tls_handshake_certificate_request* request) -> return_t {
                auto algorithms = new tls_extension_signature_algorithms(request);
                algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                request->get_extensions().add(algorithms);
                return errorcode_t::success;
            },
            [&](tls_session*, binary_t& output) -> return_t {
                rejected_wire = output;
                return errorcode_t::success;
            });
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "refuse PHA composition before both Finished messages");
        _test_case.assert(rejected_wire.empty(), __FUNCTION__, "emit no bytes before the initial handshake is complete");
    }
}

static void test_tls13_post_handshake_certificate_request_gate() {
    // Scenario under test: TLS 1.3 post-handshake CertificateRequest offer gate.
    // Action: construct a valid main-handshake TLS 1.3 CertificateRequest.
    // Expected: refuse a post-handshake CertificateRequest when the client did not offer PHA.
    _test_case.begin("TLS 1.3 post-handshake CertificateRequest offer gate");

    tls_session request_writer;
    request_writer.set_type(session_type_t::tls);
    request_writer.get_tls_protection().set_tls_version(tls1_3);
    request_writer.get_tls_protection().set_cipher_suite(0x1301);
    request_writer.update_session_status(session_status_client_hello);
    request_writer.update_session_status(session_status_server_hello);
    request_writer.update_session_status(session_status_encrypted_extensions);
    tls_handshake_certificate_request request(&request_writer);
    auto algorithms = new tls_extension_signature_algorithms(&request);
    algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
    request.get_extensions().add(algorithms);

    binary_t request_message;
    return_t ret = request.write(from_server, request_message);
    _test_case.test(ret, __FUNCTION__, "construct a valid main-handshake TLS 1.3 CertificateRequest");
    if (errorcode_t::success != ret) {
        return;
    }

    test_tls13_certificate_request_must_follow_encrypted_extensions(__FUNCTION__, request_message);
    test_tls13_post_handshake_certificate_request_context_rules(__FUNCTION__, request_message);
    test_tls13_post_handshake_certificate_request_offer_lifecycle(__FUNCTION__);
    test_tls13_post_handshake_certificate_request_malformed_offer(__FUNCTION__);
    test_tls13_post_handshake_certificate_request_direction_and_hrr(__FUNCTION__);
    test_tls13_post_handshake_certificate_request_hrr_consistency(__FUNCTION__);
}

static void test_tls13_certificate_request_rejects_after_server_certificate() {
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

static void test_tls13_session_reset_retires_pha_context_state() {
    // Scenario under test: reset a TLS session after a PHA request has become active.
    // Action: reset handshake status after registering a request and its signature policy.
    // Expected: all connection-scoped PHA request and response state is retired together.

    _test_case.begin("TLS 1.3 session reset retires PHA context state");

    tls_session session;
    const binary_t request_context{0x52, 0x53, 0x54};
    const std::vector<tls_sigscheme_t> algorithms{tls_sigscheme_t::rsa_pss_rsae_sha256};

    _test_case.assert(session.register_certificate_request_context(request_context, true), __FUNCTION__, "register a pending PHA request context");
    _test_case.assert(session.set_certificate_request_signature_algorithms(request_context, algorithms), __FUNCTION__, "associate the PHA request's signature policy");
    session.set_pha_certificate_response(request_context, true);
    session.mark_pha_certificate_response_certificate();
    session.mark_pha_certificate_response_certificate_verified();

    _test_case.assert(session.is_pha_certificate_response_active(), __FUNCTION__, "activate the authenticated PHA response state before reset");
    _test_case.assert(session.pha_certificate_response_certificate_verified(), __FUNCTION__, "record CertificateVerify completion before reset");

    session.reset_session_status();

    _test_case.assert(session.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "retire all pending PHA request contexts on session reset");
    _test_case.assert(false == session.is_pha_certificate_response_active(), __FUNCTION__, "clear the active PHA response on session reset");
    _test_case.assert(false == session.pha_certificate_response_has_certificate(), __FUNCTION__, "clear the response certificate marker on session reset");
    _test_case.assert(false == session.pha_certificate_response_certificate_verified(), __FUNCTION__, "clear the response verification marker on session reset");

    std::vector<tls_sigscheme_t> retained_algorithms;
    _test_case.assert(false == session.get_certificate_request_signature_algorithms(request_context, retained_algorithms), __FUNCTION__,
                      "retire the request-specific signature policy on session reset");
    _test_case.assert(session.register_certificate_request_context(request_context, true), __FUNCTION__,
                      "allow the same request_context on a fresh handshake after session reset");
}

static void test_tls13_pending_certificate_request_context_lifecycle() {
    // Scenario under test: pending post-handshake CertificateRequest context tracking.
    // Action: register multiple contexts and complete them in a different order.
    // Expected: pending state is independent from connection-wide context uniqueness.
    _test_case.begin("TLS 1.3 pending CertificateRequest context lifecycle");

    tls_session session;
    binary_t first_context{0x01, 0x02};
    binary_t second_context{0x03, 0x04};

    _test_case.assert(session.register_certificate_request_context(binary_t(), false), __FUNCTION__,
                      "register the empty main-handshake context without making it a PHA response");
    _test_case.assert(session.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "do not expose a main-handshake CertificateRequest as pending PHA work");

    _test_case.assert(session.register_certificate_request_context(first_context, true), __FUNCTION__, "register the first PHA request as pending");
    _test_case.assert(session.register_certificate_request_context(second_context, true), __FUNCTION__, "register a second outstanding PHA request");
    _test_case.assert(false == session.register_certificate_request_context(first_context, true), __FUNCTION__,
                      "reject a duplicate request context across the connection");

    auto pending = session.get_pending_certificate_request_contexts();
    _test_case.assert(2 == pending.size(), __FUNCTION__, "retain both outstanding PHA request contexts");
    if (2 == pending.size()) {
        _test_case.assert(first_context == pending[0], __FUNCTION__, "preserve the first pending request context");
        _test_case.assert(second_context == pending[1], __FUNCTION__, "preserve the second pending request context");
    }
    _test_case.assert(session.has_pending_certificate_request_context(first_context), __FUNCTION__, "find the first pending context");
    _test_case.assert(session.has_pending_certificate_request_context(second_context), __FUNCTION__, "find the second pending context");

    _test_case.assert(session.complete_pending_certificate_request_context(second_context), __FUNCTION__, "complete the second request before the first");
    _test_case.assert(false == session.has_pending_certificate_request_context(second_context), __FUNCTION__, "remove a completed context from pending state");
    _test_case.assert(false == session.complete_pending_certificate_request_context(second_context), __FUNCTION__,
                      "reject a replayed completion for an already completed context");
    _test_case.assert(false == session.register_certificate_request_context(second_context, true), __FUNCTION__,
                      "retain connection-wide uniqueness after a response completes");

    pending = session.get_pending_certificate_request_contexts();
    _test_case.assert(1 == pending.size(), __FUNCTION__, "retain only the first outstanding context");
    if (1 == pending.size()) {
        _test_case.assert(first_context == pending[0], __FUNCTION__, "keep the uncompleted request pending");
    }

    _test_case.assert(session.complete_pending_certificate_request_context(first_context), __FUNCTION__, "complete the remaining request");
    _test_case.assert(session.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "clear all pending PHA requests after completion");

    session.reset_certificate_request_contexts();
    _test_case.assert(session.register_certificate_request_context(first_context, true), __FUNCTION__, "reset connection context history for a fresh handshake");
    _test_case.assert(1 == session.get_pending_certificate_request_contexts().size(), __FUNCTION__, "reset clears both used and pending context collections");
}

bool test_install_tls13_client_identity(tls_session& session) {
    EVP_PKEY_CTX* keygen = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    EVP_PKEY* pkey = nullptr;
    bool key_generated =
        (nullptr != keygen) && (1 == EVP_PKEY_keygen_init(keygen)) && (1 == EVP_PKEY_CTX_set_rsa_keygen_bits(keygen, 2048)) && (1 == EVP_PKEY_keygen(keygen, &pkey));
    if (nullptr != keygen) {
        EVP_PKEY_CTX_free(keygen);
    }
    if (false == key_generated) {
        if (nullptr != pkey) {
            EVP_PKEY_free(pkey);
        }
        return false;
    }

    X509* certificate = X509_new();
    bool certificate_created = (nullptr != certificate) && (1 == X509_set_version(certificate, 2)) && (1 == ASN1_INTEGER_set(X509_get_serialNumber(certificate), 1)) &&
                               (nullptr != X509_gmtime_adj(X509_get_notBefore(certificate), 0)) && (nullptr != X509_gmtime_adj(X509_get_notAfter(certificate), 3600)) &&
                               (1 == X509_set_pubkey(certificate, pkey));
    X509_NAME* subject = certificate_created ? X509_NAME_new() : nullptr;
    certificate_created = certificate_created && (nullptr != subject) &&
                          (1 == X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("PHA Client"), -1, -1, 0)) &&
                          (1 == X509_set_subject_name(certificate, subject)) && (1 == X509_set_issuer_name(certificate, subject)) &&
                          (1 < X509_sign(certificate, pkey, EVP_sha256()));
    if (nullptr != subject) {
        X509_NAME_free(subject);
    }
    if (false == certificate_created) {
        if (nullptr != certificate) {
            X509_free(certificate);
        }
        EVP_PKEY_free(pkey);
        return false;
    }

    auto& keys = session.get_tls_protection().get_key();
    hotplace::crypto::crypto_key_object private_key(pkey, hotplace::crypto::keydesc(KID_TLS_CLIENT_CERTIFICATE_PRIVATE));
    hotplace::crypto::crypto_key_object public_certificate(pkey, certificate, hotplace::crypto::keydesc(KID_TLS_CLIENT_CERTIFICATE_PUBLIC));
    EVP_PKEY_free(pkey);
    X509_free(certificate);

    return_t ret = keys.add(std::move(private_key), true);
    if (errorcode_t::success != ret) {
        return false;
    }

    ret = keys.add(std::move(public_certificate), true);
    return errorcode_t::success == ret;
}

static void test_tls13_post_handshake_certificate_authentication_composer() {
    // Objective: compose and authenticate a complete non-empty client PHA response.
    // Inputs: a pending request with a request-scoped RSA-PSS scheme and a configured client identity.
    // Expected: Certificate echoes request_context, CertificateVerify uses the request policy,
    // and Finished authenticates with the client application traffic secret.
    _test_case.begin("TLS 1.3 post-handshake client Certificate/CertificateVerify/Finished composer");

    tls_session server;
    tls_session client;
    server.set_type(session_type_t::tls);
    client.set_type(session_type_t::tls);
    test_configure_tls13_inner_plaintext_session(server, true, true);
    test_configure_tls13_inner_plaintext_session(client, true, true);
    server.get_keyvalue().set(session_client_post_handshake_auth, 1);
    client.get_keyvalue().set(session_client_post_handshake_auth, 1);

    const binary_t request_context{0x70, 0x68, 0x61, 0x02};
    binary_t request_wire;
    return_t ret = server.get_tls_composer()->request_post_handshake_auth(
        request_context,
        [](tls_handshake_certificate_request* request) -> return_t {
            auto algorithms = new tls_extension_signature_algorithms(request);
            algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
            request->get_extensions().add(algorithms);
            return errorcode_t::success;
        },
        [&](tls_session*, binary_t& output) -> return_t {
            request_wire = output;
            return errorcode_t::success;
        });
    _test_case.test(ret, __FUNCTION__, "compose the protected PHA CertificateRequest");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records request_records;
    ret = request_records.read(&client, from_server, request_wire);
    _test_case.test(ret, __FUNCTION__, "receive the PHA CertificateRequest at the client");
    if (errorcode_t::success != ret) {
        return;
    }

    const bool identity_ready = test_install_tls13_client_identity(client);
    _test_case.assert(identity_ready, __FUNCTION__, "install a matching client certificate and private key");
    if (false == identity_ready) {
        return;
    }

    server.update_session_status(session_status_server_cert_verified);
    client.update_session_status(session_status_server_cert_verified);
    server.update_session_status(session_status_client_hello);
    server.update_session_status(session_status_encrypted_extensions);
    client.update_session_status(session_status_client_hello);
    client.update_session_status(session_status_encrypted_extensions);

    const binary_t client_application_traffic_secret(32, 0x5a);
    server.get_tls_protection().get_secrets().assign(tls_secret_t::c_ap_traffic, client_application_traffic_secret);
    client.get_tls_protection().get_secrets().assign(tls_secret_t::c_ap_traffic, client_application_traffic_secret);

    binary_t response_wire;
    ret = client.get_tls_composer()->authenticate_post_handshake_auth(request_context, [&](tls_session*, binary_t& output) -> return_t {
        response_wire = output;
        return errorcode_t::success;
    });
    _test_case.test(ret, __FUNCTION__, "compose the non-empty Certificate, CertificateVerify, and Finished response");
    if (errorcode_t::success != ret) {
        return;
    }

    _test_case.assert(false == response_wire.empty() && (tls_content_type_t::application_data == static_cast<tls_content_type_t>(response_wire[0])), __FUNCTION__,
                      "protect the complete authenticated PHA response as application_data");
    _test_case.assert(1 == client.get_recordno(from_client), __FUNCTION__, "consume one client application record number");
    _test_case.assert(false == client.is_pha_certificate_response_active(), __FUNCTION__, "retire the client's active PHA response");
    _test_case.assert(client.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "retire the matching client request context");
    _test_case.assert(0 != (client.get_session_status() & session_status_client_cert_verified), __FUNCTION__, "complete client CertificateVerify before Finished");

    tls_records response_records;
    ret = response_records.read(&server, from_client, response_wire);
    _test_case.test(ret, __FUNCTION__, "authenticate the complete PHA response at the server");
    if (errorcode_t::success == ret) {
        _test_case.assert(1 == response_records.size(), __FUNCTION__, "compose Certificate, CertificateVerify, and Finished in one protected record");
        _test_case.assert(1 == server.get_recordno(from_client), __FUNCTION__, "consume one server read application record number");
        _test_case.assert(false == server.is_pha_certificate_response_active(), __FUNCTION__, "retire the server's active PHA response");
        _test_case.assert(server.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "retire the matching server request context");
        _test_case.assert(0 != (server.get_session_status() & session_status_client_cert_verified), __FUNCTION__, "verify the client's CertificateVerify");
        _test_case.assert(0 == test_count_fatal_alerts(server, from_client), __FUNCTION__, "accept the authenticated PHA response without a fatal alert");
    }

    // RFC 8446 4.3.2 permits an empty PHA request_context; it must only be unique
    // within the connection. Exercise the authenticated response, not just parsing.
    if (errorcode_t::success == ret) {
        const binary_t empty_request_context;
        binary_t empty_request_wire;
        ret = server.get_tls_composer()->request_post_handshake_auth(
            empty_request_context,
            [](tls_handshake_certificate_request* request) -> return_t {
                auto algorithms = new tls_extension_signature_algorithms(request);
                algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                request->get_extensions().add(algorithms);
                return errorcode_t::success;
            },
            [&](tls_session*, binary_t& output) -> return_t {
                empty_request_wire = output;
                return errorcode_t::success;
            });
        _test_case.test(ret, __FUNCTION__, "compose a PHA CertificateRequest with a unique empty request_context");

        if (errorcode_t::success == ret) {
            tls_records empty_request_records;
            ret = empty_request_records.read(&client, from_server, empty_request_wire);
            _test_case.test(ret, __FUNCTION__, "receive the PHA request with an empty request_context");
            _test_case.assert(client.has_pending_certificate_request_context(empty_request_context), __FUNCTION__,
                              "retain the unique empty request_context at the client");
        }

        if (errorcode_t::success == ret) {
            binary_t empty_response_wire;
            ret = client.get_tls_composer()->authenticate_post_handshake_auth(empty_request_context, [&](tls_session*, binary_t& output) -> return_t {
                empty_response_wire = output;
                return errorcode_t::success;
            });
            _test_case.test(ret, __FUNCTION__, "compose authenticated PHA response using an empty request_context");

            if (errorcode_t::success == ret) {
                tls_records empty_response_records;
                ret = empty_response_records.read(&server, from_client, empty_response_wire);
                _test_case.test(ret, __FUNCTION__, "authenticate the empty-context PHA response at the server");
                if (errorcode_t::success == ret) {
                    _test_case.assert(1 == empty_response_records.size(), __FUNCTION__, "protect the empty-context response in one application record");
                    _test_case.assert(client.get_pending_certificate_request_contexts().empty(), __FUNCTION__,
                                      "retire the client's empty request_context after Finished");
                    _test_case.assert(server.get_pending_certificate_request_contexts().empty(), __FUNCTION__,
                                      "retire the server's empty request_context after Finished");
                    _test_case.assert(false == client.is_pha_certificate_response_active(), __FUNCTION__,
                                      "complete the client's empty-context authenticated PHA response");
                    _test_case.assert(false == server.is_pha_certificate_response_active(), __FUNCTION__,
                                      "complete the server's empty-context authenticated PHA response");
                    _test_case.assert(0 == test_count_fatal_alerts(server, from_client), __FUNCTION__,
                                      "accept the empty-context authenticated PHA response without a fatal alert");
                }
            }
        }
    }

    // The decline path must accept the same unique empty request_context.
    {
        tls_session decline_server;
        tls_session decline_client;
        decline_server.set_type(session_type_t::tls);
        decline_client.set_type(session_type_t::tls);
        test_configure_tls13_inner_plaintext_session(decline_server, true, true);
        test_configure_tls13_inner_plaintext_session(decline_client, true, true);
        for (auto session : {&decline_server, &decline_client}) {
            session->update_session_status(session_status_client_hello);
            session->update_session_status(session_status_encrypted_extensions);
        }
        decline_server.get_keyvalue().set(session_client_post_handshake_auth, 1);
        decline_client.get_keyvalue().set(session_client_post_handshake_auth, 1);
        decline_server.update_session_status(session_status_server_cert_verified);
        decline_client.update_session_status(session_status_server_cert_verified);

        const binary_t empty_decline_context;
        binary_t decline_request_wire;
        ret = decline_server.get_tls_composer()->request_post_handshake_auth(
            empty_decline_context,
            [](tls_handshake_certificate_request* request) -> return_t {
                auto algorithms = new tls_extension_signature_algorithms(request);
                algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                request->get_extensions().add(algorithms);
                return errorcode_t::success;
            },
            [&](tls_session*, binary_t& output) -> return_t {
                decline_request_wire = output;
                return errorcode_t::success;
            });
        _test_case.test(ret, __FUNCTION__, "compose a PHA decline request with an empty request_context");

        if (errorcode_t::success == ret) {
            tls_records decline_request_records;
            ret = decline_request_records.read(&decline_client, from_server, decline_request_wire);
            _test_case.test(ret, __FUNCTION__, "receive the empty-context PHA decline request");
        }

        if (errorcode_t::success == ret) {
            const binary_t client_application_traffic_secret(32, 0x6b);
            decline_server.get_tls_protection().get_secrets().assign(tls_secret_t::c_ap_traffic, client_application_traffic_secret);
            decline_client.get_tls_protection().get_secrets().assign(tls_secret_t::c_ap_traffic, client_application_traffic_secret);

            binary_t decline_response_wire;
            ret = decline_client.get_tls_composer()->decline_post_handshake_auth(empty_decline_context, [&](tls_session*, binary_t& output) -> return_t {
                decline_response_wire = output;
                return errorcode_t::success;
            });
            _test_case.test(ret, __FUNCTION__, "compose empty Certificate and Finished using an empty request_context");

            if (errorcode_t::success == ret) {
                tls_records decline_response_records;
                ret = decline_response_records.read(&decline_server, from_client, decline_response_wire);
                _test_case.test(ret, __FUNCTION__, "authenticate the empty-context PHA decline response");
                if (errorcode_t::success == ret) {
                    _test_case.assert(1 == decline_response_records.size(), __FUNCTION__, "protect the empty-context decline response in one application record");
                    _test_case.assert(decline_client.get_pending_certificate_request_contexts().empty(), __FUNCTION__,
                                      "retire the client's empty decline request_context after Finished");
                    _test_case.assert(decline_server.get_pending_certificate_request_contexts().empty(), __FUNCTION__,
                                      "retire the server's empty decline request_context after Finished");
                    _test_case.assert(false == decline_client.is_pha_certificate_response_active(), __FUNCTION__, "complete the client's empty-context decline response");
                    _test_case.assert(false == decline_server.is_pha_certificate_response_active(), __FUNCTION__, "complete the server's empty-context decline response");
                    _test_case.assert(0 == (decline_server.get_session_status() & session_status_client_cert_verified), __FUNCTION__,
                                      "do not mark client authentication verified after an empty-context decline");
                    _test_case.assert(0 == test_count_fatal_alerts(decline_server, from_client), __FUNCTION__,
                                      "accept the empty-context decline response without a fatal alert");
                }
            }
        }
    }

    // Missing client identity is rejected before response state or transcript mutation.
    tls_session no_identity;
    no_identity.set_type(session_type_t::tls);
    test_configure_tls13_inner_plaintext_session(no_identity, true, true);
    no_identity.update_session_status(session_status_server_cert_verified);
    no_identity.update_session_status(session_status_client_hello);
    no_identity.update_session_status(session_status_encrypted_extensions);
    no_identity.register_certificate_request_context(binary_t{0x70, 0x68, 0x61, 0x03}, true);
    no_identity.set_certificate_request_signature_algorithms(binary_t{0x70, 0x68, 0x61, 0x03}, std::vector<tls_sigscheme_t>{tls_sigscheme_t::rsa_pss_rsae_sha256});
    no_identity.get_keyvalue().set(session_client_post_handshake_auth, 1);
    binary_t rejected_wire;
    ret = no_identity.get_tls_composer()->authenticate_post_handshake_auth(binary_t{0x70, 0x68, 0x61, 0x03}, [&](tls_session*, binary_t& output) -> return_t {
        rejected_wire = output;
        return errorcode_t::success;
    });
    _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "refuse authenticated PHA when no client identity is configured");
    _test_case.assert(rejected_wire.empty(), __FUNCTION__, "emit no bytes when the client identity is missing");
    _test_case.assert(false == no_identity.is_terminal(), __FUNCTION__, "keep the session usable after a preflight refusal");
    _test_case.assert(no_identity.has_pending_certificate_request_context(binary_t{0x70, 0x68, 0x61, 0x03}), __FUNCTION__,
                      "preserve the pending request after a preflight refusal");
}

static void test_tls13_pha_client_composer_accepts_ticket_resumption() {
    // Objective: complete both client PHA response forms after ticket-backed PSK resumption.
    // Expected: the selected ticket authenticates the server without a server Certificate status bit.
    _test_case.begin("TLS 1.3 PHA client response composer accepts ticket-backed PSK resumption");

    const binary_t application_secret(32, 0x5a);
    auto configure_resumed_session = [&](tls_session& session) {
        session.set_type(session_type_t::tls);
        test_configure_tls13_inner_plaintext_session(session, true, true);
        auto& values = session.get_keyvalue();
        values.set(session_client_post_handshake_auth, 1);
        values.set(session_client_psk_identity_count, 1);
        values.set(session_server_psk_selected_identity, 0);
        values.set(session_server_psk_is_resumption, 1);
        session.get_tls_protection().get_secrets().assign(tls_secret_t::c_ap_traffic, application_secret);
    };
    auto send_request = [&](tls_session& server, tls_session& client, const binary_t& request_context) -> return_t {
        binary_t request_wire;
        return_t request_ret = server.get_tls_composer()->request_post_handshake_auth(
            request_context,
            [](tls_handshake_certificate_request* request) -> return_t {
                auto algorithms = new tls_extension_signature_algorithms(request);
                algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                request->get_extensions().add(algorithms);
                return errorcode_t::success;
            },
            [&](tls_session*, binary_t& output) -> return_t {
                request_wire = output;
                return errorcode_t::success;
            });
        if (errorcode_t::success != request_ret) {
            return request_ret;
        }
        tls_records request_records;
        return request_records.read(&client, from_server, request_wire);
    };
    auto complete_handshake_phase = [](tls_session& session) {
        session.update_session_status(session_status_client_hello);
        session.update_session_status(session_status_encrypted_extensions);
    };

    // Authenticated response: no server Certificate was exchanged; the client
    // relies on the locally confirmed ticket identity and sends Certificate/CV/Finished.
    {
        tls_session server;
        tls_session client;
        configure_resumed_session(server);
        configure_resumed_session(client);
        const binary_t request_context{0x70, 0x73, 0x6b, 0x41};
        return_t ret = send_request(server, client, request_context);
        _test_case.test(ret, __FUNCTION__, "send and parse a PHA request on a ticket-resumed session");
        if (errorcode_t::success != ret) {
            return;
        }

        const bool identity_ready = test_install_tls13_client_identity(client);
        _test_case.assert(identity_ready, __FUNCTION__, "install the client certificate and private key for the authenticated response");
        if (false == identity_ready) {
            return;
        }
        complete_handshake_phase(server);
        complete_handshake_phase(client);
        _test_case.assert(0 == (client.get_session_status() & session_status_server_cert_verified), __FUNCTION__,
                          "represent PSK server authentication without a server-certificate verification status");

        binary_t response_wire;
        ret = client.get_tls_composer()->authenticate_post_handshake_auth(request_context, [&](tls_session*, binary_t& output) -> return_t {
            response_wire = output;
            return errorcode_t::success;
        });
        _test_case.test(ret, __FUNCTION__, "compose Certificate, CertificateVerify, and Finished using ticket-resumption authentication");
        if (errorcode_t::success != ret) {
            return;
        }
        tls_records response_records;
        ret = response_records.read(&server, from_client, response_wire);
        _test_case.test(ret, __FUNCTION__, "authenticate the resumed-session PHA response at the server");
        if (errorcode_t::success == ret) {
            _test_case.assert(server.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "retire the matching server request context after PHA Finished");
            _test_case.assert(0 != (server.get_session_status() & session_status_client_cert_verified), __FUNCTION__,
                              "verify the client's CertificateVerify without a server certificate");
            _test_case.assert(0 == test_count_fatal_alerts(server, from_client), __FUNCTION__,
                              "accept the authenticated resumed-session PHA response without a fatal alert");
        }
    }

    // Declined response: a client without an identity sends empty Certificate + Finished.
    {
        tls_session server;
        tls_session client;
        configure_resumed_session(server);
        configure_resumed_session(client);
        const binary_t request_context{0x70, 0x73, 0x6b, 0x42};
        return_t ret = send_request(server, client, request_context);
        _test_case.test(ret, __FUNCTION__, "send and parse a second PHA request on a ticket-resumed session");
        if (errorcode_t::success != ret) {
            return;
        }
        complete_handshake_phase(server);
        complete_handshake_phase(client);
        _test_case.assert(nullptr == tls_advisor::get_instance()->get_cert(&client, KID_TLS_CLIENT_CERTIFICATE_PUBLIC), __FUNCTION__,
                          "leave the client identity unconfigured for the decline response");

        binary_t response_wire;
        ret = client.get_tls_composer()->decline_post_handshake_auth(request_context, [&](tls_session*, binary_t& output) -> return_t {
            response_wire = output;
            return errorcode_t::success;
        });
        _test_case.test(ret, __FUNCTION__, "compose empty Certificate and Finished using ticket-resumption authentication");
        if (errorcode_t::success != ret) {
            return;
        }
        tls_records response_records;
        ret = response_records.read(&server, from_client, response_wire);
        _test_case.test(ret, __FUNCTION__, "authenticate the resumed-session PHA decline at the server");
        if (errorcode_t::success == ret) {
            _test_case.assert(server.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "retire the declined request context after PHA Finished");
            _test_case.assert(0 == (server.get_session_status() & session_status_client_cert_verified), __FUNCTION__,
                              "do not mark an empty Certificate response as client-certificate authenticated");
            _test_case.assert(0 == test_count_fatal_alerts(server, from_client), __FUNCTION__, "accept the resumed-session PHA decline without a fatal alert");
        }
    }

    // A selected external PSK has no ticket provenance and must not authorize
    // either response form. Preflight refusal preserves the pending request.
    {
        tls_session external_psk;
        configure_resumed_session(external_psk);
        external_psk.get_keyvalue().set(session_server_psk_is_resumption, 0);
        const binary_t request_context{0x70, 0x73, 0x6b, 0x43};
        external_psk.register_certificate_request_context(request_context, true);
        external_psk.set_certificate_request_signature_algorithms(request_context, std::vector<tls_sigscheme_t>{tls_sigscheme_t::rsa_pss_rsae_sha256});
        const bool identity_ready = test_install_tls13_client_identity(external_psk);
        _test_case.assert(identity_ready, __FUNCTION__, "install an identity so the external-PSK rejection tests the authentication gate");
        if (identity_ready) {
            binary_t rejected_wire;
            return_t ret = external_psk.get_tls_composer()->authenticate_post_handshake_auth(request_context, [&](tls_session*, binary_t& output) -> return_t {
                rejected_wire = output;
                return errorcode_t::success;
            });
            _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "reject authenticated PHA after an external PSK selection");
            _test_case.assert(rejected_wire.empty(), __FUNCTION__, "emit no bytes for external-PSK authenticated PHA");
            _test_case.assert(external_psk.has_pending_certificate_request_context(request_context), __FUNCTION__,
                              "preserve the pending request after external-PSK preflight refusal");
            _test_case.assert(false == external_psk.is_terminal(), __FUNCTION__, "keep the session nonterminal after external-PSK preflight refusal");
        }
    }
    {
        tls_session external_psk;
        configure_resumed_session(external_psk);
        external_psk.get_keyvalue().set(session_server_psk_is_resumption, 0);
        const binary_t request_context{0x70, 0x73, 0x6b, 0x44};
        external_psk.register_certificate_request_context(request_context, true);
        binary_t rejected_wire;
        return_t ret = external_psk.get_tls_composer()->decline_post_handshake_auth(request_context, [&](tls_session*, binary_t& output) -> return_t {
            rejected_wire = output;
            return errorcode_t::success;
        });
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "reject empty-Certificate PHA after an external PSK selection");
        _test_case.assert(rejected_wire.empty(), __FUNCTION__, "emit no bytes for external-PSK PHA decline");
        _test_case.assert(external_psk.has_pending_certificate_request_context(request_context), __FUNCTION__,
                          "preserve the decline request after external-PSK preflight refusal");
        _test_case.assert(false == external_psk.is_terminal(), __FUNCTION__, "keep the decline session nonterminal after preflight refusal");
    }
}

void testcase_gpt_certificate() {
    test_tls13_pha_certificate_context_and_empty_decline();
    test_tls13_session_reset_retires_pha_context_state();
    test_tls13_pending_certificate_request_context_lifecycle();
    test_tls13_certificate_verify_signature_policy();
    test_tls13_certificate_verify_signature_failure();
    test_tls13_certificate_request_signature_algorithms();
    test_tls12_client_hello_signature_algorithms_vector();
    test_tls13_pha_certificate_request_signature_policy_correlation();
    test_tls13_empty_certificate_list_direction_policy();
    test_tls13_post_handshake_certificate_request_composer();
    test_tls13_post_handshake_certificate_authentication_composer();
    test_tls13_pha_client_composer_accepts_ticket_resumption();
    test_tls13_post_handshake_certificate_request_gate();
    test_tls13_certificate_request_rejects_selected_psk_on_read();
    test_tls13_certificate_request_rejects_selected_psk_on_write();
    test_tls13_certificate_request_allows_declined_psk();
    test_tls13_certificate_request_allows_psk_post_handshake_when_offered();
    test_tls13_certificate_request_rejects_psk_post_handshake_without_offer();
    test_tls13_certificate_request_rejects_client_finished_without_server_finished();
    test_tls13_certificate_request_rejects_server_finished_only_state();
    test_tls13_certificate_request_post_handshake_offer_gate();
    test_tls13_certificate_request_direction_and_tls12_compatibility();
    test_tls13_certificate_request_rejects_after_server_certificate();
}