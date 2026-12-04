/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_certificate_verify.cpp
 * @author GPT
 * @desc   TLS 1.3 CertificateVerify signature policy and verification tests; TLS 1.2 signature_algorithms compatibility coverage.
 */

#include <vector>

#include "testcase_gpt_common.hpp"

void test_tls13_certificate_verify_signature_policy() {
    // Scenario under test: TLS 1.3 CertificateVerify selection obeys the peer offer, protocol rules, and certificate-key compatibility.
    // Action: evaluate offered, compatible, deprecated, and selectable schemes for server and CertificateRequest client authentication.
    // Expected: select only offered compatible schemes, enforce TLS 1.3 restrictions, and keep ClientHello and CertificateRequest offers separate.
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
    auto tlsadvisor = tls_advisor::get_instance();
    _test_case.assert(tlsadvisor->is_deprecated_tls12_signature_scheme(tls_sigscheme_t::rsa_pkcs1_sha1), __FUNCTION__, "identify RSA/SHA-1 as deprecated");
    _test_case.assert(tlsadvisor->is_deprecated_tls12_signature_scheme(tls_sigscheme_t::ecdsa_sha1), __FUNCTION__, "identify ECDSA/SHA-1 as deprecated");
    _test_case.assert(tlsadvisor->is_deprecated_tls12_signature_scheme(static_cast<tls_sigscheme_t>(0x0101)), __FUNCTION__, "identify RSA/MD5 as deprecated");
    _test_case.assert(false == context.is_signature_algorithm_compatible(tls_sigscheme_t::rsa_pkcs1_sha1, kty_rsa, nid_rsa, false), __FUNCTION__,
                      "disabled SHA-1 remains unsupported outside TLS 1.3");
    _test_case.assert(context.is_signature_algorithm_compatible(tls_sigscheme_t::rsa_pkcs1_sha1, kty_rsa, nid_rsa, false, true), __FUNCTION__,
                      "test-only override bypasses only the unsupported flag");
    _test_case.assert(false == context.is_signature_algorithm_compatible(tls_sigscheme_t::rsa_pkcs1_sha1, kty_ec, nid_rsa, false, true), __FUNCTION__,
                      "test-only override does not bypass key-type compatibility");
    _test_case.assert(false == context.is_signature_algorithm_compatible(tls_sigscheme_t::ecdsa_secp384r1_sha384, kty_ec, NID_X9_62_prime256v1, true, true), __FUNCTION__,
                      "test-only override does not bypass curve compatibility");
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

void test_tls13_certificate_verify_signature_failure() {
    // Scenario under test: TLS 1.3 CertificateVerify accepts a valid signature and rejects a modified signature.
    // Action: create an RSA-PSS signature, verify the intact value, mutate it, and exercise both the verification helper and handshake reader.
    // Expected: accept the intact signature, reject the modified signature with exactly one fatal decrypt_error, and fail signing with handshake_failure when no scheme
    // is offered.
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

void test_tls12_client_hello_signature_algorithms_vector() {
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

static return_t test_build_tls12_server_key_exchange(EVP_PKEY* pkey, tls_sigscheme_t scheme, binary_t& wire) {
    return_t ret = errorcode_t::success;
    binary_t client_random(32, 0x31);
    binary_t server_random(32, 0x72);
    binary_t params{0x00, 0x00, 0x00, 0x00};  // Isolated signature-policy fixture.
    binary_t signed_data;
    binary_append(signed_data, client_random);
    binary_append(signed_data, server_random);
    binary_append(signed_data, params);

    crypto_sign_builder builder;
    auto sign = builder.set_tls_sign_scheme(scheme).build();
    if (nullptr == sign) {
        return errorcode_t::not_supported;
    }
    binary_t signature;
    ret = sign->sign(pkey, signed_data, signature, sign_flag_format_der);
    sign->release();
    if (errorcode_t::success != ret) {
        return ret;
    }

    binary_t body(params);
    binary_append(body, (uint16)scheme, hton16);
    binary_append(body, (uint16)signature.size(), hton16);
    binary_append(body, signature);

    wire.clear();
    wire.push_back((byte_t)tls_handshake_type_t::server_key_exchange);
    wire.push_back((byte_t)(body.size() >> 16));
    wire.push_back((byte_t)(body.size() >> 8));
    wire.push_back((byte_t)body.size());
    binary_append(wire, body);
    return ret;
}

static void test_configure_tls12_server_key_exchange_reader(tls_session& session, EVP_PKEY* pkey, uint16 cipher_suite, bool offer, tls_sigscheme_t offered_scheme) {
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_2);
    protection.set_cipher_suite(cipher_suite);
    protection.get_secrets().assign(tls_secret_t::client_hello_random, binary_t(32, 0x31));
    protection.get_secrets().assign(tls_secret_t::server_hello_random, binary_t(32, 0x72));
    if (offer) {
        protection.get_protection_context().add_signature_algorithm(offered_scheme);
    }
    protection.get_key().add(pkey, KID_TLS_SERVER_CERTIFICATE_PUBLIC, crypto_use_t::use_sig, true);
    session.update_session_status(session_status_server_cert);
}

class testable_tls_handshake_server_key_exchange : public tls_handshake_server_key_exchange {
   public:
    explicit testable_tls_handshake_server_key_exchange(tls_session* session) : tls_handshake_server_key_exchange(session) {}
    return_t write_body(tls_direction_t dir, binary_t& body) { return do_write_body(dir, body); }
};

void test_tls12_server_key_exchange_signature_algorithms() {
    // Scenario under test: TLS 1.2 ServerKeyExchange signatures are constrained by the current ClientHello offer or the RFC default.
    // Action: parse offered and unoffered signature schemes, including the extension-absent default path.
    // Expected: accept only signatures permitted by the current offer/default and the local signature policy.
    _test_case.begin("TLS 1.2 ServerKeyExchange enforces the ClientHello signature_algorithms offer and default");

    hotplace::crypto::EVP_PKEY_CTX_ptr keygen(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
    hotplace::crypto::EVP_PKEY_ptr pkey;
    EVP_PKEY* generated_key = nullptr;
    bool key_generated = (nullptr != keygen) && (1 == EVP_PKEY_keygen_init(keygen.get())) && (1 == EVP_PKEY_CTX_set_rsa_keygen_bits(keygen.get(), 2048)) &&
                         (1 == EVP_PKEY_keygen(keygen.get(), &generated_key));
    pkey.reset(generated_key);
    _test_case.assert(key_generated, __FUNCTION__, "generate RSA test key");
    if (false == key_generated) {
        return;
    }

    const auto run_reader = [&](EVP_PKEY* signing_key, uint16 cipher_suite, bool offer, tls_sigscheme_t offered_scheme, tls_sigscheme_t wire_scheme,
                                bool expected_success, bool apply_debug_override, const char* label) -> void {
        _test_case.begin(label);
        tls_session session;
        test_configure_tls12_server_key_exchange_reader(session, signing_key, cipher_suite, offer, offered_scheme);
        if (apply_debug_override) {
            session.get_keyvalue().set(session_debug_unsupported_signature_scheme, static_cast<uint16>(wire_scheme));
        }
        binary_t wire;
        return_t sign_ret = test_build_tls12_server_key_exchange(signing_key, wire_scheme, wire);
        _test_case.test(sign_ret, __FUNCTION__, "build a cryptographically valid ServerKeyExchange signature");
        if (errorcode_t::success != sign_ret) {
            return;
        }
        size_t pos = 0;
        auto parsed = tls_handshake::read(&session, from_server, wire.data(), wire.size(), pos);
        _test_case.assert((nullptr != parsed) == expected_success, __FUNCTION__, "enforce the offered signature pair and reject deprecated hashes");
        if (nullptr != parsed) {
            parsed->release();
        }
        std::set<tls_alertdesc_t> fatal_alerts;
        size_t fatal_count = test_collect_fatal_alerts(session, from_server, fatal_alerts);
        tls_advisor* tlsadvisor = tls_advisor::get_instance();
        tls_sigscheme_t default_scheme = tlsadvisor->get_default_tls12_signature_scheme(cipher_suite);
        bool offered_or_default_pair = offer ? (offered_scheme == wire_scheme) : (default_scheme == wire_scheme);
        tls_alertdesc_t expected_rejection_alert = tls_alertdesc_t::illegal_parameter;
        if (offered_or_default_pair && tlsadvisor->is_deprecated_tls12_signature_scheme(wire_scheme)) {
            expected_rejection_alert = tls_alertdesc_t::insufficient_security;
        }
        if (expected_success) {
            _test_case.assert(0 == fatal_count, __FUNCTION__, "accepted ServerKeyExchange queues no fatal alert");
            _test_case.assert(0 != (session.get_session_status() & session_status_server_key_exchange), __FUNCTION__,
                              "accepted ServerKeyExchange advances the handshake status");
        } else {
            _test_case.assert(1 == fatal_count && fatal_alerts == std::set<tls_alertdesc_t>{expected_rejection_alert}, __FUNCTION__,
                              "reject invalid pairs with illegal_parameter and deprecated hashes with insufficient_security");
            _test_case.assert(0 == (session.get_session_status() & session_status_server_key_exchange), __FUNCTION__,
                              "rejected ServerKeyExchange does not advance the handshake status");
        }
    };

    run_reader(pkey.get(), 0xc02f, true, tls_sigscheme_t::rsa_pkcs1_sha256, tls_sigscheme_t::rsa_pkcs1_sha256, true, false,
               "TLS 1.2 ServerKeyExchange accepts an offered RSA/SHA-256 pair");
    run_reader(pkey.get(), 0xc02f, true, tls_sigscheme_t::rsa_pkcs1_sha256, tls_sigscheme_t::rsa_pkcs1_sha384, false, false,
               "TLS 1.2 ServerKeyExchange rejects a valid but unoffered RSA/SHA-384 pair");
    run_reader(pkey.get(), 0xc02f, true, tls_sigscheme_t::rsa_pss_rsae_sha256, tls_sigscheme_t::rsa_pss_rsae_sha256, true, false,
               "TLS 1.2 ServerKeyExchange accepts an offered RSA-PSS/RSAE/SHA-256 pair");
    run_reader(pkey.get(), 0xc02f, true, tls_sigscheme_t::rsa_pkcs1_sha256, tls_sigscheme_t::rsa_pss_rsae_sha256, false, false,
               "TLS 1.2 ServerKeyExchange rejects a valid but unoffered RSA-PSS/RSAE/SHA-256 pair");
    run_reader(pkey.get(), 0xc02f, true, tls_sigscheme_t::rsa_pkcs1_sha1, tls_sigscheme_t::rsa_pkcs1_sha1, false, true,
               "TLS 1.2 ServerKeyExchange rejects offered RSA/SHA-1 even with the test-only support override");
    run_reader(pkey.get(), 0xc02f, true, tls_sigscheme_t::rsa_pkcs1_sha1, tls_sigscheme_t::rsa_pkcs1_sha1, false, false,
               "TLS 1.2 ServerKeyExchange rejects offered RSA/SHA-1 without the test-only support override");
    run_reader(pkey.get(), 0xc02f, false, tls_sigscheme_t::unknown, tls_sigscheme_t::rsa_pkcs1_sha1, false, false,
               "TLS 1.2 ServerKeyExchange rejects the omitted-extension RSA/SHA-1 default");
    run_reader(pkey.get(), 0xc02f, false, tls_sigscheme_t::unknown, tls_sigscheme_t::rsa_pkcs1_sha256, false, false,
               "TLS 1.2 ServerKeyExchange rejects a non-default pair when the extension is omitted");

    hotplace::crypto::EVP_PKEY_CTX_ptr ec_keygen(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr));
    hotplace::crypto::EVP_PKEY_ptr ec_pkey;
    EVP_PKEY* generated_ec_key = nullptr;
    bool ec_key_generated = (nullptr != ec_keygen) && (1 == EVP_PKEY_keygen_init(ec_keygen.get())) &&
                            (1 == EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ec_keygen.get(), NID_X9_62_prime256v1)) &&
                            (1 == EVP_PKEY_keygen(ec_keygen.get(), &generated_ec_key));
    ec_pkey.reset(generated_ec_key);
    _test_case.assert(ec_key_generated, __FUNCTION__, "generate a P-256 ECDSA test key");
    if (false == ec_key_generated) {
        return;
    }
    run_reader(ec_pkey.get(), 0xc02b, true, tls_sigscheme_t::ecdsa_secp256r1_sha256, tls_sigscheme_t::ecdsa_secp256r1_sha256, true, false,
               "TLS 1.2 ServerKeyExchange accepts an offered ECDSA/P-256/SHA-256 pair");
    run_reader(ec_pkey.get(), 0xc02f, true, tls_sigscheme_t::ecdsa_secp256r1_sha256, tls_sigscheme_t::ecdsa_secp256r1_sha256, false, false,
               "TLS 1.2 ServerKeyExchange rejects an ECDSA signature under an RSA-authenticated suite");
    run_reader(ec_pkey.get(), 0xc02b, true, tls_sigscheme_t::ecdsa_secp256r1_sha256, tls_sigscheme_t::ecdsa_sha1, false, false,
               "TLS 1.2 ServerKeyExchange rejects a valid but unoffered ECDSA/SHA-1 pair");
    run_reader(ec_pkey.get(), 0xc02b, false, tls_sigscheme_t::unknown, tls_sigscheme_t::ecdsa_sha1, false, false,
               "TLS 1.2 ServerKeyExchange rejects the omitted-extension ECDSA/SHA-1 default");
    run_reader(ec_pkey.get(), 0xc02b, false, tls_sigscheme_t::unknown, tls_sigscheme_t::ecdsa_secp256r1_sha256, false, false,
               "TLS 1.2 ServerKeyExchange rejects a non-default ECDSA pair when the extension is omitted");

    hotplace::crypto::EVP_PKEY_CTX_ptr ec384_keygen(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr));
    hotplace::crypto::EVP_PKEY_ptr ec384_pkey;
    EVP_PKEY* generated_ec384_key = nullptr;
    bool ec384_key_generated = (nullptr != ec384_keygen) && (1 == EVP_PKEY_keygen_init(ec384_keygen.get())) &&
                               (1 == EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ec384_keygen.get(), NID_secp384r1)) &&
                               (1 == EVP_PKEY_keygen(ec384_keygen.get(), &generated_ec384_key));
    ec384_pkey.reset(generated_ec384_key);
    _test_case.assert(ec384_key_generated, __FUNCTION__, "generate a P-384 ECDSA test key");
    if (ec384_key_generated) {
        run_reader(ec384_pkey.get(), 0xc02b, true, tls_sigscheme_t::ecdsa_secp256r1_sha256, tls_sigscheme_t::ecdsa_secp256r1_sha256, false, false,
                   "TLS 1.2 ServerKeyExchange rejects ECDSA/P-256/SHA-256 when the peer Certificate key is P-384");
    }

    _test_case.begin("TLS 1.2 ServerKeyExchange does not use a global key without a peer Certificate");
    auto& global_keys = tls_advisor::get_instance()->get_certs();

    // Preserve any keys already registered under the shared identifier. This
    // regression temporarily replaces that identifier and restores every entry
    // when the scope exits, including an early return from a later assertion path.
    struct global_certificate_key_scope_t {
        hotplace::crypto::crypto_key& keys;
        std::vector<hotplace::crypto::crypto_key_object> saved;
        explicit global_certificate_key_scope_t(hotplace::crypto::crypto_key& store) : keys(store) {
            keys.for_each([&](const hotplace::crypto::crypto_key_object* item, void*) -> void {
                if (item && item->get_desc().get_kid_str() == KID_TLS_SERVER_CERTIFICATE_PUBLIC) {
                    saved.emplace_back(*item);
                }
            });
            keys.erase(KID_TLS_SERVER_CERTIFICATE_PUBLIC);
        }
        ~global_certificate_key_scope_t() {
            keys.erase(KID_TLS_SERVER_CERTIFICATE_PUBLIC);
            for (const auto& item : saved) {
                keys.add(item, true);
            }
        }
    } global_key_scope(global_keys);

    return_t global_add = global_keys.add(pkey.get(), KID_TLS_SERVER_CERTIFICATE_PUBLIC, crypto_use_t::use_sig, true);
    _test_case.test(global_add, __FUNCTION__, "install a compatible key only in the process-wide certificate store");
    if (errorcode_t::success == global_add) {
        tls_session no_peer_certificate;
        auto& no_peer_protection = no_peer_certificate.get_tls_protection();
        no_peer_protection.set_tls_version(tls1_2);
        no_peer_protection.set_cipher_suite(0xc02f);
        no_peer_protection.get_protection_context().add_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha256);
        no_peer_protection.get_secrets().assign(tls_secret_t::client_hello_random, binary_t(32, 0x31));
        no_peer_protection.get_secrets().assign(tls_secret_t::server_hello_random, binary_t(32, 0x72));
        no_peer_certificate.update_session_status(session_status_server_cert);

        binary_t global_only_wire;
        return_t global_sign = test_build_tls12_server_key_exchange(pkey.get(), tls_sigscheme_t::rsa_pkcs1_sha256, global_only_wire);
        _test_case.test(global_sign, __FUNCTION__, "build a valid signature matching the global-only key");
        if (errorcode_t::success == global_sign) {
            size_t global_only_pos = 0;
            auto global_only_parsed = tls_handshake::read(&no_peer_certificate, from_server, global_only_wire.data(), global_only_wire.size(), global_only_pos);
            _test_case.assert(nullptr == global_only_parsed, __FUNCTION__, "reject ServerKeyExchange when the session has no peer Certificate key");
            if (nullptr != global_only_parsed) {
                global_only_parsed->release();
            }
            _test_case.assert(0 == (no_peer_certificate.get_session_status() & session_status_server_key_exchange), __FUNCTION__,
                              "global-only key does not advance ServerKeyExchange status");
        }
    }

    _test_case.begin("TLS 1.2 ServerKeyExchange writer refuses the RSA/SHA-1 default without the extension");
    tls_session writer;
    auto& writer_protection = writer.get_tls_protection();
    writer_protection.set_tls_version(tls1_2);
    writer_protection.set_cipher_suite(0xc02f);
    writer_protection.get_secrets().assign(tls_secret_t::client_hello_random, binary_t(32, 0x31));
    writer_protection.get_secrets().assign(tls_secret_t::server_hello_random, binary_t(32, 0x72));
    writer_protection.get_key().add(pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
    testable_tls_handshake_server_key_exchange writer_handshake(&writer);
    binary_t writer_body;
    return_t writer_ret = writer_handshake.write_body(from_server, writer_body);
    _test_case.assert(errorcode_t::handshake_failure == writer_ret, __FUNCTION__, "do not emit the deprecated RSA/SHA-1 default");
    _test_case.assert(writer_body.empty(), __FUNCTION__, "do not serialize a ServerKeyExchange body with RSA/SHA-1");

    _test_case.begin("TLS 1.2 ServerKeyExchange writer selects an offered RSA-PSS/RSAE/SHA-256 pair");
    tls_session pss_writer;
    auto& pss_writer_protection = pss_writer.get_tls_protection();
    pss_writer_protection.set_tls_version(tls1_2);
    pss_writer_protection.set_cipher_suite(0xc02f);
    pss_writer_protection.get_protection_context().add_signature_algorithm(tls_sigscheme_t::rsa_pss_rsae_sha256);
    pss_writer_protection.get_secrets().assign(tls_secret_t::client_hello_random, binary_t(32, 0x31));
    pss_writer_protection.get_secrets().assign(tls_secret_t::server_hello_random, binary_t(32, 0x72));
    pss_writer_protection.get_key().add(pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
    testable_tls_handshake_server_key_exchange pss_writer_handshake(&pss_writer);
    binary_t pss_writer_body;
    return_t pss_writer_ret = pss_writer_handshake.write_body(from_server, pss_writer_body);
    _test_case.test(pss_writer_ret, __FUNCTION__, "write ServerKeyExchange with the offered RSA-PSS/RSAE/SHA-256 scheme");
    if (errorcode_t::success == pss_writer_ret && pss_writer_body.size() >= 6) {
        _test_case.assert(0x0804 == test_read_u16(pss_writer_body, 4), __FUNCTION__, "serialize the offered RSA-PSS/RSAE/SHA-256 scheme");
    } else {
        _test_case.assert(false, __FUNCTION__, "serialize the offered RSA-PSS/RSAE/SHA-256 scheme");
    }

    _test_case.begin("TLS 1.2 ServerKeyExchange writer refuses the ECDSA/SHA-1 default without the extension");
    tls_session ec_writer;
    auto& ec_writer_protection = ec_writer.get_tls_protection();
    ec_writer_protection.set_tls_version(tls1_2);
    ec_writer_protection.set_cipher_suite(0xc02b);
    ec_writer_protection.get_secrets().assign(tls_secret_t::client_hello_random, binary_t(32, 0x31));
    ec_writer_protection.get_secrets().assign(tls_secret_t::server_hello_random, binary_t(32, 0x72));
    ec_writer_protection.get_key().add(ec_pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
    testable_tls_handshake_server_key_exchange ec_writer_handshake(&ec_writer);
    binary_t ec_writer_body;
    return_t ec_writer_ret = ec_writer_handshake.write_body(from_server, ec_writer_body);
    _test_case.assert(errorcode_t::handshake_failure == ec_writer_ret, __FUNCTION__, "do not emit the deprecated ECDSA/SHA-1 default");
    _test_case.assert(ec_writer_body.empty(), __FUNCTION__, "do not serialize a ServerKeyExchange body with ECDSA/SHA-1");

    _test_case.begin("TLS 1.2 RSA-PSS/PSS certificate key is selectable for RSA authentication");
    hotplace::crypto::EVP_PKEY_CTX_ptr pss_keygen(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA_PSS, nullptr));
    hotplace::crypto::EVP_PKEY_ptr pss_pkey;
    EVP_PKEY* generated_pss_key = nullptr;
    bool pss_key_generated = (nullptr != pss_keygen) && (1 == EVP_PKEY_keygen_init(pss_keygen.get())) &&
                             (1 == EVP_PKEY_CTX_set_rsa_keygen_bits(pss_keygen.get(), 2048)) && (1 == EVP_PKEY_keygen(pss_keygen.get(), &generated_pss_key));
    pss_pkey.reset(generated_pss_key);
    _test_case.assert(pss_key_generated, __FUNCTION__, "generate an RSA-PSS restricted public-key type");
    if (false == pss_key_generated) {
        return;
    }

    run_reader(pss_pkey.get(), 0xc02f, true, tls_sigscheme_t::rsa_pss_pss_sha256, tls_sigscheme_t::rsa_pss_pss_sha256, true, false,
               "TLS 1.2 ServerKeyExchange accepts offered RSA-PSS/PSS/SHA-256 with an RSASSA-PSS key");

    _test_case.begin("TLS 1.2 ServerKeyExchange writer selects offered RSA-PSS/PSS/SHA-256");
    tls_session pss_pss_writer;
    auto& pss_pss_protection = pss_pss_writer.get_tls_protection();
    pss_pss_protection.set_tls_version(tls1_2);
    pss_pss_protection.set_cipher_suite(0xc02f);
    pss_pss_protection.get_protection_context().add_signature_algorithm(tls_sigscheme_t::rsa_pss_pss_sha256);
    pss_pss_protection.get_secrets().assign(tls_secret_t::client_hello_random, binary_t(32, 0x31));
    pss_pss_protection.get_secrets().assign(tls_secret_t::server_hello_random, binary_t(32, 0x72));
    pss_pss_protection.get_key().add(pss_pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
    testable_tls_handshake_server_key_exchange pss_pss_handshake(&pss_pss_writer);
    binary_t pss_pss_body;
    return_t pss_pss_ret = pss_pss_handshake.write_body(from_server, pss_pss_body);
    _test_case.test(pss_pss_ret, __FUNCTION__, "write ServerKeyExchange with an RSA-PSS/PSS key");
    if (errorcode_t::success == pss_pss_ret && pss_pss_body.size() >= 6) {
        _test_case.assert(0x0809 == test_read_u16(pss_pss_body, 4), __FUNCTION__, "serialize RSA-PSS/PSS/SHA-256");
    } else {
        _test_case.assert(false, __FUNCTION__, "serialize RSA-PSS/PSS/SHA-256");
    }

    _test_case.begin("TLS 1.2 RSA authentication certificate lookup includes an RSASSA-PSS key");
    tls_session pss_certificate_session;
    pss_certificate_session.get_tls_protection().set_tls_version(tls1_2);
    pss_certificate_session.get_tls_protection().set_cipher_suite(0xc02f);
    X509* pss_x509 = X509_new();
    _test_case.assert(nullptr != pss_x509, __FUNCTION__, "allocate an X.509 object for the PSS key");
    if (nullptr == pss_x509) {
        return;
    }
    hotplace::crypto::keydesc pss_cert_desc(crypto_use_t::use_sig);
    pss_cert_desc.set_kid(KID_TLS_SERVER_CERTIFICATE_PUBLIC);
    hotplace::crypto::crypto_key_object pss_cert_object(pss_pkey.get(), pss_x509, pss_cert_desc);
    return_t pss_cert_add = pss_certificate_session.get_tls_protection().get_key().add(pss_cert_object, true);
    X509_free(pss_x509);
    _test_case.test(pss_cert_add, __FUNCTION__, "install an RSASSA-PSS certificate object");
    if (errorcode_t::success != pss_cert_add) {
        return;
    }
    auto pss_selected_key = tls_advisor::get_instance()->get_key(&pss_certificate_session, KID_TLS_SERVER_CERTIFICATE_PUBLIC);
    auto pss_selected_cert = tls_advisor::get_instance()->get_cert(&pss_certificate_session, KID_TLS_SERVER_CERTIFICATE_PUBLIC);
    _test_case.assert(pss_pkey.get() == pss_selected_key, __FUNCTION__, "select the RSASSA-PSS public key for an RSA-authenticated suite");
    _test_case.assert(nullptr != pss_selected_cert, __FUNCTION__, "select the RSASSA-PSS certificate for an RSA-authenticated suite");

    _test_case.begin("TLS 1.2 ServerKeyExchange selects RSA-PSS/PSS when RSA and RSA-PSS keys coexist");
    tls_session coexist_reader;
    test_configure_tls12_server_key_exchange_reader(coexist_reader, pkey.get(), 0xc02f, true, tls_sigscheme_t::rsa_pss_pss_sha256);
    return_t coexist_reader_add = coexist_reader.get_tls_protection().get_key().add(pss_pkey.get(), KID_TLS_SERVER_CERTIFICATE_PUBLIC, crypto_use_t::use_sig, true);
    _test_case.test(coexist_reader_add, __FUNCTION__, "register the RSA-PSS public key beside the conventional RSA key");
    if (errorcode_t::success == coexist_reader_add) {
        binary_t coexist_wire;
        return_t coexist_sign = test_build_tls12_server_key_exchange(pss_pkey.get(), tls_sigscheme_t::rsa_pss_pss_sha256, coexist_wire);
        _test_case.test(coexist_sign, __FUNCTION__, "build a PSS/PSS ServerKeyExchange signature");
        if (errorcode_t::success == coexist_sign) {
            size_t coexist_pos = 0;
            auto coexist_parsed = tls_handshake::read(&coexist_reader, from_server, coexist_wire.data(), coexist_wire.size(), coexist_pos);
            _test_case.assert(nullptr != coexist_parsed, __FUNCTION__, "verify with the key type identified by the received PSS/PSS scheme");
            if (nullptr != coexist_parsed) {
                coexist_parsed->release();
            }
        }
    }

    _test_case.begin("TLS 1.2 ServerKeyExchange writer selects RSA-PSS/PSS when RSA and RSA-PSS keys coexist");
    tls_session coexist_writer;
    auto& coexist_protection = coexist_writer.get_tls_protection();
    coexist_protection.set_tls_version(tls1_2);
    coexist_protection.set_cipher_suite(0xc02f);
    coexist_protection.get_protection_context()
        .add_signature_algorithm(tls_sigscheme_t::ecdsa_secp256r1_sha256)
        .add_signature_algorithm(tls_sigscheme_t::rsa_pss_pss_sha256);
    coexist_protection.get_secrets().assign(tls_secret_t::client_hello_random, binary_t(32, 0x31));
    coexist_protection.get_secrets().assign(tls_secret_t::server_hello_random, binary_t(32, 0x72));
    return_t coexist_ec_add = coexist_protection.get_key().add(ec_pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
    _test_case.test(coexist_ec_add, __FUNCTION__, "register an ECDSA key before the RSA-authenticated candidate keys");
    return_t coexist_rsa_add = coexist_protection.get_key().add(pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
    _test_case.test(coexist_rsa_add, __FUNCTION__, "register the conventional RSA private key first");
    return_t coexist_pss_add = coexist_protection.get_key().add(pss_pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
    _test_case.test(coexist_pss_add, __FUNCTION__, "register the RSA-PSS private key under the same key identifier");
    if ((errorcode_t::success == coexist_ec_add) && (errorcode_t::success == coexist_rsa_add) && (errorcode_t::success == coexist_pss_add)) {
        testable_tls_handshake_server_key_exchange coexist_handshake(&coexist_writer);
        binary_t coexist_body;
        return_t coexist_ret = coexist_handshake.write_body(from_server, coexist_body);
        _test_case.test(coexist_ret, __FUNCTION__, "write ServerKeyExchange using the offered PSS/PSS scheme");
        if (errorcode_t::success == coexist_ret && coexist_body.size() >= 6) {
            _test_case.assert(0x0809 == test_read_u16(coexist_body, 4), __FUNCTION__, "serialize RSA-PSS/PSS/SHA-256 from the matching key");
        } else {
            _test_case.assert(false, __FUNCTION__, "serialize RSA-PSS/PSS/SHA-256 from the matching key");
        }
    }

    _test_case.begin("TLS 1.2 Certificate writer keeps the certificate key type aligned with the offered PSS/PSS scheme");
    auto make_test_certificate = [](EVP_PKEY* key, long serial) -> hotplace::crypto::X509_ptr {
        hotplace::crypto::X509_ptr cert(X509_new());
        if (nullptr == cert) {
            return hotplace::crypto::X509_ptr();
        }

        if (1 != X509_set_version(cert.get(), 2)) {
            return hotplace::crypto::X509_ptr();
        }
        if (1 != ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), serial)) {
            return hotplace::crypto::X509_ptr();
        }
        if (nullptr == X509_gmtime_adj(X509_getm_notBefore(cert.get()), 0)) {
            return hotplace::crypto::X509_ptr();
        }
        if (nullptr == X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600)) {
            return hotplace::crypto::X509_ptr();
        }
        if (1 != X509_set_pubkey(cert.get(), key)) {
            return hotplace::crypto::X509_ptr();
        }

        X509_NAME* subject = X509_NAME_new();
        if (nullptr == subject) {
            return hotplace::crypto::X509_ptr();
        }
        bool subject_ok = (1 == X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC, (const unsigned char*)"tls-test", -1, -1, 0));
        if (subject_ok) {
            subject_ok = (1 == X509_set_subject_name(cert.get(), subject));
        }
        if (subject_ok) {
            subject_ok = (1 == X509_set_issuer_name(cert.get(), subject));
        }
        X509_NAME_free(subject);
        if (false == subject_ok) {
            return hotplace::crypto::X509_ptr();
        }

        if (X509_sign(cert.get(), key, EVP_sha256()) <= 0) {
            return hotplace::crypto::X509_ptr();
        }
        return cert;
    };

    auto coexist_rsa_x509 = make_test_certificate(pkey.get(), 1);
    auto coexist_pss_x509 = make_test_certificate(pss_pkey.get(), 2);
    _test_case.assert((nullptr != coexist_rsa_x509) && (nullptr != coexist_pss_x509), __FUNCTION__, "create RSA and RSA-PSS certificate fixtures");
    if ((nullptr != coexist_rsa_x509) && (nullptr != coexist_pss_x509)) {
        tls_session certificate_writer_session;
        auto& certificate_writer_protection = certificate_writer_session.get_tls_protection();
        certificate_writer_protection.set_tls_version(tls1_2);
        certificate_writer_protection.set_cipher_suite(0xc02f);
        certificate_writer_protection.get_protection_context().add_signature_algorithm(tls_sigscheme_t::rsa_pss_pss_sha256);

        return_t cert_rsa_key_add = certificate_writer_protection.get_key().add(pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
        return_t cert_pss_key_add = certificate_writer_protection.get_key().add(pss_pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
        _test_case.test(cert_rsa_key_add, __FUNCTION__, "register conventional RSA private key before RSA-PSS");
        _test_case.test(cert_pss_key_add, __FUNCTION__, "register RSA-PSS private key for the offered scheme");

        hotplace::crypto::keydesc rsa_cert_desc(crypto_use_t::use_sig);
        rsa_cert_desc.set_kid(KID_TLS_SERVER_CERTIFICATE_PUBLIC);
        hotplace::crypto::crypto_key_object rsa_cert_object(pkey.get(), coexist_rsa_x509.get(), rsa_cert_desc);
        hotplace::crypto::keydesc pss_cert_desc(crypto_use_t::use_sig);
        pss_cert_desc.set_kid(KID_TLS_SERVER_CERTIFICATE_PUBLIC);
        hotplace::crypto::crypto_key_object pss_cert_object(pss_pkey.get(), coexist_pss_x509.get(), pss_cert_desc);
        return_t cert_rsa_add = certificate_writer_protection.get_key().add(rsa_cert_object, true);
        return_t cert_pss_add = certificate_writer_protection.get_key().add(pss_cert_object, true);
        _test_case.test(cert_rsa_add, __FUNCTION__, "register conventional RSA certificate before RSA-PSS");
        _test_case.test(cert_pss_add, __FUNCTION__, "register RSA-PSS certificate for the offered scheme");

        if ((errorcode_t::success == cert_rsa_key_add) && (errorcode_t::success == cert_pss_key_add) && (errorcode_t::success == cert_rsa_add) &&
            (errorcode_t::success == cert_pss_add)) {
            class testable_tls12_certificate_writer : public tls_handshake_certificate {
               public:
                explicit testable_tls12_certificate_writer(tls_session* session) : tls_handshake_certificate(session) {}
                return_t write_body(tls_direction_t dir, binary_t& body) { return do_write_body(dir, body); }
            };
            testable_tls12_certificate_writer certificate_handshake(&certificate_writer_session);
            binary_t certificate_body;
            return_t certificate_ret = certificate_handshake.write_body(from_server, certificate_body);
            _test_case.test(certificate_ret, __FUNCTION__, "serialize the server Certificate message");
            if ((errorcode_t::success == certificate_ret) && (certificate_body.size() > 6)) {
                const unsigned char* cursor = certificate_body.data() + 6;
                X509* serialized_cert = d2i_X509(nullptr, &cursor, static_cast<long>(certificate_body.size() - 6));
                EVP_PKEY* serialized_key = (nullptr != serialized_cert) ? X509_get_pubkey(serialized_cert) : nullptr;
                _test_case.assert((nullptr != serialized_key) && (EVP_PKEY_RSA_PSS == EVP_PKEY_base_id(serialized_key)), __FUNCTION__,
                                  "serialize the RSA-PSS certificate matching the selected PSS/PSS ServerKeyExchange key");
                if (nullptr != serialized_key) {
                    EVP_PKEY_free(serialized_key);
                }
                if (nullptr != serialized_cert) {
                    X509_free(serialized_cert);
                }
            } else {
                _test_case.assert(false, __FUNCTION__, "serialize the RSA-PSS certificate matching the selected PSS/PSS ServerKeyExchange key");
            }
        }
        _test_case.begin("TLS 1.2 Certificate writer does not fall through when the first compatible key has no certificate");
        tls_session missing_certificate_session;
        auto& missing_certificate_protection = missing_certificate_session.get_tls_protection();
        missing_certificate_protection.set_tls_version(tls1_2);
        missing_certificate_protection.set_cipher_suite(0xc02f);
        missing_certificate_protection.get_protection_context()
            .add_signature_algorithm(tls_sigscheme_t::rsa_pss_pss_sha256)
            .add_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha256);
        return_t missing_rsa_key_add = missing_certificate_protection.get_key().add(pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
        return_t missing_pss_key_add = missing_certificate_protection.get_key().add(pss_pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
        hotplace::crypto::keydesc missing_rsa_cert_desc(crypto_use_t::use_sig);
        missing_rsa_cert_desc.set_kid(KID_TLS_SERVER_CERTIFICATE_PUBLIC);
        hotplace::crypto::crypto_key_object missing_rsa_cert_object(pkey.get(), coexist_rsa_x509.get(), missing_rsa_cert_desc);
        return_t missing_rsa_cert_add = missing_certificate_protection.get_key().add(missing_rsa_cert_object, true);
        _test_case.test(missing_rsa_key_add, __FUNCTION__, "register the later RSA private-key candidate");
        _test_case.test(missing_pss_key_add, __FUNCTION__, "register the first RSA-PSS/PSS private-key candidate");
        _test_case.test(missing_rsa_cert_add, __FUNCTION__, "register only the later RSA certificate");

        if ((errorcode_t::success == missing_rsa_key_add) && (errorcode_t::success == missing_pss_key_add) && (errorcode_t::success == missing_rsa_cert_add)) {
            tls_signature_identity_t missing_identity;
            return_t missing_select_ret = tls_advisor::get_instance()->select_tls12_server_signature_identity(&missing_certificate_session, missing_identity);
            _test_case.test(missing_select_ret, __FUNCTION__, "select the first compatible RSA-PSS/PSS identity");
            _test_case.assert(tls_sigscheme_t::rsa_pss_pss_sha256 == missing_identity.scheme, __FUNCTION__, "retain the first offered compatible scheme");
            _test_case.assert(pss_pkey.get() == missing_identity.private_key, __FUNCTION__, "retain its matching private key");
            _test_case.assert(nullptr == missing_identity.certificate, __FUNCTION__, "do not substitute a later RSA certificate");

            class testable_missing_certificate_writer : public tls_handshake_certificate {
               public:
                explicit testable_missing_certificate_writer(tls_session* session) : tls_handshake_certificate(session) {}
                return_t write_body(tls_direction_t dir, binary_t& body) { return do_write_body(dir, body); }
            };
            testable_missing_certificate_writer missing_certificate_handshake(&missing_certificate_session);
            binary_t missing_certificate_body;
            return_t missing_certificate_ret = missing_certificate_handshake.write_body(from_server, missing_certificate_body);
            _test_case.assert(errorcode_t::missing_certificate == missing_certificate_ret, __FUNCTION__,
                              "fail Certificate serialization when the selected key has no certificate");
            _test_case.assert(missing_certificate_body.empty(), __FUNCTION__, "do not serialize a certificate for a later scheme");
            std::set<tls_alertdesc_t> missing_certificate_alerts;
            size_t missing_certificate_fatal_count = test_collect_fatal_alerts(missing_certificate_session, from_server, missing_certificate_alerts);
            _test_case.assert(1 == missing_certificate_fatal_count && missing_certificate_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::no_certificate},
                              __FUNCTION__, "queue exactly one fatal no_certificate alert");
        }
    }
}

void test_tls12_client_hello_without_signature_algorithms_clears_prior_offer() {
    // Scenario under test: a new TLS 1.2 ClientHello omitting signature_algorithms must not inherit a previous handshake's offer.
    // Action: seed a prior RSA/SHA-256 offer, then parse a ClientHello without the optional extension.
    // Expected: clear the offer-presence state and reject reuse of the stale signature pair.
    _test_case.begin("TLS 1.2 ClientHello without signature_algorithms clears the previous offer");

    binary_t body{0x03, 0x03};
    body.insert(body.end(), 32, 0x5a);
    body.push_back(0);
    binary_append(body, (uint16)2, hton16);
    binary_append(body, (uint16)0x002f, hton16);
    body.push_back(1);
    body.push_back(0);
    binary_append(body, (uint16)0, hton16);

    binary_t wire;
    wire.push_back((byte_t)tls_handshake_type_t::client_hello);
    wire.push_back((byte_t)(body.size() >> 16));
    wire.push_back((byte_t)(body.size() >> 8));
    wire.push_back((byte_t)body.size());
    binary_append(wire, body);

    tls_session session;
    session.get_tls_protection().set_tls_version(tls1_2);
    auto& context = session.get_tls_protection().get_protection_context();
    context.add_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha256);
    size_t pos = 0;
    auto parsed = tls_handshake::read(&session, from_client, wire.data(), wire.size(), pos);
    _test_case.assert(nullptr != parsed, __FUNCTION__, "parse a ClientHello without the optional signature_algorithms extension");
    if (nullptr != parsed) {
        parsed->release();
    }
    _test_case.assert(false == context.has_signature_algorithms(), __FUNCTION__, "record that the current ClientHello omitted the extension");
    _test_case.assert(false == context.is_signature_algorithm_offered(tls_sigscheme_t::rsa_pkcs1_sha256), __FUNCTION__,
                      "do not reuse a signature pair offered by the previous ClientHello");
}
