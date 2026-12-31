/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_certificate_verify.cpp
 * @author GPT
 * @desc   TLS 1.2 and TLS 1.3 CertificateVerify signature policy and handshake validation tests.
 */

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

    EVP_PKEY_CTX_ptr keygen(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
    EVP_PKEY_ptr pkey;
    EVP_PKEY* generated_key = nullptr;
    bool key_generated = (nullptr != keygen) && (1 == EVP_PKEY_keygen_init(keygen.get())) && (1 == EVP_PKEY_CTX_set_rsa_keygen_bits(keygen.get(), 2048)) &&
                         (1 == EVP_PKEY_keygen(keygen.get(), &generated_key));
    pkey.reset(generated_key);
    _test_case.assert(key_generated, __FUNCTION__, "generate RSA test key");
    if (false == key_generated) {
        return;
    }

    const tls_sigscheme_t expected_scheme = tls_sigscheme_t::rsa_pss_rsae_sha256;

    // No peer signature_algorithms offer means the local endpoint cannot
    // select a CertificateVerify scheme. The fatal alert must be reflected
    // by a severe handshake_failure return code, not warning not_supported.
    tls_session unsupported_signer;
    unsupported_signer.get_tls_protection().set_tls_version(tls1_3);
    unsupported_signer.get_tls_protection().get_key().add(pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
    auto unsupported_identity = std::make_shared<tls13_server_signature_identity_t>();
    if (1 == EVP_PKEY_up_ref(pkey.get())) {
        unsupported_identity->private_key =
            std::shared_ptr<const EVP_PKEY>(pkey.get(), [](const EVP_PKEY* value) -> void { EVP_PKEY_free(const_cast<EVP_PKEY*>(value)); });
        unsupported_signer.set_tls13_server_signature_identity(unsupported_identity);
    }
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
    return_t ret = signing_handshake.sign_for_test(pkey.get(), from_server, scheme, signature);
    _test_case.test(ret, __FUNCTION__, "create valid CertificateVerify signature");
    _test_case.assert(expected_scheme == scheme, __FUNCTION__, "select offered RSA-PSS scheme");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session verifier;
    verifier.get_tls_protection().set_tls_version(tls1_3);
    verifier.get_tls_protection().get_protection_context().add_signature_algorithm(expected_scheme);
    testable_tls_handshake_certificate_verify verifying_handshake(&verifier);

    ret = verifying_handshake.verify_for_test(pkey.get(), from_server, scheme, signature);
    _test_case.test(ret, __FUNCTION__, "accept an intact CertificateVerify signature");
    std::set<tls_alertdesc_t> valid_alerts;
    test_collect_fatal_alerts(verifier, from_server, valid_alerts);
    _test_case.assert(valid_alerts.empty(), __FUNCTION__, "do not queue a fatal alert for a valid signature");

    binary_t tampered_signature(signature);
    if (tampered_signature.empty()) {
        _test_case.assert(false, __FUNCTION__, "generated signature is non-empty");
        return;
    }
    tampered_signature[0] ^= 0x01;

    tls_session tampered_verifier;
    tampered_verifier.get_tls_protection().set_tls_version(tls1_3);
    tampered_verifier.get_tls_protection().get_protection_context().add_signature_algorithm(expected_scheme);
    testable_tls_handshake_certificate_verify tampered_handshake(&tampered_verifier);

    ret = tampered_handshake.verify_for_test(pkey.get(), from_server, scheme, tampered_signature);
    _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject a modified CertificateVerify signature");

    std::set<tls_alertdesc_t> fatal_alerts;
    test_collect_fatal_alerts(tampered_verifier, from_server, fatal_alerts);
    _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decrypt_error}, __FUNCTION__, "queue only fatal decrypt_error");

    // Build a peer leaf certificate for the wire reader. The TLS 1.3 verifier must
    // use this Certificate identity rather than a separately configured Session key.
    X509_ptr peer_certificate(X509_new());
    X509_NAME* peer_name = X509_NAME_new();
    bool peer_certificate_ready =
        (nullptr != peer_certificate.get()) && (nullptr != peer_name) && (1 == X509_set_version(peer_certificate.get(), 2)) &&
        (1 == ASN1_INTEGER_set(X509_get_serialNumber(peer_certificate.get()), 100)) && (nullptr != X509_gmtime_adj(X509_getm_notBefore(peer_certificate.get()), -60)) &&
        (nullptr != X509_gmtime_adj(X509_getm_notAfter(peer_certificate.get()), 3600)) && (1 == X509_set_pubkey(peer_certificate.get(), pkey.get()));
    if (peer_certificate_ready) {
        peer_certificate_ready =
            (1 == X509_NAME_add_entry_by_txt(peer_name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("TLS-IG-45 peer leaf"), -1, -1, 0)) &&
            (1 == X509_set_subject_name(peer_certificate.get(), peer_name)) && (1 == X509_set_issuer_name(peer_certificate.get(), peer_name)) &&
            (X509_sign(peer_certificate.get(), pkey.get(), EVP_sha256()) > 0);
    }
    X509_NAME_free(peer_name);
    _test_case.assert(peer_certificate_ready, __FUNCTION__, "create a peer leaf certificate matching the signing key");
    if (false == peer_certificate_ready) {
        return;
    }
    crypto_keychain peer_certificate_encoder;
    binary_t peer_certificate_der;
    ret = peer_certificate_encoder.write_der(peer_certificate.get(), peer_certificate_der);
    _test_case.test(ret, __FUNCTION__, "encode the peer leaf certificate");
    if (errorcode_t::success != ret) {
        return;
    }

    // Exercise the actual CertificateVerify handshake reader, not only verify_certverify().
    const auto make_wire_message = [&](const binary_t& wire_signature) -> binary_t {
        binary_stream message_builder;
        message_builder.set_endian(true)
            .append(static_cast<uint8>(tls_handshake_type_t::certificate_verify))
            .append24(t_narrow_cast<uint32>(2 * sizeof(uint16) + wire_signature.size()))
            .append(static_cast<uint16>(scheme))
            .append(t_narrow_cast<uint16>(wire_signature.size()))
            .append(wire_signature);
        return message_builder.get();
    };

    tls_session wire_valid_verifier;
    wire_valid_verifier.get_tls_protection().set_tls_version(tls1_3);
    wire_valid_verifier.get_tls_protection().get_protection_context().add_signature_algorithm(expected_scheme);
    wire_valid_verifier.update_session_statuses(session_status_server_hello | session_status_server_cert);
    wire_valid_verifier.set_tls13_peer_certificate_chain(from_server, {peer_certificate_der});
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
    wire_verifier.update_session_statuses(session_status_server_hello | session_status_server_cert);
    wire_verifier.set_tls13_peer_certificate_chain(from_server, {peer_certificate_der});
    binary_t tampered_wire_message = make_wire_message(tampered_signature);
    wire_pos = 0;
    parsed = tls_handshake::read(&wire_verifier, from_server, tampered_wire_message.data(), tampered_wire_message.size(), wire_pos);
    _test_case.assert(nullptr == parsed, __FUNCTION__, "reject modified signature through CertificateVerify reader");
    std::set<tls_alertdesc_t> wire_fatal_alerts;
    size_t wire_fatal_alert_count = 0;
    wire_fatal_alert_count = test_collect_fatal_alerts(wire_verifier, from_server, wire_fatal_alerts);
    _test_case.assert(wire_fatal_alert_count == 1 && wire_fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decrypt_error}, __FUNCTION__,
                      "CertificateVerify reader queues exactly one fatal decrypt_error");
}

void test_tls13_certificate_verify_rejects_before_server_hello() {
    // Scenario under test: a server CertificateVerify arrives before ServerHello, or is locally serialized in that state.
    // Action: parse a minimal TLS 1.3 CertificateVerify and attempt the same message as a local write after ClientHello only.
    // Expected: the peer message queues fatal unexpected_message; the local write returns invalid_parameter without an alert or state reset.
    _test_case.begin("TLS 1.3 CertificateVerify rejects before ServerHello");

    tls_session read_session;
    read_session.get_tls_protection().set_tls_version(tls1_3);
    read_session.update_session_status(session_status_client_hello);

    binary_stream message_builder;
    message_builder.set_endian(true).append(static_cast<uint8>(tls_handshake_type_t::certificate_verify)).append24(uint32(0));
    const binary_t& message = message_builder.get();

    size_t pos = 0;
    tls_handshake* parsed = tls_handshake::read(&read_session, from_server, message.data(), message.size(), pos);
    _test_case.assert(nullptr == parsed, __FUNCTION__, "reject peer CertificateVerify before ServerHello");
    if (nullptr != parsed) {
        parsed->release();
    }

    std::set<tls_alertdesc_t> read_alerts;
    size_t read_alert_count = test_collect_fatal_alerts(read_session, from_server, read_alerts);
    _test_case.assert(1 == read_alert_count && read_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                      "queue exactly one fatal unexpected_message for premature peer CertificateVerify");
    _test_case.assert(0 == read_session.get_session_status(), __FUNCTION__, "terminate peer handshake after premature CertificateVerify");

    tls_session write_session;
    write_session.get_tls_protection().set_tls_version(tls1_3);
    write_session.update_session_status(session_status_client_hello);

    tls_handshake_certificate_verify write_handshake(&write_session);
    binary_t serialized;
    return_t write_ret = write_handshake.write(from_server, serialized);
    _test_case.assert(errorcode_t::invalid_parameter == write_ret, __FUNCTION__, "reject local CertificateVerify serialization before ServerHello");
    _test_case.assert(serialized.empty(), __FUNCTION__, "do not emit a premature CertificateVerify");
    std::set<tls_alertdesc_t> write_alerts;
    size_t write_alert_count = test_collect_fatal_alerts(write_session, from_server, write_alerts);
    _test_case.assert(0 == write_alert_count && write_alerts.empty(), __FUNCTION__, "do not queue a peer-facing alert for local serialization failure");
    _test_case.assert(session_status_client_hello == write_session.get_session_status(), __FUNCTION__, "preserve local handshake state after serialization failure");
}

void test_tls12_certificate_verify_requires_client_key_exchange() {
    // Scenario: A TLS 1.2 client CertificateVerify is received or serialized before ClientKeyExchange.
    // Action: Provide all earlier server-flight and client-certificate status bits, but omit ClientKeyExchange.
    // Expected: Reject the peer message with unexpected_message and reject local serialization without alert or state mutation.
    _test_case.begin("TLS 1.2 CertificateVerify requires ClientKeyExchange");

    const uint32 prior_status = session_status_client_hello | session_status_server_hello | session_status_server_cert | session_status_server_key_exchange |
                                session_status_server_hello_done | session_status_client_cert;

    tls_session read_session;
    read_session.set_type(session_type_t::tls);
    read_session.get_tls_protection().set_tls_version(tls1_2);
    read_session.update_session_statuses(prior_status);

    binary_stream message_builder;
    message_builder.set_endian(true).append(static_cast<uint8>(tls_handshake_type_t::certificate_verify)).append24(uint32(0));
    const binary_t& message = message_builder.get();

    size_t pos = 0;
    tls_handshake* parsed = tls_handshake::read(&read_session, from_client, message.data(), message.size(), pos);
    _test_case.assert(nullptr == parsed, __FUNCTION__, "reject peer CertificateVerify before ClientKeyExchange");
    if (nullptr != parsed) {
        parsed->release();
    }
    std::set<tls_alertdesc_t> read_alerts;
    size_t read_alert_count = test_collect_fatal_alerts(read_session, from_client, read_alerts);
    _test_case.assert(1 == read_alert_count && read_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                      "queue exactly one fatal unexpected_message for premature peer CertificateVerify");
    _test_case.assert(0 == read_session.get_session_status(), __FUNCTION__, "terminate peer handshake after premature CertificateVerify");

    tls_session write_session;
    write_session.set_type(session_type_t::tls);
    write_session.get_tls_protection().set_tls_version(tls1_2);
    write_session.update_session_statuses(prior_status);

    tls_handshake_certificate_verify write_handshake(&write_session);
    binary_t serialized;
    return_t write_ret = write_handshake.write(from_client, serialized);
    _test_case.assert(errorcode_t::invalid_parameter == write_ret, __FUNCTION__, "reject local CertificateVerify before ClientKeyExchange");
    _test_case.assert(serialized.empty(), __FUNCTION__, "do not emit a premature CertificateVerify");
    std::set<tls_alertdesc_t> write_alerts;
    size_t write_alert_count = test_collect_fatal_alerts(write_session, from_client, write_alerts);
    _test_case.assert(0 == write_alert_count && write_alerts.empty(), __FUNCTION__, "do not queue an alert for local serialization failure");
    _test_case.assert(prior_status == write_session.get_session_status(), __FUNCTION__, "preserve local handshake state after serialization failure");
}

void test_tls12_certificate_verify_signature_policy() {
    // Scenario under test: a TLS 1.2 server receives a client CertificateVerify.
    // Action: exercise deprecated MD5/SHA-1, an unoffered scheme, a key mismatch, and an offered RSA/SHA-256 signature.
    // Expected: reject policy violations with fatal illegal_parameter before cryptographic verification and accept the valid offered signature.
    _test_case.begin("TLS 1.2 CertificateVerify enforces RFC 9155 and CertificateRequest offer");

    EVP_PKEY_CTX_ptr keygen(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
    EVP_PKEY_ptr pkey;
    EVP_PKEY* generated_key = nullptr;
    bool key_generated = (nullptr != keygen) && (1 == EVP_PKEY_keygen_init(keygen.get())) && (1 == EVP_PKEY_CTX_set_rsa_keygen_bits(keygen.get(), 2048)) &&
                         (1 == EVP_PKEY_keygen(keygen.get(), &generated_key));
    pkey.reset(generated_key);
    _test_case.assert(key_generated, __FUNCTION__, "generate RSA test key");
    if (false == key_generated) {
        return;
    }

    const auto verify_rejected_scheme = [&](tls_sigscheme_t scheme, const char* label) -> void {
        tls_session verifier;
        verifier.set_type(session_type_t::tls);
        verifier.get_tls_protection().set_tls_version(tls1_2);
        verifier.get_tls_protection().get_protection_context().add_certificate_request_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha256);
        testable_tls_handshake_certificate_verify handshake(&verifier);
        return_t ret = handshake.verify_for_test(pkey.get(), from_client, scheme, binary_t{0x01});
        _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "%s: reject before signature verification", label);
        std::set<tls_alertdesc_t> alerts;
        size_t count = test_collect_fatal_alerts(verifier, from_client, alerts);
        _test_case.assert((1 == count) && (alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}), __FUNCTION__,
                          "%s: queue exactly fatal illegal_parameter", label);
    };

    verify_rejected_scheme(tls_sigscheme_t::rsa_pkcs1_sha1, "reject RSA/SHA-1");
    verify_rejected_scheme(tls_sigscheme_t::ecdsa_sha1, "reject ECDSA/SHA-1");
    verify_rejected_scheme(static_cast<tls_sigscheme_t>(0x0101), "reject RSA/MD5");
    verify_rejected_scheme(tls_sigscheme_t::rsa_pkcs1_sha384, "reject a scheme not offered in CertificateRequest");
    verify_rejected_scheme(tls_sigscheme_t::ecdsa_secp256r1_sha256, "reject a scheme incompatible with the RSA certificate key");

    // RFC 9155 applies to DTLS 1.2 as well as TLS 1.2.
    {
        tls_session verifier;
        verifier.set_type(session_type_t::dtls);
        verifier.get_tls_protection().set_tls_version(dtls1_2);
        verifier.get_tls_protection().get_protection_context().add_certificate_request_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha256);
        testable_tls_handshake_certificate_verify handshake(&verifier);
        return_t ret = handshake.verify_for_test(pkey.get(), from_client, tls_sigscheme_t::rsa_pkcs1_sha1, binary_t{0x01});
        _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject SHA-1 CertificateVerify in DTLS 1.2");
        std::set<tls_alertdesc_t> alerts;
        size_t count = test_collect_fatal_alerts(verifier, from_client, alerts);
        _test_case.assert((1 == count) && (alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}), __FUNCTION__,
                          "queue fatal illegal_parameter for DTLS 1.2 SHA-1 CertificateVerify");
    }

    // A TLS 1.2 CertificateRequest without signature_algorithms does not
    // authorize an arbitrary SHA-2 scheme; the legacy default is SHA-1.
    {
        tls_session verifier;
        verifier.set_type(session_type_t::tls);
        verifier.get_tls_protection().set_tls_version(tls1_2);
        testable_tls_handshake_certificate_verify handshake(&verifier);
        return_t ret = handshake.verify_for_test(pkey.get(), from_client, tls_sigscheme_t::rsa_pkcs1_sha256, binary_t{0x01});
        _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject CertificateVerify when CertificateRequest offered no signature scheme");
        std::set<tls_alertdesc_t> alerts;
        size_t count = test_collect_fatal_alerts(verifier, from_client, alerts);
        _test_case.assert((1 == count) && (alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}), __FUNCTION__,
                          "report missing CertificateRequest offer with illegal_parameter");
    }

    // A client must not generate a deprecated signature even if a peer
    // incorrectly includes SHA-1 in its TLS 1.2 CertificateRequest.
    {
        tls_session deprecated_signer;
        deprecated_signer.set_type(session_type_t::tls);
        deprecated_signer.get_tls_protection().set_tls_version(tls1_2);
        deprecated_signer.get_tls_protection().get_protection_context().add_certificate_request_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha1);
        testable_tls_handshake_certificate_verify handshake(&deprecated_signer);
        tls_sigscheme_t deprecated_scheme = tls_sigscheme_t::unknown;
        binary_t deprecated_signature;
        return_t deprecated_ret = handshake.sign_for_test(pkey.get(), from_client, deprecated_scheme, deprecated_signature);
        _test_case.assert(errorcode_t::not_supported == deprecated_ret, __FUNCTION__, "do not generate an outbound SHA-1 CertificateVerify");
        _test_case.assert(tls_sigscheme_t::unknown == deprecated_scheme && deprecated_signature.empty(), __FUNCTION__, "emit no deprecated scheme or signature");
    }

    // Verify a real signature to ensure the new policy gate preserves a valid,
    // offered TLS 1.2 scheme and does not interfere with cryptographic checking.
    tls_session signer;
    signer.set_type(session_type_t::tls);
    signer.get_tls_protection().set_tls_version(tls1_2);
    signer.get_tls_protection().get_protection_context().add_certificate_request_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha256);
    testable_tls_handshake_certificate_verify signing_handshake(&signer);
    tls_sigscheme_t scheme = tls_sigscheme_t::unknown;
    binary_t signature;
    return_t ret = signing_handshake.sign_for_test(pkey.get(), from_client, scheme, signature);
    _test_case.test(ret, __FUNCTION__, "create an offered RSA/SHA-256 client CertificateVerify signature");
    _test_case.assert(tls_sigscheme_t::rsa_pkcs1_sha256 == scheme, __FUNCTION__, "select the offered RSA/SHA-256 scheme");
    if (errorcode_t::success != ret) {
        return;
    }

    ret = signing_handshake.verify_for_test(pkey.get(), from_client, scheme, signature);
    _test_case.test(ret, __FUNCTION__, "accept a valid offered RSA/SHA-256 CertificateVerify signature");
    std::set<tls_alertdesc_t> valid_alerts;
    size_t valid_alert_count = test_collect_fatal_alerts(signer, from_client, valid_alerts);
    _test_case.assert((0 == valid_alert_count) && valid_alerts.empty(), __FUNCTION__, "do not queue a fatal alert for a valid offered signature");
}
