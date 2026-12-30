/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_certificate_verify.cpp
 * @author GPT
 * @desc   TLS server Certificate identity selection, CertificateVerify signature policy, and TLS 1.2 compatibility tests.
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

class testable_tls_handshake_certificate_writer : public tls_handshake_certificate {
   public:
    explicit testable_tls_handshake_certificate_writer(tls_session* session) : tls_handshake_certificate(session) {}
    return_t write_for_test(tls_direction_t dir, binary_t& body) { return do_write_body(dir, body); }
};

class testable_tls_handshake_certificate_reader : public tls_handshake_certificate {
   public:
    explicit testable_tls_handshake_certificate_reader(tls_session* session) : tls_handshake_certificate(session) {}

    // Certificate parsing is the subject of these tests. The production
    // transcript update is exercised by the handshake-flow tests and requires
    // a fully initialized transcript context.
    return_t do_postprocess(tls_direction_t, tls_io_operation_t, const byte_t*, size_t) override { return errorcode_t::success; }

    return_t read_for_test(tls_direction_t dir, const std::vector<binary_t>& certificates) {
        binary_stream certificate_list_builder;
        certificate_list_builder.set_endian(true);
        for (const auto& certificate : certificates) {
            certificate_list_builder.append24(t_narrow_cast<uint32>(certificate.size())).append(certificate).append(uint16(0));
        }

        binary_t certificate_list = certificate_list_builder.get();
        binary_stream body_builder;
        body_builder.set_endian(true).append(uint8(0)).append24(t_narrow_cast<uint32>(certificate_list.size())).append(certificate_list);
        binary_t body = body_builder.get();

        binary_stream message_builder;
        message_builder.set_endian(true).append(static_cast<uint8>(tls_handshake_type_t::certificate)).append24(t_narrow_cast<uint32>(body.size())).append(body);
        binary_t message = message_builder.get();

        auto session = get_session();
        session->set_type(session_type_t::tls);
        session->get_tls_protection().set_tls_version(tls1_3);
        session->update_session_statuses(session_status_client_hello | session_status_server_hello | session_status_encrypted_extensions);
        if (from_client == dir) {
            session->get_keyvalue().set(session_tls13_main_handshake_certificate_request, 1);
        }
        size_t pos = 0;
        return read(dir, message.data(), message.size(), pos);
    }
};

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

static bool test_parse_tls13_server_certificate(const binary_t& body, X509_ptr& certificate) {
    if (body.size() < 7) {
        return false;
    }

    size_t pos = 0;
    const size_t request_context_len = body[pos++];
    if (request_context_len > body.size() - pos || body.size() - pos - request_context_len < 6) {
        return false;
    }
    pos += request_context_len;

    const uint32 certificates_len = (static_cast<uint32>(body[pos]) << 16) | (static_cast<uint32>(body[pos + 1]) << 8) | body[pos + 2];
    pos += 3;
    if ((certificates_len < 5) || (certificates_len > body.size() - pos)) {
        return false;
    }

    const uint32 certificate_len = (static_cast<uint32>(body[pos]) << 16) | (static_cast<uint32>(body[pos + 1]) << 8) | body[pos + 2];
    pos += 3;
    if ((0 == certificate_len) || (certificate_len > certificates_len - 5) || (certificate_len > body.size() - pos)) {
        return false;
    }

    const unsigned char* cursor = body.data() + pos;
    certificate.reset(d2i_X509(nullptr, &cursor, certificate_len));
    return certificate && (cursor == body.data() + pos + certificate_len);
}

static return_t test_tls13_registered_identity(tls_sigscheme_t expected_scheme, crypto_kty_t expected_type, const std::vector<tls_sigscheme_t>& offered,
                                               bool verify_signature, const char* label) {
    return_t ret = errorcode_t::success;
    tls_session session;
    session.get_tls_protection().set_tls_version(tls1_3);
    auto& context = session.get_tls_protection().get_protection_context();
    for (const auto scheme : offered) {
        context.add_signature_algorithm(scheme);
    }
    // Certificate signatures are negotiated independently from CertificateVerify.
    // The ECDSA fixture uses a P-384 leaf key and an ECDSA/SHA-384 issuer
    // signature; RSA and RSA-PSS fixtures retain their corresponding issuer schemes.
    context.add_certificate_signature_algorithm(tls_sigscheme_t::ecdsa_secp384r1_sha384);
    context.add_certificate_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha256);
    context.add_certificate_signature_algorithm(tls_sigscheme_t::rsa_pss_rsae_sha256);
    context.add_certificate_signature_algorithm(tls_sigscheme_t::rsa_pss_pss_sha256);
    context.add_certificate_signature_algorithm(expected_scheme);
    context.set_certificate_signature_algorithms_offered(true);

    testable_tls_handshake_certificate_writer certificate_writer(&session);
    binary_t certificate_body;
    ret = certificate_writer.write_for_test(from_server, certificate_body);
    _test_case.test(ret, __FUNCTION__, "%s: serialize the selected TLS 1.3 Certificate", label);
    if (errorcode_t::success != ret) {
        return ret;
    }

    auto identity = session.get_tls13_server_signature_identity();
    _test_case.assert(static_cast<bool>(identity), __FUNCTION__, "%s: cache one selected server identity", label);
    if (!identity) {
        return errorcode_t::handshake_failure;
    }
    if (!identity->certificate || !identity->private_key) {
        return errorcode_t::missing_certificate;
    }
    _test_case.assert(identity->scheme == expected_scheme, __FUNCTION__, "%s: select the offered SignatureScheme", label);
    if (kty_unknown != expected_type) {
        _test_case.assert(identity->key_type == expected_type, __FUNCTION__, "%s: select the credential's exact key type", label);
    }

    X509_ptr emitted_certificate;
    const bool certificate_parsed = test_parse_tls13_server_certificate(certificate_body, emitted_certificate);
    _test_case.assert(certificate_parsed, __FUNCTION__, "%s: parse the leaf certificate from the emitted Certificate message", label);
    if (false == certificate_parsed) {
        return errorcode_t::bad_format;
    }
    _test_case.assert(0 == X509_cmp(emitted_certificate.get(), identity->certificate.get()), __FUNCTION__,
                      "%s: Certificate uses the leaf certificate from the cached identity", label);

    if (false == verify_signature) {
        return ret;
    }

    testable_tls_handshake_certificate_verify verify_writer(&session);
    binary_t verify_body;
    ret = verify_writer.write_for_test(from_server, verify_body);
    _test_case.test(ret, __FUNCTION__, "%s: serialize CertificateVerify with the cached identity", label);
    if (errorcode_t::success != ret) {
        return ret;
    }
    if (verify_body.size() < 4) {
        return errorcode_t::bad_format;
    }

    const tls_sigscheme_t emitted_scheme = static_cast<tls_sigscheme_t>((static_cast<uint16>(verify_body[0]) << 8) | verify_body[1]);
    const uint16 signature_len = (static_cast<uint16>(verify_body[2]) << 8) | verify_body[3];
    if ((verify_body.size() != (static_cast<size_t>(4) + signature_len)) || (emitted_scheme != expected_scheme)) {
        _test_case.assert(false, __FUNCTION__, "%s: CertificateVerify emits the same selected SignatureScheme", label);
        return errorcode_t::bad_format;
    }

    binary_t signature(verify_body.begin() + 4, verify_body.end());
    EVP_PKEY_ptr public_key(X509_get_pubkey(emitted_certificate.get()));
    if (!public_key) {
        return errorcode_t::bad_format;
    }

    ret = verify_writer.verify_for_test(public_key.get(), from_server, emitted_scheme, signature);
    _test_case.test(ret, __FUNCTION__, "%s: emitted CertificateVerify verifies with the emitted Certificate public key", label);
    return ret;
}

void test_tls13_server_identity_selects_registered_credential_variants() {
    // Scenario: Trial registers multiple server credentials under the same KIDs.
    // Action: offer schemes in an order that differs from registration order and serialize Certificate/CertificateVerify.
    // Expected: select the credential matching the first usable offered scheme and reuse the exact identity for both messages.
    _test_case.begin("TLS 1.3 server identity selection preserves multi-algorithm Trial registrations");

    auto tlsadvisor = tls_advisor::get_instance();
    auto& registered = tlsadvisor->get_certs();
    const size_t initial_registered_count = registered.size();

    // Re-loading the same Trial certificate replaces its same-KID/same-NID public and private entries.
    return_t reload_ret = load_certificate("server-p-384.crt", "server-p-384.key", nullptr);
    _test_case.test(reload_ret, __FUNCTION__, "reload the same ECDSA Trial identity");
    _test_case.assert(initial_registered_count == registered.size(), __FUNCTION__, "same-type Trial registration replaces rather than appends duplicates");

    crypto_key loaded_certificates;
    crypto_keychain certificate_loader;
    return_t cert_ret = certificate_loader.load_file(&loaded_certificates, key_certfile, "server-p-384.crt", keydesc("single-cert"));
    _test_case.test(cert_ret, __FUNCTION__, "load one certificate into a local crypto_key");
    const size_t loaded_certificate_count = loaded_certificates.size();
    cert_ret = certificate_loader.load_file(&loaded_certificates, key_certfile, "server-p-384.crt", keydesc("single-cert"));
    _test_case.test(cert_ret, __FUNCTION__, "reload the same certificate into a local crypto_key");
    _test_case.assert((1 == loaded_certificate_count) && (loaded_certificate_count == loaded_certificates.size()), __FUNCTION__,
                      "crypto_keychain::load_cert replaces the same KID and NID");

    // Other algorithm types registered under the same server KIDs must remain available.
    _test_case.assert(nullptr != registered.find(KID_TLS_SERVER_CERTIFICATE_PRIVATE, kty_rsa, crypto_use_t::use_sig), __FUNCTION__,
                      "preserve RSA registration while replacing ECDSA");
    _test_case.assert(nullptr != registered.find(KID_TLS_SERVER_CERTIFICATE_PRIVATE, kty_rsapss, crypto_use_t::use_sig), __FUNCTION__,
                      "preserve RSA-PSS registration while replacing ECDSA");
    _test_case.assert(nullptr != registered.find(KID_TLS_SERVER_CERTIFICATE_PRIVATE, kty_ec, crypto_use_t::use_sig), __FUNCTION__,
                      "retain ECDSA registration after replacement");
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    _test_case.assert(nullptr != registered.find(KID_TLS_SERVER_CERTIFICATE_PRIVATE, kty_mldsa, crypto_use_t::use_sig), __FUNCTION__,
                      "preserve ML-DSA registration while replacing ECDSA");
    _test_case.assert(nullptr != registered.find(KID_TLS_SERVER_CERTIFICATE_PRIVATE, kty_slhdsa, crypto_use_t::use_sig), __FUNCTION__,
                      "preserve SLH-DSA registration while replacing ECDSA");
#endif

    const size_t registered_count = registered.size();

    // The sample TLS runner registers RSA, RSA-PSS, and ECDSA credentials on all supported
    // OpenSSL versions, with ML-DSA and SLH-DSA added when OpenSSL 3.5+ is available.
    auto advisor = crypto_advisor::get_instance();
    const auto select_registered_scheme = [&](crypto_kty_t key_type) -> tls_sigscheme_t {
        tls_sigscheme_t selected_scheme = tls_sigscheme_t::unknown;
        registered.for_each([&](const crypto_key_object* item, void*) -> void {
            if ((tls_sigscheme_t::unknown != selected_scheme) || (nullptr == item)) {
                return;
            }
            const auto& desc = item->get_desc();
            if ((desc.get_kid_str() != KID_TLS_SERVER_CERTIFICATE_PRIVATE) || (0 == (desc.get_use() & crypto_use_t::use_sig))) {
                return;
            }
            hint_advisor_t key_hint;
            advisor->hintof_pkey(item->get_pkey(), key_hint);
            if (key_hint.kty != key_type) {
                return;
            }
            auto scheme_hint = advisor->hintof_sig_nid(key_hint.nid);
            if (scheme_hint) {
                selected_scheme = scheme_hint->scheme;
            }
        });
        return selected_scheme;
    };

    const tls_sigscheme_t ecdsa_scheme = select_registered_scheme(kty_ec);
    _test_case.assert(tls_sigscheme_t::unknown != ecdsa_scheme, __FUNCTION__, "load and retain an ECDSA server credential");
    if (tls_sigscheme_t::unknown != ecdsa_scheme) {
        test_tls13_registered_identity(ecdsa_scheme, kty_ec, {ecdsa_scheme, tls_sigscheme_t::rsa_pss_rsae_sha256}, true,
                                       "ECDSA offer wins even though RSA was registered first");
    }
    test_tls13_registered_identity(tls_sigscheme_t::rsa_pss_pss_sha256, kty_rsapss, {tls_sigscheme_t::rsa_pss_pss_sha256, ecdsa_scheme}, true,
                                   "RSASSA-PSS key selects the PSS-PSS scheme");
    test_tls13_registered_identity(tls_sigscheme_t::rsa_pss_rsae_sha256, kty_rsa, {tls_sigscheme_t::rsa_pkcs1_sha256, tls_sigscheme_t::rsa_pss_rsae_sha256}, true,
                                   "TLS 1.3 skips RSA-PKCS1.5 and selects RSAE-PSS");

    if (tls_sigscheme_t::unknown != ecdsa_scheme) {
        tls_session ecdsa_session;
        tls_session pss_session;
        ecdsa_session.get_tls_protection().set_tls_version(tls1_3);
        pss_session.get_tls_protection().set_tls_version(tls1_3);
        auto& ecdsa_context = ecdsa_session.get_tls_protection().get_protection_context();
        ecdsa_context.add_signature_algorithm(ecdsa_scheme);
        ecdsa_context.add_certificate_signature_algorithm(tls_sigscheme_t::ecdsa_secp384r1_sha384);
        ecdsa_context.set_certificate_signature_algorithms_offered(true);
        auto& pss_context = pss_session.get_tls_protection().get_protection_context();
        pss_context.add_signature_algorithm(tls_sigscheme_t::rsa_pss_pss_sha256);
        pss_context.add_certificate_signature_algorithm(tls_sigscheme_t::rsa_pss_pss_sha256);
        pss_context.add_certificate_signature_algorithm(tls_sigscheme_t::rsa_pss_rsae_sha256);
        pss_context.add_certificate_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha256);
        pss_context.set_certificate_signature_algorithms_offered(true);

        testable_tls_handshake_certificate_writer ecdsa_writer(&ecdsa_session);
        testable_tls_handshake_certificate_writer pss_writer(&pss_session);
        binary_t ecdsa_body;
        binary_t pss_body;
        const return_t ecdsa_ret = ecdsa_writer.write_for_test(from_server, ecdsa_body);
        const return_t pss_ret = pss_writer.write_for_test(from_server, pss_body);
        _test_case.test(ecdsa_ret, __FUNCTION__, "select the ECDSA identity for the first TLS Session");
        _test_case.test(pss_ret, __FUNCTION__, "select the RSA-PSS identity for the second TLS Session");
        auto ecdsa_identity = ecdsa_session.get_tls13_server_signature_identity();
        auto pss_identity = pss_session.get_tls13_server_signature_identity();
        _test_case.assert(ecdsa_identity && (ecdsa_identity->scheme == ecdsa_scheme), __FUNCTION__, "retain the first Session's ECDSA identity");
        _test_case.assert(pss_identity && (pss_identity->scheme == tls_sigscheme_t::rsa_pss_pss_sha256), __FUNCTION__, "retain the second Session's RSA-PSS identity");
        _test_case.assert(ecdsa_session.get_tls13_server_signature_identity() == ecdsa_identity, __FUNCTION__,
                          "selecting another Session's identity does not replace the first Session cache");
    }

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    const tls_sigscheme_t mldsa_scheme = select_registered_scheme(kty_mldsa);
    _test_case.assert(tls_sigscheme_t::unknown != mldsa_scheme, __FUNCTION__, "load and retain an ML-DSA server credential");
    if (tls_sigscheme_t::unknown != mldsa_scheme) {
        test_tls13_registered_identity(mldsa_scheme, kty_mldsa, {mldsa_scheme}, true, "select and use the registered ML-DSA parameter set");
    }

    const tls_sigscheme_t slhdsa_scheme = select_registered_scheme(kty_slhdsa);
    _test_case.assert(tls_sigscheme_t::unknown != slhdsa_scheme, __FUNCTION__, "load and retain an SLH-DSA server credential");
    if (tls_sigscheme_t::unknown != slhdsa_scheme) {
        test_tls13_registered_identity(slhdsa_scheme, kty_slhdsa, {slhdsa_scheme}, true, "select and use the registered SLH-DSA parameter set");
    }
#endif

    if (tls_sigscheme_t::unknown != ecdsa_scheme) {
        // Fatal reset drops only the selected per-session identity; global registrations remain available.
        tls_session reset_session;
        reset_session.get_tls_protection().set_tls_version(tls1_3);
        auto& reset_context = reset_session.get_tls_protection().get_protection_context();
        reset_context.add_signature_algorithm(ecdsa_scheme);
        reset_context.add_certificate_signature_algorithm(tls_sigscheme_t::ecdsa_secp384r1_sha384);
        reset_context.set_certificate_signature_algorithms_offered(true);
        testable_tls_handshake_certificate_writer reset_writer(&reset_session);
        binary_t reset_body;
        return_t reset_ret = reset_writer.write_for_test(from_server, reset_body);
        _test_case.test(reset_ret, __FUNCTION__, "select an identity before testing reset cleanup");
        _test_case.assert(static_cast<bool>(reset_session.get_tls13_server_signature_identity()), __FUNCTION__, "publish the selected identity before reset");
        reset_session.reset_session_status();
        _test_case.assert(false == static_cast<bool>(reset_session.get_tls13_server_signature_identity()), __FUNCTION__,
                          "fatal reset releases only the selected identity");
        _test_case.assert(registered_count == registered.size(), __FUNCTION__, "fatal reset preserves the configured global credential registrations");
        reset_context.add_signature_algorithm(ecdsa_scheme);
        reset_context.add_certificate_signature_algorithm(tls_sigscheme_t::ecdsa_secp384r1_sha384);
        reset_context.set_certificate_signature_algorithms_offered(true);
        binary_t reselected_body;
        reset_ret = reset_writer.write_for_test(from_server, reselected_body);
        _test_case.test(reset_ret, __FUNCTION__, "select a fresh identity after fatal reset");
        _test_case.assert(static_cast<bool>(reset_session.get_tls13_server_signature_identity()), __FUNCTION__, "publish a new selected identity after reset");
    }
}

static EVP_PKEY_ptr test_generate_tls13_chain_key() {
    EVP_PKEY_CTX_ptr keygen(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
    EVP_PKEY* generated_key = nullptr;
    if ((nullptr == keygen.get()) || (1 != EVP_PKEY_keygen_init(keygen.get())) || (1 != EVP_PKEY_CTX_set_rsa_keygen_bits(keygen.get(), 2048)) ||
        (1 != EVP_PKEY_keygen(keygen.get(), &generated_key))) {
        return EVP_PKEY_ptr();
    }
    return EVP_PKEY_ptr(generated_key);
}

static bool test_add_tls13_chain_extension(X509* certificate, int nid, const char* value) {
    if ((nullptr == certificate) || (nullptr == value)) {
        return false;
    }
    X509_EXTENSION* extension = X509V3_EXT_conf_nid(nullptr, nullptr, nid, const_cast<char*>(value));
    if (nullptr == extension) {
        return false;
    }
    const int added = X509_add_ext(certificate, extension, -1);
    X509_EXTENSION_free(extension);
    return 1 == added;
}

static X509_ptr test_create_tls13_chain_certificate(EVP_PKEY* subject_key, X509* issuer, EVP_PKEY* issuer_key, const char* common_name, long serial, bool is_ca,
                                                    bool key_cert_sign) {
    X509_ptr certificate(X509_new());
    if ((nullptr == certificate.get()) || (nullptr == subject_key)) {
        return X509_ptr();
    }
    if ((1 != X509_set_version(certificate.get(), 2)) || (1 != ASN1_INTEGER_set(X509_get_serialNumber(certificate.get()), serial)) ||
        (nullptr == X509_gmtime_adj(X509_getm_notBefore(certificate.get()), -60)) || (nullptr == X509_gmtime_adj(X509_getm_notAfter(certificate.get()), 3600)) ||
        (1 != X509_set_pubkey(certificate.get(), subject_key))) {
        return X509_ptr();
    }

    X509_NAME* subject_name = X509_NAME_new();
    if ((nullptr == subject_name) ||
        (1 != X509_NAME_add_entry_by_txt(subject_name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(common_name), -1, -1, 0)) ||
        (1 != X509_set_subject_name(certificate.get(), subject_name))) {
        X509_NAME_free(subject_name);
        return X509_ptr();
    }
    X509_NAME_free(subject_name);
    const X509_NAME* issuer_name = (nullptr != issuer) ? X509_get_subject_name(issuer) : X509_get_subject_name(certificate.get());
    EVP_PKEY* signing_key = (nullptr != issuer_key) ? issuer_key : subject_key;
    if ((nullptr == issuer_name) || (1 != X509_set_issuer_name(certificate.get(), issuer_name))) {
        return X509_ptr();
    }

    const char* basic_constraints = is_ca ? "critical,CA:TRUE" : "critical,CA:FALSE";
    const char* key_usage = key_cert_sign ? "critical,keyCertSign,cRLSign" : "critical,digitalSignature";
    if ((false == test_add_tls13_chain_extension(certificate.get(), NID_basic_constraints, basic_constraints)) ||
        (false == test_add_tls13_chain_extension(certificate.get(), NID_key_usage, key_usage)) || (X509_sign(certificate.get(), signing_key, EVP_sha256()) <= 0)) {
        return X509_ptr();
    }
    return certificate;
}

static return_t test_add_tls13_chain_certificate(crypto_key& keys, crypto_keychain& loader, X509* certificate, const char* kid) {
    if ((nullptr == certificate) || (nullptr == kid)) {
        return errorcode_t::invalid_parameter;
    }
    binary_t encoded;
    return_t ret = loader.write_der(certificate, encoded);
    if (errorcode_t::success == ret) {
        ret = loader.load_der(&keys, encoded.data(), encoded.size(), keydesc(std::string(kid), crypto_use_t::use_sig));
    }
    return ret;
}

void test_tls_server_certificate_requires_2048_bit_rsa_modulus() {
    // Scenario: server credentials include RSA keys below and at the RFC 9325 minimum.
    // Action: select TLS 1.2 / TLS 1.3 identities and serialize a deliberately pre-pinned TLS 1.3 identity.
    // Expected: never emit a server leaf with an RSA modulus below 2048 bits; accept the exact 2048-bit boundary and preserve non-RSA identities.
    _test_case.begin("TLS server Certificate requires an RSA modulus of at least 2048 bits");

    const auto generate_rsa_key = [](int bits) -> EVP_PKEY_ptr {
        EVP_PKEY_CTX_ptr keygen(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
        EVP_PKEY* generated = nullptr;
        if ((nullptr == keygen.get()) || (1 != EVP_PKEY_keygen_init(keygen.get())) || (1 != EVP_PKEY_CTX_set_rsa_keygen_bits(keygen.get(), bits)) ||
            (1 != EVP_PKEY_keygen(keygen.get(), &generated))) {
            return EVP_PKEY_ptr();
        }
        return EVP_PKEY_ptr(generated);
    };

    EVP_PKEY_ptr weak_key = generate_rsa_key(1024);
    EVP_PKEY_ptr minimum_key = generate_rsa_key(2048);
    _test_case.assert(weak_key && (1024 == EVP_PKEY_get_bits(weak_key.get())), __FUNCTION__, "generate a 1024-bit RSA key");
    _test_case.assert(minimum_key && (2048 == EVP_PKEY_get_bits(minimum_key.get())), __FUNCTION__, "generate the exact 2048-bit RSA boundary key");
    if ((nullptr == weak_key.get()) || (nullptr == minimum_key.get())) {
        return;
    }

    X509_ptr weak_certificate = test_create_tls13_chain_certificate(weak_key.get(), nullptr, nullptr, "TLS RSA 1024 server", 901, false, false);
    X509_ptr minimum_certificate = test_create_tls13_chain_certificate(minimum_key.get(), nullptr, nullptr, "TLS RSA 2048 server", 902, false, false);
    _test_case.assert(weak_certificate && minimum_certificate, __FUNCTION__, "create self-signed server leaf certificates");
    if ((nullptr == weak_certificate.get()) || (nullptr == minimum_certificate.get())) {
        return;
    }

    crypto_keychain loader;
    const auto add_identity = [&](tls_session& session, EVP_PKEY* key, X509* certificate) -> return_t {
        auto& keys = session.get_tls_protection().get_key();
        keys.add(key, KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
        return test_add_tls13_chain_certificate(keys, loader, certificate, KID_TLS_SERVER_CERTIFICATE_PUBLIC);
    };

    // TLS 1.2: a 1024-bit local RSA key must not win selection. A valid global
    // credential may be selected instead; if none exists, selection must fail.
    tls_session tls12_weak;
    tls12_weak.set_type(session_type_t::tls);
    tls12_weak.get_tls_protection().set_tls_version(tls1_2);
    tls12_weak.get_tls_protection().set_cipher_suite(0xc02f);  // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    tls12_weak.get_tls_protection().get_protection_context().add_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha256);
    return_t ret = add_identity(tls12_weak, weak_key.get(), weak_certificate.get());
    _test_case.test(ret, __FUNCTION__, "register the undersized TLS 1.2 RSA identity");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_signature_identity_t tls12_identity;
    ret = tls_advisor::get_instance()->select_tls12_server_signature_identity(&tls12_weak, tls12_identity);
    const bool tls12_weak_skipped =
        (errorcode_t::handshake_failure == ret) || ((errorcode_t::success == ret) && (nullptr != tls12_identity.private_key) &&
                                                    (EVP_PKEY_get_bits(tls12_identity.private_key) >= 2048) && (nullptr != tls12_identity.certificate));
    _test_case.assert(tls12_weak_skipped, __FUNCTION__, "skip the 1024-bit RSA credential in TLS 1.2");

    testable_tls_handshake_certificate_writer tls12_weak_writer(&tls12_weak);
    binary_t tls12_weak_body;
    const return_t tls12_weak_write_ret = tls12_weak_writer.write_for_test(from_server, tls12_weak_body);
    const bool tls12_weak_not_emitted =
        (errorcode_t::handshake_failure == tls12_weak_write_ret && tls12_weak_body.empty()) || (errorcode_t::success == tls12_weak_write_ret && tls12_weak_skipped);
    _test_case.assert(tls12_weak_not_emitted, __FUNCTION__, "do not serialize an undersized TLS 1.2 RSA server certificate");
    const size_t tls12_weak_alert_count = test_count_fatal_alert(tls12_weak, from_server, tls_alertdesc_t::handshake_failure);
    _test_case.assert((errorcode_t::handshake_failure == tls12_weak_write_ret && 1 == tls12_weak_alert_count) ||
                          (errorcode_t::success == tls12_weak_write_ret && 0 == tls12_weak_alert_count),
                      __FUNCTION__, "map TLS 1.2 credential rejection to exactly one fatal handshake_failure");

    // The exact minimum remains selectable for TLS 1.2.
    tls_session tls12_minimum;
    tls12_minimum.set_type(session_type_t::tls);
    tls12_minimum.get_tls_protection().set_tls_version(tls1_2);
    tls12_minimum.get_tls_protection().set_cipher_suite(0xc02f);
    tls12_minimum.get_tls_protection().get_protection_context().add_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha256);
    ret = add_identity(tls12_minimum, minimum_key.get(), minimum_certificate.get());
    _test_case.test(ret, __FUNCTION__, "register the 2048-bit TLS 1.2 RSA identity");
    if (errorcode_t::success != ret) {
        return;
    }
    tls_signature_identity_t tls12_minimum_identity;
    ret = tls_advisor::get_instance()->select_tls12_server_signature_identity(&tls12_minimum, tls12_minimum_identity);
    _test_case.assert((errorcode_t::success == ret) && (nullptr != tls12_minimum_identity.certificate) && (2048 == EVP_PKEY_get_bits(tls12_minimum_identity.private_key)),
                      __FUNCTION__, "accept the exact 2048-bit RSA minimum in TLS 1.2");
    testable_tls_handshake_certificate_writer tls12_minimum_writer(&tls12_minimum);
    binary_t tls12_minimum_body;
    ret = tls12_minimum_writer.write_for_test(from_server, tls12_minimum_body);
    _test_case.test(ret, __FUNCTION__, "serialize the exact 2048-bit TLS 1.2 server Certificate");
    _test_case.assert((errorcode_t::success == ret) && (false == tls12_minimum_body.empty()), __FUNCTION__, "emit the exact 2048-bit RSA certificate in TLS 1.2");

    // TLS 1.3 applies the same RSA-only floor to server identity selection.
    tls_session tls13_weak;
    tls13_weak.set_type(session_type_t::tls);
    tls13_weak.get_tls_protection().set_tls_version(tls1_3);
    tls13_weak.get_tls_protection().set_cipher_suite(0x1301);
    auto& tls13_weak_context = tls13_weak.get_tls_protection().get_protection_context();
    tls13_weak_context.add_signature_algorithm(tls_sigscheme_t::rsa_pss_rsae_sha256);
    tls13_weak_context.add_certificate_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha256);
    tls13_weak_context.set_certificate_signature_algorithms_offered(true);
    ret = add_identity(tls13_weak, weak_key.get(), weak_certificate.get());
    _test_case.test(ret, __FUNCTION__, "register the undersized TLS 1.3 RSA identity");
    if (errorcode_t::success != ret) {
        return;
    }

    std::shared_ptr<const tls13_server_signature_identity_t> tls13_weak_identity;
    ret = tls_advisor::get_instance()->select_tls13_server_signature_identity(&tls13_weak, tls13_weak_identity);
    bool tls13_weak_skipped = (errorcode_t::handshake_failure == ret);
    if ((errorcode_t::success == ret) && tls13_weak_identity && tls13_weak_identity->certificate) {
        crypto::EVP_PKEY_ptr selected_public_key(X509_get_pubkey(const_cast<X509*>(tls13_weak_identity->certificate.get())));
        tls13_weak_skipped = (nullptr != selected_public_key.get()) && (EVP_PKEY_get_bits(selected_public_key.get()) >= 2048);
    }
    _test_case.assert(tls13_weak_skipped, __FUNCTION__, "skip the 1024-bit RSA credential in TLS 1.3");

    testable_tls_handshake_certificate_writer tls13_weak_writer(&tls13_weak);
    binary_t tls13_weak_body;
    const return_t tls13_weak_write_ret = tls13_weak_writer.write_for_test(from_server, tls13_weak_body);
    bool tls13_weak_not_emitted = (errorcode_t::handshake_failure == tls13_weak_write_ret && tls13_weak_body.empty());
    if (errorcode_t::success == tls13_weak_write_ret) {
        X509_ptr emitted_weak;
        const bool parsed_weak = test_parse_tls13_server_certificate(tls13_weak_body, emitted_weak);
        crypto::EVP_PKEY_ptr emitted_weak_key(parsed_weak ? X509_get_pubkey(emitted_weak.get()) : nullptr);
        tls13_weak_not_emitted = parsed_weak && emitted_weak_key && (EVP_PKEY_get_bits(emitted_weak_key.get()) >= 2048);
    }
    _test_case.assert(tls13_weak_not_emitted, __FUNCTION__, "never serialize an undersized TLS 1.3 RSA server certificate");
    const size_t tls13_weak_alert_count = test_count_fatal_alert(tls13_weak, from_server, tls_alertdesc_t::handshake_failure);
    _test_case.assert((errorcode_t::handshake_failure == tls13_weak_write_ret && 1 == tls13_weak_alert_count) ||
                          (errorcode_t::success == tls13_weak_write_ret && 0 == tls13_weak_alert_count),
                      __FUNCTION__, "map TLS 1.3 credential rejection to exactly one fatal handshake_failure");

    // The exact minimum remains selectable for TLS 1.3.
    tls_session tls13_minimum;
    tls13_minimum.set_type(session_type_t::tls);
    tls13_minimum.get_tls_protection().set_tls_version(tls1_3);
    tls13_minimum.get_tls_protection().set_cipher_suite(0x1301);
    auto& tls13_minimum_context = tls13_minimum.get_tls_protection().get_protection_context();
    tls13_minimum_context.add_signature_algorithm(tls_sigscheme_t::rsa_pss_rsae_sha256);
    tls13_minimum_context.add_certificate_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha256);
    tls13_minimum_context.set_certificate_signature_algorithms_offered(true);
    ret = add_identity(tls13_minimum, minimum_key.get(), minimum_certificate.get());
    _test_case.test(ret, __FUNCTION__, "register the 2048-bit TLS 1.3 RSA identity");
    if (errorcode_t::success != ret) {
        return;
    }

    testable_tls_handshake_certificate_writer minimum_writer(&tls13_minimum);
    binary_t minimum_body;
    ret = minimum_writer.write_for_test(from_server, minimum_body);
    _test_case.test(ret, __FUNCTION__, "serialize the exact 2048-bit TLS 1.3 server Certificate");
    X509_ptr emitted_minimum;
    const bool minimum_parsed = test_parse_tls13_server_certificate(minimum_body, emitted_minimum);
    _test_case.assert(minimum_parsed, __FUNCTION__, "parse the emitted 2048-bit TLS 1.3 leaf");
    if (minimum_parsed) {
        crypto::EVP_PKEY_ptr emitted_key(X509_get_pubkey(emitted_minimum.get()));
        _test_case.assert(emitted_key && (2048 == EVP_PKEY_get_bits(emitted_key.get())), __FUNCTION__, "emit a leaf with exactly a 2048-bit RSA modulus");
    }

    // A pre-pinned TLS 1.3 identity must not bypass the serialization boundary.
    tls_session cached_weak;
    cached_weak.set_type(session_type_t::tls);
    cached_weak.get_tls_protection().set_tls_version(tls1_3);
    cached_weak.get_tls_protection().set_cipher_suite(0x1301);
    auto invalid_identity = std::make_shared<tls13_server_signature_identity_t>();
    invalid_identity->scheme = tls_sigscheme_t::rsa_pss_rsae_sha256;
    invalid_identity->key_type = kty_rsa;
    const bool cached_key_ref = (1 == EVP_PKEY_up_ref(weak_key.get()));
    const bool cached_certificate_ref = (1 == X509_up_ref(weak_certificate.get()));
    if (cached_key_ref && cached_certificate_ref) {
        invalid_identity->private_key = std::shared_ptr<const EVP_PKEY>(weak_key.get(), [](const EVP_PKEY* value) { EVP_PKEY_free(const_cast<EVP_PKEY*>(value)); });
        invalid_identity->certificate = std::shared_ptr<const X509>(weak_certificate.get(), [](const X509* value) { X509_free(const_cast<X509*>(value)); });
        invalid_identity->certificate_chain.emplace_back(invalid_identity->certificate);
        cached_weak.set_tls13_server_signature_identity(invalid_identity);

        testable_tls_handshake_certificate_writer cached_writer(&cached_weak);
        binary_t cached_body;
        ret = cached_writer.write_for_test(from_server, cached_body);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject an undersized RSA certificate in a pre-pinned identity");
        _test_case.assert(cached_body.empty(), __FUNCTION__, "emit no Certificate bytes for an undersized cached identity");
        _test_case.assert(1 == test_count_fatal_alert(cached_weak, from_server, tls_alertdesc_t::handshake_failure), __FUNCTION__,
                          "queue one fatal handshake_failure for the undersized cached identity");
    } else {
        if (cached_key_ref) {
            EVP_PKEY_free(weak_key.get());
        }
        if (cached_certificate_ref) {
            X509_free(weak_certificate.get());
        }
        _test_case.assert(false, __FUNCTION__, "retain the test key and certificate for cached-identity validation");
    }
}

static bool test_count_tls13_server_certificate_entries(const binary_t& body, size_t& count) {
    count = 0;
    if (body.size() < 4) {
        return false;
    }

    size_t pos = 0;
    const size_t context_size = body[pos++];
    if (context_size > (body.size() - pos)) {
        return false;
    }
    pos += context_size;
    if ((body.size() - pos) < 3) {
        return false;
    }

    const uint32 certificates_size = (static_cast<uint32>(body[pos]) << 16) | (static_cast<uint32>(body[pos + 1]) << 8) | body[pos + 2];
    pos += 3;
    if (certificates_size != (body.size() - pos)) {
        return false;
    }
    const size_t end = pos + certificates_size;
    while (pos < end) {
        if ((end - pos) < 5) {
            return false;
        }
        const uint32 certificate_size = (static_cast<uint32>(body[pos]) << 16) | (static_cast<uint32>(body[pos + 1]) << 8) | body[pos + 2];
        pos += 3;
        if ((0 == certificate_size) || ((end - pos) < 2) || (certificate_size > (end - pos - 2))) {
            return false;
        }
        pos += certificate_size;
        const uint16 extensions_size = (static_cast<uint16>(body[pos]) << 8) | body[pos + 1];
        pos += 2;
        if (extensions_size > (end - pos)) {
            return false;
        }
        pos += extensions_size;
        ++count;
    }
    return pos == end;
}

void test_tls13_server_certificate_chain_selection_and_policy() {
    // Scenario: a TLS 1.3 server identity has a leaf, intermediate CA, and separately registered root.
    // Action: build the issuer path from certificates in the Session store and select it under certificate-signature policy.
    // Expected: verify each issuer signature, send leaf then intermediate, omit the self-signed root, and reject incomplete or ambiguous paths.
    _test_case.begin("TLS 1.3 server certificate chain is issuer-verified and policy-filtered");

    auto root_key = test_generate_tls13_chain_key();
    auto intermediate_key = test_generate_tls13_chain_key();
    auto leaf_key = test_generate_tls13_chain_key();
    auto wrong_root_key = test_generate_tls13_chain_key();
    const bool keys_ready = root_key && intermediate_key && leaf_key && wrong_root_key;
    _test_case.assert(keys_ready, __FUNCTION__, "generate root, intermediate, leaf, and alternate issuer keys");
    if (false == keys_ready) {
        return;
    }

    auto root = test_create_tls13_chain_certificate(root_key.get(), nullptr, nullptr, "TLS-IG-45 Chain Root", 1, true, true);
    auto alternate_root = test_create_tls13_chain_certificate(root_key.get(), nullptr, nullptr, "TLS-IG-45 Chain Root", 2, true, true);
    auto wrong_root = test_create_tls13_chain_certificate(wrong_root_key.get(), nullptr, nullptr, "TLS-IG-45 Chain Root", 3, true, true);
    auto intermediate = test_create_tls13_chain_certificate(intermediate_key.get(), root.get(), root_key.get(), "TLS-IG-45 Intermediate", 4, true, true);
    auto leaf = test_create_tls13_chain_certificate(leaf_key.get(), intermediate.get(), intermediate_key.get(), "TLS-IG-45 Server", 5, false, false);
    auto non_ca_root = test_create_tls13_chain_certificate(root_key.get(), nullptr, nullptr, "TLS-IG-45 Chain Root", 6, false, false);
    auto root_without_cert_sign = test_create_tls13_chain_certificate(root_key.get(), nullptr, nullptr, "TLS-IG-45 Chain Root", 7, true, false);
    const bool certificates_ready = root && alternate_root && wrong_root && intermediate && leaf && non_ca_root && root_without_cert_sign;
    _test_case.assert(certificates_ready, __FUNCTION__, "create a three-certificate RSA chain and issuer alternatives");
    if (false == certificates_ready) {
        return;
    }

    const auto configure_session = [&](tls_session& session, X509* issuer_one, X509* issuer_two) -> return_t {
        session.get_tls_protection().set_tls_version(tls1_3);
        auto& context = session.get_tls_protection().get_protection_context();
        context.add_signature_algorithm(tls_sigscheme_t::rsa_pss_rsae_sha256);
        context.add_certificate_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha256);
        context.set_certificate_signature_algorithms_offered(true);

        auto& keys = session.get_tls_protection().get_key();
        return_t ret = keys.add(leaf_key.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
        if (errorcode_t::success != ret) {
            return ret;
        }
        crypto_keychain loader;
        ret = test_add_tls13_chain_certificate(keys, loader, leaf.get(), KID_TLS_SERVER_CERTIFICATE_PUBLIC);
        if (errorcode_t::success != ret) {
            return ret;
        }
        ret = test_add_tls13_chain_certificate(keys, loader, intermediate.get(), "TLS-IG-45 intermediate");
        if (errorcode_t::success != ret) {
            return ret;
        }
        if (nullptr != issuer_one) {
            ret = test_add_tls13_chain_certificate(keys, loader, issuer_one, "TLS-IG-45 issuer-one");
            if (errorcode_t::success != ret) {
                return ret;
            }
        }
        if (nullptr != issuer_two) {
            ret = test_add_tls13_chain_certificate(keys, loader, issuer_two, "TLS-IG-45 issuer-two");
        }
        return ret;
    };

    tls_session complete_session;
    return_t ret = configure_session(complete_session, root.get(), nullptr);
    _test_case.test(ret, __FUNCTION__, "install the leaf, intermediate, and root certificates");
    if (errorcode_t::success != ret) {
        return;
    }

    std::shared_ptr<const tls13_server_signature_identity_t> identity;
    ret = tls_advisor::get_instance()->select_tls13_server_signature_identity(&complete_session, identity);
    _test_case.test(ret, __FUNCTION__, "select the identity from a complete issuer chain");
    if (errorcode_t::success == ret && identity) {
        _test_case.assert(identity->certificate_chain.size() == 2, __FUNCTION__, "retain only leaf and intermediate in the transmitted chain");
        if (identity->certificate_chain.size() == 2) {
            _test_case.assert(0 == X509_cmp(const_cast<X509*>(identity->certificate_chain[0].get()), leaf.get()), __FUNCTION__, "place the server leaf first");
            _test_case.assert(0 == X509_cmp(const_cast<X509*>(identity->certificate_chain[1].get()), intermediate.get()), __FUNCTION__,
                              "place the verified intermediate second");
        }

        testable_tls_handshake_certificate_writer writer(&complete_session);
        binary_t certificate_body;
        ret = writer.write_for_test(from_server, certificate_body);
        _test_case.test(ret, __FUNCTION__, "serialize the complete TLS 1.3 Certificate list");
        size_t entry_count = 0;
        _test_case.assert((errorcode_t::success == ret) && test_count_tls13_server_certificate_entries(certificate_body, entry_count) && (2 == entry_count), __FUNCTION__,
                          "emit exactly the leaf and intermediate entries");
    }

    // An explicit certificate-signature offer must not borrow a scheme from signature_algorithms.
    tls_session rejected_policy_session;
    ret = configure_session(rejected_policy_session, root.get(), nullptr);
    _test_case.test(ret, __FUNCTION__, "install a chain for independent certificate-signature policy");
    if (errorcode_t::success == ret) {
        auto& context = rejected_policy_session.get_tls_protection().get_protection_context();
        context.add_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha256);
        context.clear_certificate_signature_algorithms();
        context.add_certificate_signature_algorithm(tls_sigscheme_t::rsa_pss_rsae_sha256);
        context.set_certificate_signature_algorithms_offered(true);

        identity.reset();
        ret = tls_advisor::get_instance()->select_tls13_server_signature_identity(&rejected_policy_session, identity);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject RSA-PKCS1 chain signatures absent from the explicit certificate-signature offer");
    }

    // When signature_algorithms_cert is absent, signature_algorithms supplies the certificate-signature fallback.
    tls_session fallback_session;
    ret = configure_session(fallback_session, root.get(), nullptr);
    _test_case.test(ret, __FUNCTION__, "install a chain for the absent-extension fallback");
    if (errorcode_t::success == ret) {
        auto& context = fallback_session.get_tls_protection().get_protection_context();
        context.add_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha256);
        context.clear_certificate_signature_algorithms();
        context.set_certificate_signature_algorithms_offered(false);

        identity.reset();
        ret = tls_advisor::get_instance()->select_tls13_server_signature_identity(&fallback_session, identity);
        _test_case.test(ret, __FUNCTION__, "accept a certificate chain using the signature_algorithms fallback");
        _test_case.assert((errorcode_t::success == ret) && identity && (2 == identity->certificate_chain.size()), __FUNCTION__,
                          "fallback accepts the issuer-verified leaf and intermediate chain");
    }

    tls_session missing_issuer_session;
    ret = configure_session(missing_issuer_session, nullptr, nullptr);
    _test_case.test(ret, __FUNCTION__, "install an incomplete chain without its root");
    if (errorcode_t::success == ret) {
        identity.reset();
        ret = tls_advisor::get_instance()->select_tls13_server_signature_identity(&missing_issuer_session, identity);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a chain whose issuer is missing");
    }

    tls_session wrong_issuer_session;
    ret = configure_session(wrong_issuer_session, wrong_root.get(), nullptr);
    _test_case.test(ret, __FUNCTION__, "install a same-name issuer with the wrong public key");
    if (errorcode_t::success == ret) {
        identity.reset();
        ret = tls_advisor::get_instance()->select_tls13_server_signature_identity(&wrong_issuer_session, identity);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject an issuer whose key does not verify the child certificate");
    }

    tls_session non_ca_issuer_session;
    ret = configure_session(non_ca_issuer_session, non_ca_root.get(), nullptr);
    _test_case.test(ret, __FUNCTION__, "install a matching issuer certificate without CA basic constraints");
    if (errorcode_t::success == ret) {
        identity.reset();
        ret = tls_advisor::get_instance()->select_tls13_server_signature_identity(&non_ca_issuer_session, identity);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a non-CA certificate as an issuer");
    }

    tls_session issuer_without_cert_sign_session;
    ret = configure_session(issuer_without_cert_sign_session, root_without_cert_sign.get(), nullptr);
    _test_case.test(ret, __FUNCTION__, "install a CA certificate without keyCertSign usage");
    if (errorcode_t::success == ret) {
        identity.reset();
        ret = tls_advisor::get_instance()->select_tls13_server_signature_identity(&issuer_without_cert_sign_session, identity);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a CA issuer without keyCertSign usage");
    }

    tls_session ambiguous_issuer_session;
    ret = configure_session(ambiguous_issuer_session, root.get(), alternate_root.get());
    _test_case.test(ret, __FUNCTION__, "install two distinct issuer certificates that both verify the intermediate");
    if (errorcode_t::success == ret) {
        identity.reset();
        ret = tls_advisor::get_instance()->select_tls13_server_signature_identity(&ambiguous_issuer_session, identity);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject an ambiguous issuer path");
    }

    // Main-handshake client identity selection uses the received CertificateRequest
    // signature policy and pins the selected key/certificate pair for both messages.
    tls_session client_session;
    client_session.get_tls_protection().set_tls_version(tls1_3);
    auto& client_request_context = client_session.get_tls_protection().get_protection_context();
    client_request_context.add_certificate_request_signature_algorithm(tls_sigscheme_t::rsa_pss_rsae_sha256);
    client_request_context.add_certificate_request_certificate_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha256);
    client_session.get_keyvalue().set(session_tls13_main_handshake_certificate_request, 1);
    auto& client_keys = client_session.get_tls_protection().get_key();
    ret = client_keys.add(leaf_key.get(), KID_TLS_CLIENT_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
    if (errorcode_t::success == ret) {
        crypto_keychain loader;
        ret = test_add_tls13_chain_certificate(client_keys, loader, leaf.get(), KID_TLS_CLIENT_CERTIFICATE_PUBLIC);
        if (errorcode_t::success == ret) {
            ret = test_add_tls13_chain_certificate(client_keys, loader, intermediate.get(), "TLS-IG-45 client intermediate");
        }
        if (errorcode_t::success == ret) {
            ret = test_add_tls13_chain_certificate(client_keys, loader, root.get(), "TLS-IG-45 client root");
        }
    }
    _test_case.test(ret, __FUNCTION__, "install a client identity and its issuer chain");
    if (errorcode_t::success == ret) {
        testable_tls_handshake_certificate_writer client_certificate_writer(&client_session);
        binary_t client_certificate_body;
        ret = client_certificate_writer.write_for_test(from_client, client_certificate_body);
        _test_case.test(ret, __FUNCTION__, "serialize a client Certificate selected under CertificateRequest policy");
        auto client_identity = client_session.get_tls13_client_signature_identity();
        _test_case.assert(client_identity && client_identity->private_key && client_identity->certificate, __FUNCTION__,
                          "pin one client private key and its matching leaf certificate");
        if (client_identity) {
            _test_case.assert(client_identity->scheme == tls_sigscheme_t::rsa_pss_rsae_sha256, __FUNCTION__,
                              "select CertificateVerify scheme from the CertificateRequest signature_algorithms list");
            EVP_PKEY_ptr client_leaf_public_key(X509_get_pubkey(leaf.get()));
            binary_t selected_client_public_key;
            binary_t certificate_client_public_key;
            return_t selected_key_ret = crypto_key::get_asn1public_key(client_identity->private_key.get(), selected_client_public_key);
            return_t certificate_key_ret = crypto_key::get_asn1public_key(client_leaf_public_key.get(), certificate_client_public_key);
            _test_case.assert((errorcode_t::success == selected_key_ret) && (errorcode_t::success == certificate_key_ret) &&
                                  (selected_client_public_key == certificate_client_public_key),
                              __FUNCTION__, "retain the private key matching the selected leaf certificate");
            _test_case.assert(0 == X509_cmp(const_cast<X509*>(client_identity->certificate.get()), leaf.get()), __FUNCTION__,
                              "retain the selected client leaf certificate");
            size_t client_entry_count = 0;
            _test_case.assert(
                (errorcode_t::success == ret) && test_count_tls13_server_certificate_entries(client_certificate_body, client_entry_count) && (2 == client_entry_count),
                __FUNCTION__, "send the client leaf and intermediate but omit the root");

            testable_tls_handshake_certificate_verify client_verify_writer(&client_session);
            binary_t client_verify_body;
            ret = client_verify_writer.write_for_test(from_client, client_verify_body);
            _test_case.test(ret, __FUNCTION__, "serialize client CertificateVerify with the pinned identity");
            if (errorcode_t::success == ret && client_verify_body.size() >= 4) {
                const tls_sigscheme_t emitted_client_scheme = static_cast<tls_sigscheme_t>((static_cast<uint16>(client_verify_body[0]) << 8) | client_verify_body[1]);
                _test_case.assert(emitted_client_scheme == client_identity->scheme, __FUNCTION__, "CertificateVerify uses the same selected client identity scheme");
            } else {
                _test_case.assert(false, __FUNCTION__, "emit a complete client CertificateVerify body");
            }
            client_session.reset_session_status();
            _test_case.assert(false == static_cast<bool>(client_session.get_tls13_client_signature_identity()), __FUNCTION__,
                              "fatal session reset releases the selected client identity");
        }
    }

    // PHA client identity selection is isolated by request_context and keeps
    // the selected certificate chain and CertificateVerify key together.
    {
        tls_session pha_client_session;
        pha_client_session.set_type(session_type_t::tls);
        pha_client_session.get_tls_protection().set_tls_version(tls1_3);
        pha_client_session.update_session_statuses(session_status_server_finished | session_status_client_finished);
        const binary_t pha_context{0x50, 0x48, 0x41, 0x31};
        _test_case.assert(pha_client_session.register_certificate_request_context(pha_context, true), __FUNCTION__, "register one pending PHA client identity context");
        _test_case.assert(
            pha_client_session.set_certificate_request_signature_algorithms(pha_context, {tls_sigscheme_t::rsa_pss_rsae_sha256, tls_sigscheme_t::rsa_pkcs1_sha256}),
            __FUNCTION__, "store the PHA signature_algorithms offer used by both policies when signature_algorithms_cert is absent");
        std::vector<tls_sigscheme_t> pha_certificate_algorithms;
        _test_case.assert(pha_client_session.get_certificate_request_certificate_signature_algorithms(pha_context, pha_certificate_algorithms) &&
                              (pha_certificate_algorithms == std::vector<tls_sigscheme_t>{tls_sigscheme_t::rsa_pss_rsae_sha256, tls_sigscheme_t::rsa_pkcs1_sha256}),
                          __FUNCTION__, "fall back to the PHA signature_algorithms list for certificate-chain signatures");

        auto& pha_keys = pha_client_session.get_tls_protection().get_key();
        ret = pha_keys.add(leaf_key.get(), KID_TLS_CLIENT_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
        if (errorcode_t::success == ret) {
            crypto_keychain loader;
            ret = test_add_tls13_chain_certificate(pha_keys, loader, leaf.get(), KID_TLS_CLIENT_CERTIFICATE_PUBLIC);
            if (errorcode_t::success == ret) {
                ret = test_add_tls13_chain_certificate(pha_keys, loader, intermediate.get(), "TLS-IG-45 PHA client intermediate");
            }
            if (errorcode_t::success == ret) {
                ret = test_add_tls13_chain_certificate(pha_keys, loader, root.get(), "TLS-IG-45 PHA client root");
            }
        }
        _test_case.test(ret, __FUNCTION__, "install the PHA client identity and issuer chain");
        if (errorcode_t::success == ret) {
            testable_tls_handshake_certificate_writer pha_certificate_writer(&pha_client_session);
            pha_certificate_writer.set_request_context(pha_context);
            binary_t pha_certificate_body;
            ret = pha_certificate_writer.write_for_test(from_client, pha_certificate_body);
            _test_case.test(ret, __FUNCTION__, "serialize the PHA Certificate under its request-scoped policies");

            auto pha_identity = pha_client_session.get_tls13_pha_client_signature_identity(pha_context);
            _test_case.assert(pha_identity && pha_identity->private_key && pha_identity->certificate, __FUNCTION__,
                              "pin the PHA private key and matching leaf certificate by request_context");
            if (pha_identity) {
                _test_case.assert(pha_identity->scheme == tls_sigscheme_t::rsa_pss_rsae_sha256, __FUNCTION__,
                                  "select the PHA CertificateVerify scheme from this request");
                _test_case.assert(2 == pha_identity->certificate_chain.size(), __FUNCTION__, "apply this request's signature_algorithms_cert policy and omit the root");
                size_t pha_entry_count = 0;
                _test_case.assert(
                    (errorcode_t::success == ret) && test_count_tls13_server_certificate_entries(pha_certificate_body, pha_entry_count) && (2 == pha_entry_count),
                    __FUNCTION__, "serialize the selected PHA leaf and intermediate chain");

                pha_client_session.set_pha_certificate_response(pha_context, true);
                testable_tls_handshake_certificate_verify pha_verify_writer(&pha_client_session);
                binary_t pha_verify_body;
                ret = pha_verify_writer.write_for_test(from_client, pha_verify_body);
                _test_case.test(ret, __FUNCTION__, "serialize PHA CertificateVerify with the identity pinned for this request");
                if (errorcode_t::success == ret && pha_verify_body.size() >= 4) {
                    const tls_sigscheme_t emitted_scheme = static_cast<tls_sigscheme_t>((static_cast<uint16>(pha_verify_body[0]) << 8) | pha_verify_body[1]);
                    _test_case.assert(emitted_scheme == pha_identity->scheme, __FUNCTION__, "PHA CertificateVerify uses the same request-pinned identity scheme");
                } else {
                    _test_case.assert(false, __FUNCTION__, "emit a complete PHA CertificateVerify body");
                }
                _test_case.assert(pha_client_session.mark_pha_certificate_response_finished(), __FUNCTION__, "complete the PHA request after its response Finished");
                _test_case.assert(false == static_cast<bool>(pha_client_session.get_tls13_pha_client_signature_identity(pha_context)), __FUNCTION__,
                                  "release the request-pinned identity when its PHA response completes");
            }
        }
    }

    // A chain that violates this PHA request's certificate-signature policy
    // must be declined without borrowing the main-handshake identity.
    {
        tls_session rejected_pha_session;
        rejected_pha_session.set_type(session_type_t::tls);
        rejected_pha_session.get_tls_protection().set_tls_version(tls1_3);
        rejected_pha_session.update_session_statuses(session_status_server_finished | session_status_client_finished);
        const binary_t rejected_context{0x50, 0x48, 0x41, 0x32};
        rejected_pha_session.register_certificate_request_context(rejected_context, true);
        rejected_pha_session.set_certificate_request_signature_algorithms(rejected_context, {tls_sigscheme_t::rsa_pss_rsae_sha256});
        rejected_pha_session.set_certificate_request_certificate_signature_algorithms(rejected_context, {tls_sigscheme_t::ecdsa_secp256r1_sha256});
        auto& rejected_pha_keys = rejected_pha_session.get_tls_protection().get_key();
        ret = rejected_pha_keys.add(leaf_key.get(), KID_TLS_CLIENT_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
        if (errorcode_t::success == ret) {
            crypto_keychain loader;
            ret = test_add_tls13_chain_certificate(rejected_pha_keys, loader, leaf.get(), KID_TLS_CLIENT_CERTIFICATE_PUBLIC);
            if (errorcode_t::success == ret) {
                ret = test_add_tls13_chain_certificate(rejected_pha_keys, loader, intermediate.get(), "TLS-IG-45 rejected PHA intermediate");
            }
            if (errorcode_t::success == ret) {
                ret = test_add_tls13_chain_certificate(rejected_pha_keys, loader, root.get(), "TLS-IG-45 rejected PHA root");
            }
        }
        _test_case.test(ret, __FUNCTION__, "install a PHA identity whose chain signature is not advertised");
        if (errorcode_t::success == ret) {
            testable_tls_handshake_certificate_writer rejected_pha_writer(&rejected_pha_session);
            rejected_pha_writer.set_request_context(rejected_context);
            binary_t rejected_pha_body;
            ret = rejected_pha_writer.write_for_test(from_client, rejected_pha_body);
            size_t rejected_entries = 1;
            _test_case.assert(
                (errorcode_t::success == ret) && test_count_tls13_server_certificate_entries(rejected_pha_body, rejected_entries) && (0 == rejected_entries),
                __FUNCTION__, "send an empty PHA Certificate when no request-compatible chain exists");
            _test_case.assert(false == static_cast<bool>(rejected_pha_session.get_tls13_pha_client_signature_identity(rejected_context)), __FUNCTION__,
                              "do not pin an identity rejected by the PHA certificate-signature policy");
        }
    }

    tls_session fallback_client_policy_session;
    fallback_client_policy_session.get_tls_protection().set_tls_version(tls1_3);
    auto& fallback_request_context = fallback_client_policy_session.get_tls_protection().get_protection_context();
    fallback_request_context.add_certificate_request_signature_algorithm(tls_sigscheme_t::rsa_pss_rsae_sha256);
    fallback_request_context.add_certificate_request_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha256);
    auto& fallback_client_keys = fallback_client_policy_session.get_tls_protection().get_key();
    ret = fallback_client_keys.add(leaf_key.get(), KID_TLS_CLIENT_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
    if (errorcode_t::success == ret) {
        crypto_keychain loader;
        ret = test_add_tls13_chain_certificate(fallback_client_keys, loader, leaf.get(), KID_TLS_CLIENT_CERTIFICATE_PUBLIC);
        if (errorcode_t::success == ret) {
            ret = test_add_tls13_chain_certificate(fallback_client_keys, loader, intermediate.get(), "TLS-IG-45 fallback client intermediate");
        }
        if (errorcode_t::success == ret) {
            ret = test_add_tls13_chain_certificate(fallback_client_keys, loader, root.get(), "TLS-IG-45 fallback client root");
        }
    }
    _test_case.test(ret, __FUNCTION__, "install a client identity for absent signature_algorithms_cert fallback");
    if (errorcode_t::success == ret) {
        std::shared_ptr<const tls13_client_signature_identity_t> fallback_identity;
        ret = tls_advisor::get_instance()->select_tls13_client_signature_identity(&fallback_client_policy_session, fallback_identity);
        _test_case.assert((errorcode_t::success == ret) && fallback_identity && (fallback_identity->scheme == tls_sigscheme_t::rsa_pss_rsae_sha256), __FUNCTION__,
                          "fall back to CertificateRequest signature_algorithms for chain-signature policy");
    }

    tls_session rejected_client_policy_session;
    rejected_client_policy_session.get_tls_protection().set_tls_version(tls1_3);
    auto& rejected_client_request_context = rejected_client_policy_session.get_tls_protection().get_protection_context();
    rejected_client_request_context.add_certificate_request_signature_algorithm(tls_sigscheme_t::rsa_pss_rsae_sha256);
    rejected_client_request_context.add_certificate_request_certificate_signature_algorithm(tls_sigscheme_t::ecdsa_secp256r1_sha256);
    auto& rejected_client_keys = rejected_client_policy_session.get_tls_protection().get_key();
    ret = rejected_client_keys.add(leaf_key.get(), KID_TLS_CLIENT_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
    if (errorcode_t::success == ret) {
        crypto_keychain loader;
        ret = test_add_tls13_chain_certificate(rejected_client_keys, loader, leaf.get(), KID_TLS_CLIENT_CERTIFICATE_PUBLIC);
        if (errorcode_t::success == ret) {
            ret = test_add_tls13_chain_certificate(rejected_client_keys, loader, intermediate.get(), "TLS-IG-45 rejected client intermediate");
        }
        if (errorcode_t::success == ret) {
            ret = test_add_tls13_chain_certificate(rejected_client_keys, loader, root.get(), "TLS-IG-45 rejected client root");
        }
    }
    _test_case.test(ret, __FUNCTION__, "install a client identity with a disallowed certificate-chain signature");
    if (errorcode_t::success == ret) {
        std::shared_ptr<const tls13_client_signature_identity_t> rejected_identity;
        ret = tls_advisor::get_instance()->select_tls13_client_signature_identity(&rejected_client_policy_session, rejected_identity);
        _test_case.assert(errorcode_t::handshake_failure == ret && (false == static_cast<bool>(rejected_identity)), __FUNCTION__,
                          "reject a client chain outside the CertificateRequest signature_algorithms_cert policy");

        rejected_client_policy_session.get_keyvalue().set(session_tls13_main_handshake_certificate_request, 1);
        testable_tls_handshake_certificate_writer empty_client_certificate_writer(&rejected_client_policy_session);
        binary_t empty_client_certificate_body;
        ret = empty_client_certificate_writer.write_for_test(from_client, empty_client_certificate_body);
        size_t empty_client_entry_count = 1;
        _test_case.assert((errorcode_t::success == ret) && test_count_tls13_server_certificate_entries(empty_client_certificate_body, empty_client_entry_count) &&
                              (0 == empty_client_entry_count),
                          __FUNCTION__, "send an empty Certificate when no client identity satisfies the request policy");
    }

    // Parse the actual TLS 1.3 Certificate message and retain every DER entry in wire order.
    crypto_keychain peer_chain_encoder;
    binary_t peer_leaf_der;
    binary_t peer_intermediate_der;
    return_t peer_chain_ret = peer_chain_encoder.write_der(leaf.get(), peer_leaf_der);
    if (errorcode_t::success == peer_chain_ret) {
        peer_chain_ret = peer_chain_encoder.write_der(intermediate.get(), peer_intermediate_der);
    }
    _test_case.test(peer_chain_ret, __FUNCTION__, "encode the received leaf and intermediate certificates");
    if (errorcode_t::success == peer_chain_ret) {
        tls_session peer_chain_session;
        testable_tls_handshake_certificate_reader peer_chain_reader(&peer_chain_session);
        peer_chain_ret = peer_chain_reader.read_for_test(from_server, {peer_leaf_der, peer_intermediate_der});
        _test_case.test(peer_chain_ret, __FUNCTION__, "parse a TLS 1.3 Certificate containing leaf and intermediate entries");
        auto retained_chain = peer_chain_session.get_tls13_peer_certificate_chain(from_server);
        _test_case.assert((2 == retained_chain.size()) && (peer_leaf_der == retained_chain[0]) && (peer_intermediate_der == retained_chain[1]), __FUNCTION__,
                          "retain peer certificates in their original wire order");

        // An invalid intermediate DER entry is a certificate failure, not a framing failure.
        tls_session invalid_intermediate_session;
        testable_tls_handshake_certificate_reader invalid_intermediate_reader(&invalid_intermediate_session);
        binary_t invalid_intermediate = {0x30, 0x00};
        return_t invalid_intermediate_ret = invalid_intermediate_reader.read_for_test(from_server, {peer_leaf_der, invalid_intermediate});
        _test_case.assert(errorcode_t::success != invalid_intermediate_ret, __FUNCTION__, "reject an invalid intermediate DER certificate");
        std::set<tls_alertdesc_t> invalid_intermediate_alerts;
        test_collect_fatal_alerts(invalid_intermediate_session, from_server, invalid_intermediate_alerts);
        _test_case.assert(invalid_intermediate_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::bad_certificate}, __FUNCTION__,
                          "report invalid intermediate DER with bad_certificate");

        // X.509 v1 certificates cannot contain v3 extensions. Build a fresh
        // extension-free certificate instead of downgrading the existing v3 leaf.
        X509_ptr v1_leaf(X509_new());
        X509_NAME* v1_subject = X509_NAME_new();
        bool v1_leaf_ready =
            v1_leaf && v1_subject && (1 == X509_set_version(v1_leaf.get(), 0)) && (1 == ASN1_INTEGER_set(X509_get_serialNumber(v1_leaf.get()), 2026)) &&
            (nullptr != X509_gmtime_adj(X509_getm_notBefore(v1_leaf.get()), -60)) && (nullptr != X509_gmtime_adj(X509_getm_notAfter(v1_leaf.get()), 3600)) &&
            (1 == X509_set_pubkey(v1_leaf.get(), leaf_key.get())) &&
            (1 == X509_NAME_add_entry_by_txt(v1_subject, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("TLS-IG-45 X.509 v1 leaf"), -1, -1, 0)) &&
            (1 == X509_set_subject_name(v1_leaf.get(), v1_subject)) && (1 == X509_set_issuer_name(v1_leaf.get(), X509_get_subject_name(intermediate.get()))) &&
            (0 == X509_get_version(v1_leaf.get())) && (X509_sign(v1_leaf.get(), intermediate_key.get(), EVP_sha256()) > 0);
        X509_NAME_free(v1_subject);
        binary_t v1_leaf_der;
        if (v1_leaf_ready) {
            v1_leaf_ready = (0 == X509_get_version(v1_leaf.get())) && (errorcode_t::success == peer_chain_encoder.write_der(v1_leaf.get(), v1_leaf_der));
        }
        if (v1_leaf_ready) {
            const unsigned char* v1_cursor = v1_leaf_der.data();
            X509_ptr decoded_v1_leaf(d2i_X509(nullptr, &v1_cursor, static_cast<long>(v1_leaf_der.size())));
            v1_leaf_ready = decoded_v1_leaf && (v1_cursor == v1_leaf_der.data() + v1_leaf_der.size()) && (0 == X509_get_version(decoded_v1_leaf.get()));
        }
        _test_case.assert(v1_leaf_ready, __FUNCTION__, "create and DER-verify an extension-free X.509 v1 leaf fixture");
        if (v1_leaf_ready) {
            tls_session v1_session;
            testable_tls_handshake_certificate_reader v1_reader(&v1_session);
            return_t v1_ret = v1_reader.read_for_test(from_server, {v1_leaf_der});
            _test_case.assert(errorcode_t::success != v1_ret, __FUNCTION__, "reject an X.509 v1 TLS 1.3 leaf");
            std::set<tls_alertdesc_t> v1_alerts;
            test_collect_fatal_alerts(v1_session, from_server, v1_alerts);
            _test_case.assert(v1_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::bad_certificate}, __FUNCTION__, "report an X.509 v1 leaf with bad_certificate");
        }

        // A present KeyUsage extension must include digitalSignature.
        auto leaf_without_digital_signature =
            test_create_tls13_chain_certificate(leaf_key.get(), intermediate.get(), intermediate_key.get(), "TLS-IG-45 no digitalSignature", 8, true, true);
        binary_t no_digital_signature_der;
        bool no_digital_signature_ready =
            leaf_without_digital_signature && (errorcode_t::success == peer_chain_encoder.write_der(leaf_without_digital_signature.get(), no_digital_signature_der));
        _test_case.assert(no_digital_signature_ready, __FUNCTION__, "create a leaf whose KeyUsage omits digitalSignature");
        if (no_digital_signature_ready) {
            tls_session key_usage_session;
            testable_tls_handshake_certificate_reader key_usage_reader(&key_usage_session);
            return_t key_usage_ret = key_usage_reader.read_for_test(from_server, {no_digital_signature_der});
            _test_case.assert(errorcode_t::success != key_usage_ret, __FUNCTION__, "reject a leaf without digitalSignature KeyUsage");
            std::set<tls_alertdesc_t> key_usage_alerts;
            test_collect_fatal_alerts(key_usage_session, from_server, key_usage_alerts);
            _test_case.assert(key_usage_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::bad_certificate}, __FUNCTION__,
                              "report missing digitalSignature with bad_certificate");
        }

        // An absent KeyUsage extension does not impose a digitalSignature-bit check.
        X509_ptr leaf_without_key_usage(X509_dup(leaf.get()));
        bool no_key_usage_ready = static_cast<bool>(leaf_without_key_usage);
        if (no_key_usage_ready) {
            int extension_index = X509_get_ext_by_NID(leaf_without_key_usage.get(), NID_key_usage, -1);
            if (extension_index >= 0) {
                X509_EXTENSION* removed_extension = X509_delete_ext(leaf_without_key_usage.get(), extension_index);
                no_key_usage_ready = nullptr != removed_extension;
                X509_EXTENSION_free(removed_extension);
            }
        }
        if (no_key_usage_ready) {
            no_key_usage_ready = X509_sign(leaf_without_key_usage.get(), intermediate_key.get(), EVP_sha256()) > 0;
        }
        binary_t no_key_usage_der;
        if (no_key_usage_ready) {
            no_key_usage_ready = errorcode_t::success == peer_chain_encoder.write_der(leaf_without_key_usage.get(), no_key_usage_der);
        }
        _test_case.assert(no_key_usage_ready, __FUNCTION__, "create a leaf without a KeyUsage extension");
        if (no_key_usage_ready) {
            tls_session no_key_usage_session;
            testable_tls_handshake_certificate_reader no_key_usage_reader(&no_key_usage_session);
            return_t no_key_usage_ret = no_key_usage_reader.read_for_test(from_server, {no_key_usage_der});
            _test_case.test(no_key_usage_ret, __FUNCTION__, "accept a TLS 1.3 leaf when KeyUsage is absent");
            _test_case.assert(no_key_usage_session.get_tls13_peer_certificate_chain(from_server).size() == 1, __FUNCTION__,
                              "retain the leaf without a KeyUsage extension");
        }

        // An empty client Certificate replaces and clears any earlier peer identity.
        tls_session empty_client_session;
        empty_client_session.set_tls13_peer_certificate_chain(from_client, {peer_leaf_der});
        testable_tls_handshake_certificate_reader empty_client_reader(&empty_client_session);
        return_t empty_client_ret = empty_client_reader.read_for_test(from_client, std::vector<binary_t>());
        _test_case.test(empty_client_ret, __FUNCTION__, "parse an empty TLS 1.3 client Certificate");
        _test_case.assert(empty_client_session.get_tls13_peer_certificate_chain(from_client).empty(), __FUNCTION__,
                          "clear the peer identity after an empty client Certificate");

        // Fatal reset clears a previously retained peer chain.
        peer_chain_session.set_tls13_peer_certificate_chain(from_server, {peer_leaf_der, peer_intermediate_der});
        peer_chain_session.reset_session_status();
        _test_case.assert(peer_chain_session.get_tls13_peer_certificate_chain(from_server).empty(), __FUNCTION__,
                          "fatal Session reset clears retained peer certificate state");
    }
}
