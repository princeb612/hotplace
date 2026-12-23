/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_certificate_verify.cpp
 * @author GPT
 * @desc   TLS 1.3 CertificateVerify signature policy and verification tests; TLS 1.2 signature_algorithms compatibility coverage.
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
        unsupported_identity->private_key = std::shared_ptr<const EVP_PKEY>(pkey.get(), [](const EVP_PKEY* value) -> void {
            EVP_PKEY_free(const_cast<EVP_PKEY*>(value));
        });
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
    wire_valid_verifier.get_tls_protection().get_key().add(pkey.get(), KID_TLS_SERVER_CERTIFICATE_PUBLIC, crypto_use_t::use_sig, true);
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
    wire_verifier.get_tls_protection().get_key().add(pkey.get(), KID_TLS_SERVER_CERTIFICATE_PUBLIC, crypto_use_t::use_sig, true);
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
    return_t reload_ret = load_certificate("server-ecdsa.crt", "server-ecdsa.key", nullptr);
    _test_case.test(reload_ret, __FUNCTION__, "reload the same ECDSA Trial identity");
    _test_case.assert(initial_registered_count == registered.size(), __FUNCTION__, "same-type Trial registration replaces rather than appends duplicates");

    crypto_key loaded_certificates;
    crypto_keychain certificate_loader;
    return_t cert_ret = certificate_loader.load_file(&loaded_certificates, key_certfile, "server-ecdsa.crt", keydesc("single-cert"));
    _test_case.test(cert_ret, __FUNCTION__, "load one certificate into a local crypto_key");
    const size_t loaded_certificate_count = loaded_certificates.size();
    cert_ret = certificate_loader.load_file(&loaded_certificates, key_certfile, "server-ecdsa.crt", keydesc("single-cert"));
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
    _test_case.assert(nullptr != registered.find(KID_TLS_SERVER_CERTIFICATE_PRIVATE, kty_mldsa, crypto_use_t::use_sig), __FUNCTION__,
                      "preserve ML-DSA registration while replacing ECDSA");
    _test_case.assert(nullptr != registered.find(KID_TLS_SERVER_CERTIFICATE_PRIVATE, kty_slhdsa, crypto_use_t::use_sig), __FUNCTION__,
                      "preserve SLH-DSA registration while replacing ECDSA");

    const size_t registered_count = registered.size();

    // The sample TLS runner registers RSA, RSA-PSS, ECDSA, ML-DSA, and SLH-DSA
    // through separate load_certificate() calls before dispatching the GPT tests.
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
    test_tls13_registered_identity(tls_sigscheme_t::rsa_pss_pss_sha256, kty_rsapss,
                                   {tls_sigscheme_t::rsa_pss_pss_sha256, ecdsa_scheme}, true,
                                   "RSASSA-PSS key selects the PSS-PSS scheme");
    test_tls13_registered_identity(tls_sigscheme_t::rsa_pss_rsae_sha256, kty_rsa,
                                   {tls_sigscheme_t::rsa_pkcs1_sha256, tls_sigscheme_t::rsa_pss_rsae_sha256}, true,
                                   "TLS 1.3 skips RSA-PKCS1.5 and selects RSAE-PSS");

    if (tls_sigscheme_t::unknown != ecdsa_scheme) {
        tls_session ecdsa_session;
        tls_session pss_session;
        ecdsa_session.get_tls_protection().set_tls_version(tls1_3);
        pss_session.get_tls_protection().set_tls_version(tls1_3);
        ecdsa_session.get_tls_protection().get_protection_context().add_signature_algorithm(ecdsa_scheme);
        pss_session.get_tls_protection().get_protection_context().add_signature_algorithm(tls_sigscheme_t::rsa_pss_pss_sha256);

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
        _test_case.assert(pss_identity && (pss_identity->scheme == tls_sigscheme_t::rsa_pss_pss_sha256), __FUNCTION__,
                          "retain the second Session's RSA-PSS identity");
        _test_case.assert(ecdsa_session.get_tls13_server_signature_identity() == ecdsa_identity, __FUNCTION__,
                          "selecting another Session's identity does not replace the first Session cache");
    }

    const auto select_registered_pqc_scheme = [&](crypto_kty_t key_type) -> tls_sigscheme_t {
        return select_registered_scheme(key_type);
    };

    const tls_sigscheme_t mldsa_scheme = select_registered_pqc_scheme(kty_mldsa);
    _test_case.assert(tls_sigscheme_t::unknown != mldsa_scheme, __FUNCTION__, "load and retain an ML-DSA server credential");
    if (tls_sigscheme_t::unknown != mldsa_scheme) {
        test_tls13_registered_identity(mldsa_scheme, kty_mldsa, {mldsa_scheme}, true, "select and use the registered ML-DSA parameter set");
    }

    const tls_sigscheme_t slhdsa_scheme = select_registered_pqc_scheme(kty_slhdsa);
    _test_case.assert(tls_sigscheme_t::unknown != slhdsa_scheme, __FUNCTION__, "load and retain an SLH-DSA server credential");
    if (tls_sigscheme_t::unknown != slhdsa_scheme) {
        test_tls13_registered_identity(slhdsa_scheme, kty_slhdsa, {slhdsa_scheme}, true, "select and use the registered SLH-DSA parameter set");
    }

    if (tls_sigscheme_t::unknown != ecdsa_scheme) {
        // Fatal reset drops only the selected per-session identity; global registrations remain available.
        tls_session reset_session;
        reset_session.get_tls_protection().set_tls_version(tls1_3);
        reset_session.get_tls_protection().get_protection_context().add_signature_algorithm(ecdsa_scheme);
        testable_tls_handshake_certificate_writer reset_writer(&reset_session);
        binary_t reset_body;
        return_t reset_ret = reset_writer.write_for_test(from_server, reset_body);
        _test_case.test(reset_ret, __FUNCTION__, "select an identity before testing reset cleanup");
        _test_case.assert(static_cast<bool>(reset_session.get_tls13_server_signature_identity()), __FUNCTION__, "publish the selected identity before reset");
        reset_session.reset_session_status();
        _test_case.assert(false == static_cast<bool>(reset_session.get_tls13_server_signature_identity()), __FUNCTION__, "fatal reset releases only the selected identity");
        _test_case.assert(registered_count == registered.size(), __FUNCTION__, "fatal reset preserves the configured global credential registrations");
        reset_session.get_tls_protection().get_protection_context().add_signature_algorithm(ecdsa_scheme);
        binary_t reselected_body;
        reset_ret = reset_writer.write_for_test(from_server, reselected_body);
        _test_case.test(reset_ret, __FUNCTION__, "select a fresh identity after fatal reset");
        _test_case.assert(static_cast<bool>(reset_session.get_tls13_server_signature_identity()), __FUNCTION__, "publish a new selected identity after reset");
    }
    }
