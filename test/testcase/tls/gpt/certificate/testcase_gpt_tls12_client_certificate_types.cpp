/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_tls12_client_certificate_types.cpp
 * @author GPT
 * @desc   RFC 10015 Table 5 TLS 1.2 fixed-DH client-certificate policy tests.
 *
 * Scenario progression:
 *   1. Build TLS 1.2 Certificate messages containing fixed-DH and fixed-ECDH
 *      client credentials.
 *   2. Exercise both reader and writer paths for TCP/TLS and DTLS framing.
 *   3. Verify the unsupported certificate types are rejected at the message
 *      boundary rather than accepted as ordinary signing credentials.
 *
 * This file isolates the TLS 1.2 client Certificate type policy; general
 * certificate-chain validation and CertificateVerify signatures are separate.
 */

#include <utility>

#include "testcase_gpt_common.hpp"

class testable_tls12_client_certificate_reader : public tls_handshake_certificate {
   public:
    explicit testable_tls12_client_certificate_reader(tls_session* session) : tls_handshake_certificate(session) {}

    return_t do_postprocess(tls_direction_t, tls_io_operation_t, const byte_t*, size_t) override { return errorcode_t::success; }

    return_t read_for_test(const binary_t& certificate) {
        binary_stream entries;
        entries.set_endian(true).append24(t_narrow_cast<uint32>(certificate.size())).append(certificate);
        const binary_t& certificate_entries = entries.get();

        binary_stream body_builder;
        body_builder.set_endian(true).append24(t_narrow_cast<uint32>(certificate_entries.size())).append(certificate_entries);
        const binary_t& body = body_builder.get();

        binary_stream message_builder;
        message_builder.set_endian(true).append(static_cast<uint8>(tls_handshake_type_t::certificate)).append24(t_narrow_cast<uint32>(body.size()));
        if (session_type_t::dtls == get_session()->get_type()) {
            message_builder.append(uint16(0)).append24(0).append24(t_narrow_cast<uint32>(body.size()));
        }
        message_builder.append(body);
        const binary_t& message = message_builder.get();

        size_t pos = 0;
        return read(from_client, message.data(), message.size(), pos);
    }
};

class testable_tls12_client_certificate_writer : public tls_handshake_certificate {
   public:
    explicit testable_tls12_client_certificate_writer(tls_session* session) : tls_handshake_certificate(session) {}
    return_t write_for_test(binary_t& body) { return do_write_body(from_client, body); }
};

static bool test_load_tls12_certificate_base(X509_ptr& certificate) {
    crypto_key loaded;
    crypto_keychain loader;
    return_t ret = loader.load_file(&loaded, key_certfile, "server-p-384.crt", keydesc("tls12-client-certificate-base"));
    if (errorcode_t::success != ret) {
        return false;
    }

    const X509* source = loaded.find_x509("tls12-client-certificate-base", kty_ec);
    if (nullptr == source) {
        return false;
    }

    certificate.reset(X509_dup(const_cast<X509*>(source)));
    return static_cast<bool>(certificate);
}

// These synthetic DER certificates isolate the Certificate message's public-key / KeyUsage
// policy boundary. They are not X.509 chain-validation fixtures; the TLS 1.2 reader
// under test extracts the leaf public key before any external certificate validation.
static bool test_make_tls12_client_certificate(const X509* base, const EVP_PKEY* public_key, const char* key_usage, binary_t& der) {
    if ((nullptr == base) || (nullptr == key_usage)) {
        return false;
    }

    X509_ptr certificate(X509_dup(const_cast<X509*>(base)));
    if (false == static_cast<bool>(certificate)) {
        return false;
    }
    int index = -1;
    while ((index = X509_get_ext_by_NID(certificate.get(), NID_key_usage, -1)) >= 0) {
        X509_EXTENSION* removed = X509_delete_ext(certificate.get(), index);
        X509_EXTENSION_free(removed);
    }

    X509_EXTENSION* extension = X509V3_EXT_conf_nid(nullptr, nullptr, NID_key_usage, const_cast<char*>(key_usage));
    if (nullptr == extension) {
        return false;
    }
    const int added = X509_add_ext(certificate.get(), extension, -1);
    X509_EXTENSION_free(extension);
    if (1 != added) {
        return false;
    }

    // OpenSSL 3.5 does not invalidate the cached TBSCertificate encoding when
    // X509_add_ext() changes the extension stack. Reapply the public key after
    // the KeyUsage update so DER serialization includes the modified extension.
    EVP_PKEY* existing_public_key = nullptr;
    const EVP_PKEY* key_to_set = public_key;
    if (nullptr == key_to_set) {
        existing_public_key = X509_get_pubkey(certificate.get());
        key_to_set = existing_public_key;
    }
    const int public_key_set = (nullptr != key_to_set) ? X509_set_pubkey(certificate.get(), const_cast<EVP_PKEY*>(key_to_set)) : 0;
    EVP_PKEY_free(existing_public_key);
    if (1 != public_key_set) {
        return false;
    }

    crypto_keychain writer;
    return errorcode_t::success == writer.write_der(certificate.get(), der);
}

static const EVP_PKEY* test_generate_tls12_dh_key(crypto_key& key) {
    crypto_keygen keygen(&key, "ffdhe2048");
    keygen.set(keydesc("tls12-client-fixed-dh")).gen();
    return key.any();
}

static return_t test_read_tls12_client_certificate(const binary_t& certificate, tls_session& session, session_type_t type, tls_version_t version) {
    session.set_type(type);
    session.get_tls_protection().set_tls_version(version);
    session.update_session_statuses(session_status_client_hello | session_status_server_hello);
    testable_tls12_client_certificate_reader reader(&session);
    return reader.read_for_test(certificate);
}

static return_t test_write_tls12_client_certificate(const binary_t& certificate, binary_t& body, session_type_t type, tls_version_t version) {
    tls_session session;
    session.set_type(type);
    session.get_tls_protection().set_tls_version(version);
    session.get_tls_protection().set_cipher_suite(0xc02b);  // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256

    keydesc desc(use_sig);
    desc.set_kid(KID_TLS_CLIENT_CERTIFICATE_PUBLIC);
    crypto_keychain loader;
    return_t ret = loader.load_der(&session.get_tls_protection().get_key(), certificate.data(), certificate.size(), std::move(desc));
    if (errorcode_t::success != ret) {
        return ret;
    }

    testable_tls12_client_certificate_writer writer(&session);
    return writer.write_for_test(body);
}

void test_tls12_client_certificate_fixed_dh_policy() {
    // Scenario under test: RFC 10015 Table 5 fixed-DH and fixed-ECDH client certificate types.
    // Action: receive DH/ECDH-only client certificates and attempt to serialize a TLS 1.2 client Certificate.
    // Expected: reject fixed-DH credentials while retaining an ECDSA signing-certificate positive control.
    _test_case.begin("TLS 1.2 client Certificate rejects fixed-DH and fixed-ECDH credentials");

    X509_ptr base;
    const bool base_loaded = test_load_tls12_certificate_base(base);
    _test_case.assert(base_loaded, __FUNCTION__, "load an EC certificate fixture");
    if (false == base_loaded) {
        return;
    }

    binary_t ecdsa_certificate;
    const bool ecdsa_built = test_make_tls12_client_certificate(base.get(), nullptr, "digitalSignature", ecdsa_certificate);
    _test_case.assert(ecdsa_built, __FUNCTION__, "build an ECDSA signing certificate");
    if (false == ecdsa_built) {
        return;
    }

    binary_t ecdh_certificate;
    const bool ecdh_built = test_make_tls12_client_certificate(base.get(), nullptr, "keyAgreement", ecdh_certificate);
    _test_case.assert(ecdh_built, __FUNCTION__, "build an ECDH-only certificate");
    if (false == ecdh_built) {
        return;
    }

    binary_t dual_use_certificate;
    const bool dual_use_built = test_make_tls12_client_certificate(base.get(), nullptr, "digitalSignature,keyAgreement", dual_use_certificate);
    _test_case.assert(dual_use_built, __FUNCTION__, "build an EC certificate that remains signing-capable");
    if (false == dual_use_built) {
        return;
    }

    crypto_key dh_key;
    const EVP_PKEY* dh_public_key = test_generate_tls12_dh_key(dh_key);
    _test_case.assert(nullptr != dh_public_key, __FUNCTION__, "generate an FFDH public key for the fixed-DH certificate fixture");
    if (nullptr == dh_public_key) {
        return;
    }

    binary_t dh_certificate;
    const bool dh_built = test_make_tls12_client_certificate(base.get(), dh_public_key, "keyAgreement", dh_certificate);
    _test_case.assert(dh_built, __FUNCTION__, "build an FFDH client certificate");
    if (false == dh_built) {
        return;
    }

    auto verify_policy = [&](session_type_t type, tls_version_t version, const char* transport) -> void {
        {
            tls_session reader;
            return_t ret = test_read_tls12_client_certificate(ecdsa_certificate, reader, type, version);
            _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "%s: accept a signing-capable ECDSA client certificate", transport);
            _test_case.assert(0 == test_count_fatal_alerts(reader, from_client), __FUNCTION__, "%s: do not alert for the ECDSA positive control", transport);
        }

        {
            tls_session reader;
            return_t ret = test_read_tls12_client_certificate(dual_use_certificate, reader, type, version);
            _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "%s: retain a dual-use EC certificate as a signing credential", transport);
        }

        {
            tls_session reader;
            return_t ret = test_read_tls12_client_certificate(dh_certificate, reader, type, version);
            _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "%s: reject a fixed-DH client certificate before installing its public key", transport);
            _test_case.assert(1 == test_count_fatal_alert(reader, from_client, tls_alertdesc_t::unsupported_certificate), __FUNCTION__,
                              "%s: report unsupported_certificate for fixed DH", transport);
        }

        {
            tls_session reader;
            return_t ret = test_read_tls12_client_certificate(ecdh_certificate, reader, type, version);
            _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "%s: reject an ECDH-only client certificate before installing its public key", transport);
            _test_case.assert(1 == test_count_fatal_alert(reader, from_client, tls_alertdesc_t::unsupported_certificate), __FUNCTION__,
                              "%s: report unsupported_certificate for fixed ECDH", transport);
        }

        {
            binary_t body;
            return_t ret = test_write_tls12_client_certificate(ecdsa_certificate, body, type, version);
            _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "%s: serialize a signing-capable ECDSA client certificate", transport);
            _test_case.assert(false == body.empty(), __FUNCTION__, "%s: emit the ECDSA positive-control Certificate body", transport);
        }

        {
            binary_t body;
            return_t ret = test_write_tls12_client_certificate(dual_use_certificate, body, type, version);
            _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "%s: serialize a dual-use EC certificate as a signing credential", transport);
            _test_case.assert(false == body.empty(), __FUNCTION__, "%s: emit the dual-use EC Certificate body", transport);
        }

        {
            binary_t body;
            return_t ret = test_write_tls12_client_certificate(ecdh_certificate, body, type, version);
            _test_case.assert(errorcode_t::not_supported == ret, __FUNCTION__, "%s: refuse to serialize an ECDH-only client certificate", transport);
            _test_case.assert(body.empty(), __FUNCTION__, "%s: emit no Certificate bytes for a fixed-ECDH credential", transport);
        }

        {
            binary_t body;
            return_t ret = test_write_tls12_client_certificate(dh_certificate, body, type, version);
            _test_case.assert(errorcode_t::missing_certificate == ret, __FUNCTION__, "%s: do not select a fixed-DH public key as a client signing certificate",
                              transport);
            _test_case.assert(body.empty(), __FUNCTION__, "%s: emit no Certificate bytes for a fixed-DH credential", transport);
        }
    };

    verify_policy(session_type_t::tls, tls1_2, "TLS 1.2");
    verify_policy(session_type_t::dtls, dtls1_2, "DTLS 1.2");
}
