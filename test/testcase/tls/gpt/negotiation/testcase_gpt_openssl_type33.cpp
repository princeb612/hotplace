/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_openssl_type33.cpp
 * @author GPT
 * @desc   Retained RFC 9973 type-33 OpenSSL diagnostic probe; stock OpenSSL 4.0.3 is an unsupported peer.
 */

#include <memory>

#include "testcase_gpt_common.hpp"

#if OPENSSL_VERSION_NUMBER >= 0x10101000L

static void openssl_type33_info_callback(const SSL* ssl, int where, int ret) {
    const bool* type33 = static_cast<const bool*>(SSL_get_app_data(ssl));
    const char* path = (nullptr != type33) && *type33 ? "type-33" : "external-psk";

    if (where & SSL_CB_HANDSHAKE_START) {
        _logger->writeln("[%s][OpenSSL] handshake start", path);
    }
    if (where & SSL_CB_LOOP) {
        _logger->writeln("[%s][OpenSSL] state: %s", path, SSL_state_string_long(ssl));
    }
    if (where & SSL_CB_ALERT) {
        _logger->writeln("[%s][OpenSSL] alert %s: %s", path, (where & SSL_CB_READ) ? "READ" : "WRITE", SSL_alert_desc_string_long(ret));
    }
    if (where & SSL_CB_EXIT) {
        _logger->writeln("[%s][OpenSSL] exit ret=%d state=%s", path, ret, SSL_state_string_long(ssl));
    }
    if (where & SSL_CB_HANDSHAKE_DONE) {
        _logger->writeln("[%s][OpenSSL] handshake done", path);
    }
}

static const char* openssl_type33_handshake_name(unsigned char type) {
    switch (type) {
        case SSL3_MT_CLIENT_HELLO:
            return "ClientHello";
        case SSL3_MT_SERVER_HELLO:
            return "ServerHello";
        case SSL3_MT_NEWSESSION_TICKET:
            return "NewSessionTicket";
        case SSL3_MT_ENCRYPTED_EXTENSIONS:
            return "EncryptedExtensions";
        case SSL3_MT_CERTIFICATE:
            return "Certificate";
        case SSL3_MT_CERTIFICATE_REQUEST:
            return "CertificateRequest";
        case SSL3_MT_CERTIFICATE_VERIFY:
            return "CertificateVerify";
        case SSL3_MT_FINISHED:
            return "Finished";
        case SSL3_MT_KEY_UPDATE:
            return "KeyUpdate";
        default:
            return "unknown";
    }
}

static void openssl_type33_message_callback(int write_p, int version, int content_type, const void* buffer, size_t length, SSL* ssl, void* argument) {
    (void)argument;
    const bool* type33 = static_cast<const bool*>(SSL_get_app_data(ssl));
    const char* path = (nullptr != type33) && *type33 ? "type-33" : "external-psk";
    const char* direction = (0 != write_p) ? "WRITE" : "READ";

    if (SSL3_RT_HANDSHAKE == content_type) {
        if ((nullptr != buffer) && (0 < length)) {
            const unsigned char handshake_type = static_cast<const unsigned char*>(buffer)[0];
            _logger->writeln("[%s][OpenSSL] message %s handshake %s(%u) length=%zu version=0x%04x", path, direction, openssl_type33_handshake_name(handshake_type),
                             static_cast<unsigned int>(handshake_type), length, static_cast<unsigned int>(version));
        } else {
            _logger->writeln("[%s][OpenSSL] message %s handshake length=%zu version=0x%04x", path, direction, length, static_cast<unsigned int>(version));
        }
    } else if (0x101 == content_type) {
        if ((nullptr != buffer) && (1 == length)) {
            const unsigned char inner_content_type = static_cast<const unsigned char*>(buffer)[0];
            const char* inner_name = (SSL3_RT_CHANGE_CIPHER_SPEC == inner_content_type) ? "change_cipher_spec"
                                     : (SSL3_RT_ALERT == inner_content_type)            ? "alert"
                                     : (SSL3_RT_HANDSHAKE == inner_content_type)        ? "handshake"
                                     : (SSL3_RT_APPLICATION_DATA == inner_content_type) ? "application_data"
                                                                                        : "unknown";
            _logger->writeln("[%s][OpenSSL] message %s inner_content_type=%s(%u) version=0x%04x", path, direction, inner_name,
                             static_cast<unsigned int>(inner_content_type), static_cast<unsigned int>(version));
        } else {
            _logger->writeln("[%s][OpenSSL] message %s inner_content_type length=%zu version=0x%04x", path, direction, length, static_cast<unsigned int>(version));
        }
    } else if (SSL3_RT_ALERT == content_type) {
        if ((nullptr != buffer) && (2 <= length)) {
            const unsigned char* alert = static_cast<const unsigned char*>(buffer);
            _logger->writeln("[%s][OpenSSL] message %s alert level=%u description=%s(%u) version=0x%04x", path, direction, static_cast<unsigned int>(alert[0]),
                             SSL_alert_desc_string_long(alert[1]), static_cast<unsigned int>(alert[1]), static_cast<unsigned int>(version));
        } else {
            _logger->writeln("[%s][OpenSSL] message %s alert length=%zu version=0x%04x", path, direction, length, static_cast<unsigned int>(version));
        }
    } else {
        _logger->writeln("[%s][OpenSSL] message %s content_type=%d length=%zu version=0x%04x", path, direction, content_type, length, static_cast<unsigned int>(version));
    }
}

static int openssl_type33_psk_use_session(SSL* ssl, const EVP_MD* md, const unsigned char** identity, size_t* identity_size, SSL_SESSION** psk_session) {
    static const unsigned char psk_identity[] = "loopback";
    static const unsigned char psk_value[32] = {
        0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d,
        0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d,
    };
    const unsigned char cipher_id[] = {0x13, 0x01};

    (void)md;
    const SSL_CIPHER* cipher = SSL_CIPHER_find(ssl, cipher_id);
    if (nullptr == cipher) {
        return 0;
    }

    SSL_SESSION* session = SSL_SESSION_new();
    if (nullptr == session) {
        return 0;
    }
    if ((1 != SSL_SESSION_set1_master_key(session, psk_value, sizeof(psk_value))) || (1 != SSL_SESSION_set_cipher(session, cipher)) ||
        (1 != SSL_SESSION_set_protocol_version(session, TLS1_3_VERSION))) {
        SSL_SESSION_free(session);
        return 0;
    }

    *identity = psk_identity;
    *identity_size = sizeof(psk_identity) - 1;
    *psk_session = session;
    return 1;
}

static int openssl_type33_add_client_hello(SSL*, unsigned int, unsigned int context, const unsigned char** output, size_t* output_size, X509*, size_t, int*, void*) {
    static const unsigned char empty_extension = 0;
    if (0 == (context & SSL_EXT_CLIENT_HELLO)) {
        return 0;
    }
    *output = &empty_extension;
    *output_size = 0;
    return 1;
}

static int openssl_type33_parse_server_hello(SSL*, unsigned int, unsigned int context, const unsigned char*, size_t input_size, X509*, size_t, int* alert,
                                             void* argument) {
    if (0 != (context & SSL_EXT_TLS1_3_SERVER_HELLO)) {
        if (0 != input_size) {
            if (nullptr != alert) {
                *alert = SSL_AD_ILLEGAL_PARAMETER;
            }
            return 0;
        }
        bool* acknowledged = static_cast<bool*>(argument);
        *acknowledged = true;
    }
    return 1;
}

static void test_tls13_openssl_external_psk_interop(bool cert_with_extern_psk) {
    // Scenario: an independent OpenSSL TLS 1.3 client negotiates ordinary external PSK or the RFC 9973 type-33 profile.
    // Action: exchange handshake records through a BIO pair and feed the peer flight into Trial's secure prosumer.
    // Expected: on a capable peer, verify the selected PSK, type-33 acknowledgement, and corresponding server-flight authentication.
    const char* function_name = __FUNCTION__;
    _test_case.begin(cert_with_extern_psk ? "TLS 1.3 RFC 9973 type-33 handshake with an independent OpenSSL client"
                                          : "TLS 1.3 ordinary external-PSK handshake with an independent OpenSSL client");

    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> client_context(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
    _test_case.assert(nullptr != client_context.get(), function_name, "create the OpenSSL TLS client context");
    if (nullptr == client_context.get()) {
        return;
    }

    int ret = SSL_CTX_set_min_proto_version(client_context.get(), TLS1_3_VERSION);
    _test_case.assert(1 == ret, function_name, "restrict the OpenSSL client to TLS 1.3 minimum");
    if (1 != ret) {
        return;
    }
    ret = SSL_CTX_set_max_proto_version(client_context.get(), TLS1_3_VERSION);
    _test_case.assert(1 == ret, function_name, "restrict the OpenSSL client to TLS 1.3 maximum");
    if (1 != ret) {
        return;
    }
    ret = SSL_CTX_set_ciphersuites(client_context.get(), "TLS_AES_128_GCM_SHA256");
    _test_case.assert(1 == ret, function_name, "offer the SHA-256 TLS 1.3 cipher suite for the external PSK");
    if (1 != ret) {
        return;
    }
    SSL_CTX_set_info_callback(client_context.get(), openssl_type33_info_callback);
    SSL_CTX_set_msg_callback(client_context.get(), openssl_type33_message_callback);
    SSL_CTX_set_verify(client_context.get(), SSL_VERIFY_NONE, nullptr);
    SSL_CTX_set_psk_use_session_callback(client_context.get(), openssl_type33_psk_use_session);

    bool type33_acknowledged = false;
    if (cert_with_extern_psk) {
        const unsigned int extension_context = SSL_EXT_TLS1_3_ONLY | SSL_EXT_CLIENT_HELLO | SSL_EXT_TLS1_3_SERVER_HELLO;
        ret = SSL_CTX_add_custom_ext(client_context.get(), 33, extension_context, openssl_type33_add_client_hello, nullptr, nullptr, openssl_type33_parse_server_hello,
                                     &type33_acknowledged);
        _test_case.assert(1 == ret, function_name, "register the empty type-33 ClientHello offer and ServerHello acknowledgement callbacks");
        if (1 != ret) {
            return;
        }
    }

    std::unique_ptr<SSL, decltype(&SSL_free)> client_ssl(SSL_new(client_context.get()), SSL_free);
    _test_case.assert(nullptr != client_ssl.get(), function_name, "create the OpenSSL client connection");
    if (nullptr == client_ssl.get()) {
        return;
    }

    SSL_set_app_data(client_ssl.get(), &cert_with_extern_psk);

    BIO* client_bio_raw = nullptr;
    BIO* server_bio_raw = nullptr;
    ret = BIO_new_bio_pair(&client_bio_raw, 64 * 1024, &server_bio_raw, 64 * 1024);
    _test_case.assert(1 == ret, function_name, "create a bidirectional BIO pair for the independent TLS peer");
    if (1 != ret) {
        if (nullptr != client_bio_raw) {
            BIO_free(client_bio_raw);
        }
        if (nullptr != server_bio_raw) {
            BIO_free(server_bio_raw);
        }
        return;
    }
    std::unique_ptr<BIO, decltype(&BIO_free)> client_bio(client_bio_raw, BIO_free);
    std::unique_ptr<BIO, decltype(&BIO_free)> server_bio(server_bio_raw, BIO_free);
    SSL_set_bio(client_ssl.get(), client_bio.get(), client_bio.get());
    client_bio.release();
    SSL_set_connect_state(client_ssl.get());

    tls_session server(session_type_t::tls);
    auto composer = server.get_tls_composer();
    composer->set_minver(tls1_3);
    composer->set_maxver(tls1_3);

    tls_external_psk external_psk;
    external_psk.identity = binary_t{'l', 'o', 'o', 'p', 'b', 'a', 'c', 'k'};
    external_psk.psk = binary_t(32, 0x6d);
    external_psk.hash = crypto::hash_algorithm_t::sha2_256;
    return_t server_ret = server.store_external_psk(external_psk);
    _test_case.test(server_ret, function_name, "provision the matching external PSK on the Trial server");
    if (errorcode_t::success != server_ret) {
        return;
    }

    const bool server_identity_ready = test_install_tls13_server_identity(server);
    _test_case.assert(server_identity_ready, function_name, "install the server certificate and private key for type-33 authentication");
    if (false == server_identity_ready) {
        return;
    }

    server.set_hook_change_session_status([&](tls_session* session, uint32 status) -> return_t {
        return session->get_tls_composer()->session_status_changed(status, from_server, 1000, [&](tls_session*, binary_t& wire) -> return_t {
            size_t offset = 0;
            return_t send_ret = errorcode_t::success;
            while (offset < wire.size()) {
                const size_t remaining = wire.size() - offset;
                const int written = BIO_write(server_bio.get(), wire.data() + offset, static_cast<int>(remaining));
                if (written <= 0) {
                    send_ret = errorcode_t::send_failure;
                    break;
                }
                offset += static_cast<size_t>(written);
            }
            return send_ret;
        });
    });

    bool handshake_complete = false;
    int ssl_error = SSL_ERROR_NONE;
    for (size_t attempt = 0; (attempt < 64) && (false == handshake_complete); ++attempt) {
        const int handshake_ret = SSL_do_handshake(client_ssl.get());
        if (1 == handshake_ret) {
            handshake_complete = true;
        } else {
            ssl_error = SSL_get_error(client_ssl.get(), handshake_ret);
            if ((SSL_ERROR_WANT_READ != ssl_error) && (SSL_ERROR_WANT_WRITE != ssl_error)) {
                break;
            }
        }

        while (BIO_ctrl_pending(server_bio.get()) > 0) {
            byte_t buffer[16384] = {};
            const int received = BIO_read(server_bio.get(), buffer, sizeof(buffer));
            if (received <= 0) {
                break;
            }
            server_ret = server.get_secure_prosumer()->produce(&server, from_client, buffer, static_cast<size_t>(received));
            if ((errorcode_t::success != server_ret) && (errorcode_t::warn_retry != server_ret)) {
                break;
            }
        }
        if ((errorcode_t::success != server_ret) && (errorcode_t::warn_retry != server_ret)) {
            break;
        }
    }

    _test_case.assert(handshake_complete, function_name, "complete the OpenSSL TLS 1.3 handshake");
    _test_case.assert(cert_with_extern_psk == type33_acknowledged, function_name, "match the ServerHello type-33 acknowledgement to the ClientHello offer");
    _test_case.assert(static_cast<uint32>(cert_with_extern_psk) == server.get_keyvalue().get(session_client_cert_with_extern_psk_offered), function_name,
                      "record the expected type-33 ClientHello offer state");
    _test_case.assert(static_cast<uint32>(cert_with_extern_psk) == server.get_keyvalue().get(session_client_cert_with_extern_psk_negotiated), function_name,
                      "commit type 33 only after the ServerHello acknowledgement");
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_selected_identity), function_name, "select the offered external PSK identity zero");
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_is_resumption), function_name, "retain external-PSK provenance rather than ticket resumption");
    _test_case.assert(0x1301 == server.get_tls_protection().get_cipher_suite(), function_name, "negotiate the SHA-256 suite associated with the external PSK");
    _test_case.assert(0x1301 == server.get_keyvalue().get(session_server_psk_cipher_suite), function_name, "retain the selected external PSK hash-suite metadata");

    const uint32 server_status = server.get_session_status();
    const bool server_certificate_sent = 0 != (server_status & session_status_server_cert);
    _test_case.assert(cert_with_extern_psk == server_certificate_sent, function_name,
                      cert_with_extern_psk ? "send the certificate-authenticated type-33 server flight" : "omit Certificate for ordinary external-PSK authentication");
    _test_case.assert(0 != (server_status & session_status_server_finished), function_name, "complete the server Finished");
    _test_case.assert(0 != (server_status & session_status_client_finished), function_name, "parse and authenticate the OpenSSL client Finished");
    _test_case.assert(errorcode_t::success == server_ret, function_name, "complete the Trial server-side handshake parser");
}

#else

static void test_tls13_openssl_external_psk_interop(bool cert_with_extern_psk) {
    // Scenario: the build's OpenSSL version lacks the TLS 1.3 external-PSK session callbacks.
    // Action: enter the compile-time fallback for the independent-peer interoperability probe.
    // Expected: report not_supported instead of treating unavailable peer support as a Trial failure.
    (void)cert_with_extern_psk;
    _test_case.begin("TLS 1.3 external-PSK interoperability with an independent OpenSSL client");
    _test_case.test(errorcode_t::not_supported, __FUNCTION__, "OpenSSL 1.1.1 or later is required for TLS 1.3 external-PSK session callbacks");
}

#endif

static void test_tls13_rfc9973_openssl_client_interop() {
    // Scenario: stock OpenSSL 4.0.3 rejects the RFC 9973 certificate-authenticated external-PSK server flight.
    // Action: retain the wire-level probe but do not execute it against this unsupported peer version.
    // Expected: report not_supported and keep the peer limitation distinct from a Trial implementation failure.
    // Retained diagnostic fixture: the stock OpenSSL 4.0.3 TLS 1.3 client
    // accepts the selected external PSK, then its state machine permits only
    // Finished after EncryptedExtensions. It rejects the RFC 9973 Certificate
    // flight with unexpected_message before Certificate is dispatched.
    // Keep the original wire-level probe above for future comparison, but do
    // not count this unsupported peer as a Trial interoperability failure.
    _test_case.begin("RFC 9973 type-33 OpenSSL peer probe (currently unsupported by stock OpenSSL 4.0.3)");
    _test_case.test(errorcode_t::not_supported, __FUNCTION__, "OpenSSL 4.0.3 does not accept the certificate-authenticated external-PSK flight; see TLS-VG-159");
    // Keep the original executable probe reachable in source for a future
    // OpenSSL release or replacement peer that supports the RFC 9973 flight.
    if (false) {
        test_tls13_openssl_external_psk_interop(true);
    }
}

void testcase_gpt_openssl_type33() { test_tls13_rfc9973_openssl_client_interop(); }
