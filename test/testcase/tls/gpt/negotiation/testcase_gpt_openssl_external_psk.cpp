/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_openssl_external_psk.cpp
 * @author GPT
 * @desc   OpenSSL interoperability for ordinary TLS 1.3 external PSK and certificate fallback.
 */

#include <memory>
#include <string>

#include "testcase_gpt_common.hpp"

#if OPENSSL_VERSION_NUMBER >= 0x10101000L

struct openssl_external_psk_client_config {
    binary_t identity;
    binary_t psk;
    uint16 cipher_suite;
};

static int openssl_external_psk_use_session(SSL* ssl, const EVP_MD*, const unsigned char** identity, size_t* identity_size, SSL_SESSION** psk_session) {
    auto config = static_cast<openssl_external_psk_client_config*>(SSL_get_app_data(ssl));
    if (nullptr == config) {
        return 0;
    }

    const unsigned char cipher_id[] = {static_cast<unsigned char>(config->cipher_suite >> 8), static_cast<unsigned char>(config->cipher_suite & 0xff)};
    const SSL_CIPHER* cipher = SSL_CIPHER_find(ssl, cipher_id);
    if (nullptr == cipher) {
        return 0;
    }

    SSL_SESSION* session = SSL_SESSION_new();
    if (nullptr == session) {
        return 0;
    }
    if ((1 != SSL_SESSION_set1_master_key(session, config->psk.data(), config->psk.size())) || (1 != SSL_SESSION_set_cipher(session, cipher)) ||
        (1 != SSL_SESSION_set_protocol_version(session, TLS1_3_VERSION))) {
        SSL_SESSION_free(session);
        return 0;
    }

    *identity = config->identity.data();
    *identity_size = config->identity.size();
    *psk_session = session;
    return 1;
}

static return_t openssl_external_psk_deliver_client_records(BIO* peer_bio, tls_session& server) {
    return_t ret = errorcode_t::success;
    while (BIO_ctrl_pending(peer_bio) > 0) {
        byte_t buffer[16384] = {};
        int received = BIO_read(peer_bio, buffer, sizeof(buffer));
        if (received <= 0) {
            ret = errorcode_t::unexpected;
            break;
        }
        ret = server.get_secure_prosumer()->produce(&server, from_client, buffer, static_cast<size_t>(received));
        if ((errorcode_t::success != ret) && (errorcode_t::warn_retry != ret)) {
            break;
        }
    }
    return ret;
}

static void test_tls13_openssl_external_psk_case(const char* scenario, const binary_t& client_identity, const binary_t& server_identity, const binary_t& psk,
                                                 crypto::hash_algorithm_t hash, uint16 cipher_suite, const char* cipher_suite_name, bool expect_psk_selected) {
    // Scenario: an independent OpenSSL TLS 1.3 client offers an ordinary external PSK.
    // Action: negotiate with the Trial server, then exchange application data in both directions.
    // Expected: a matching identity uses the PSK-only flight; an unknown identity falls back to Certificate authentication.
    const char* function_name = __FUNCTION__;
    _test_case.begin(scenario);

    openssl_external_psk_client_config client_config;
    client_config.identity = client_identity;
    client_config.psk = psk;
    client_config.cipher_suite = cipher_suite;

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
    ret = SSL_CTX_set_ciphersuites(client_context.get(), cipher_suite_name);
    _test_case.assert(1 == ret, function_name, "configure the hash-compatible TLS 1.3 cipher suite");
    if (1 != ret) {
        return;
    }
    SSL_CTX_set_verify(client_context.get(), SSL_VERIFY_NONE, nullptr);
    SSL_CTX_set_psk_use_session_callback(client_context.get(), openssl_external_psk_use_session);

    std::unique_ptr<SSL, decltype(&SSL_free)> client_ssl(SSL_new(client_context.get()), SSL_free);
    _test_case.assert(nullptr != client_ssl.get(), function_name, "create the OpenSSL client connection");
    if (nullptr == client_ssl.get()) {
        return;
    }
    SSL_set_app_data(client_ssl.get(), &client_config);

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
    external_psk.identity = server_identity;
    external_psk.psk = psk;
    external_psk.hash = hash;
    return_t server_ret = server.store_external_psk(external_psk);
    _test_case.test(server_ret, function_name, "provision the server's external PSK identity and hash");
    if (errorcode_t::success != server_ret) {
        return;
    }

    const bool server_identity_ready = test_install_tls13_server_identity(server);
    _test_case.assert(server_identity_ready, function_name, "install the certificate and private key required for full-handshake fallback");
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
    for (size_t attempt = 0; attempt < 64; ++attempt) {
        const int handshake_ret = SSL_do_handshake(client_ssl.get());
        if (1 != handshake_ret) {
            ssl_error = SSL_get_error(client_ssl.get(), handshake_ret);
            if ((SSL_ERROR_WANT_READ != ssl_error) && (SSL_ERROR_WANT_WRITE != ssl_error)) {
                break;
            }
        }

        server_ret = openssl_external_psk_deliver_client_records(server_bio.get(), server);
        if ((errorcode_t::success != server_ret) && (errorcode_t::warn_retry != server_ret)) {
            break;
        }
        if (1 == handshake_ret) {
            handshake_complete = true;
            break;
        }
    }

    _test_case.assert(handshake_complete, function_name, "complete the OpenSSL TLS 1.3 handshake");
    _test_case.assert(1 == SSL_is_init_finished(client_ssl.get()), function_name, "mark the OpenSSL client handshake as complete");
    if (false == handshake_complete) {
        _logger->writeln("[OpenSSL external-PSK] handshake stopped: ssl_error=%d state=%s", ssl_error, SSL_state_string_long(client_ssl.get()));
        return;
    }

    const uint32 server_status = server.get_session_status();
    const bool server_certificate_sent = 0 != (server_status & session_status_server_cert);
    const bool server_certificate_verify_sent = 0 != (server_status & session_status_server_cert_verified);
    const uint16 selected_identity = server.get_keyvalue().get(session_server_psk_selected_identity);
    _test_case.assert(expect_psk_selected ? (0 == selected_identity) : (0xffff == selected_identity), function_name,
                      "select identity zero only when the server recognizes the offered external PSK");
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_is_resumption), function_name,
                      "keep the selected credential distinct from ticket-backed resumption");
    _test_case.assert(expect_psk_selected ? (false == server_certificate_sent) : server_certificate_sent, function_name,
                      "send Certificate only when the external PSK is not selected");
    _test_case.assert(expect_psk_selected ? (false == server_certificate_verify_sent) : server_certificate_verify_sent, function_name,
                      "send CertificateVerify only on the certificate-authenticated fallback path");
    _test_case.assert(0 != (server_status & session_status_server_finished), function_name, "complete the server Finished");
    _test_case.assert(0 != (server_status & session_status_client_finished), function_name, "parse and authenticate the OpenSSL client Finished");
    _test_case.assert(errorcode_t::success == server_ret, function_name, "complete the Trial server-side handshake parser");
    _test_case.assert(cipher_suite == server.get_tls_protection().get_cipher_suite(), function_name, "negotiate the configured TLS 1.3 cipher suite");

    const std::string client_message = "openssl-client-to-trial";
    const int client_written = SSL_write(client_ssl.get(), client_message.data(), static_cast<int>(client_message.size()));
    _test_case.assert(static_cast<int>(client_message.size()) == client_written, function_name, "write OpenSSL client application data");
    if (static_cast<int>(client_message.size()) != client_written) {
        return;
    }

    server_ret = openssl_external_psk_deliver_client_records(server_bio.get(), server);
    _test_case.test(server_ret, function_name, "Trial decrypts and dispatches the OpenSSL application-data record");
    if (errorcode_t::success != server_ret) {
        return;
    }

    char received_client_message[128] = {};
    size_t received_client_size = 0;
    server_ret = server.get_secure_prosumer()->consume(SOCK_STREAM, 1000, received_client_message, sizeof(received_client_message), &received_client_size);
    _test_case.test(server_ret, function_name, "read the OpenSSL application data from the Trial secure prosumer");
    if (errorcode_t::success != server_ret) {
        return;
    }
    _test_case.assert(client_message == std::string(received_client_message, received_client_size), function_name,
                      "preserve the OpenSSL-to-Trial application-data payload");

    const std::string server_message = "trial-to-openssl-client";
    tls_record_application_data server_record(&server, server_message);
    binary_t server_wire;
    server_ret = server_record.write(from_server, server_wire);
    _test_case.test(server_ret, function_name, "encrypt Trial application data with the negotiated server traffic keys");
    if (errorcode_t::success != server_ret) {
        return;
    }

    const int server_written = BIO_write(server_bio.get(), server_wire.data(), static_cast<int>(server_wire.size()));
    _test_case.assert(static_cast<int>(server_wire.size()) == server_written, function_name, "deliver the Trial application-data record to the OpenSSL peer");
    if (static_cast<int>(server_wire.size()) != server_written) {
        return;
    }

    char received_server_message[128] = {};
    const int received_server_size = SSL_read(client_ssl.get(), received_server_message, sizeof(received_server_message));
    _test_case.assert(static_cast<int>(server_message.size()) == received_server_size, function_name, "OpenSSL decrypts and reads Trial application data");
    if (static_cast<int>(server_message.size()) == received_server_size) {
        _test_case.assert(server_message == std::string(received_server_message, static_cast<size_t>(received_server_size)), function_name,
                          "preserve the Trial-to-OpenSSL application-data payload");
    }
}

void testcase_gpt_openssl_external_psk() {
    const binary_t identity_sha256 = {'l', 'o', 'o', 'p', 'b', 'a', 'c', 'k'};
    const binary_t identity_sha384 = {'l', 'o', 'o', 'p', 'b', 'a', 'c', 'k', '-', 's', 'h', 'a', '3', '8', '4'};
    const binary_t psk_sha256(32, 0x6d);
    const binary_t psk_sha384(48, 0x4c);
    const binary_t unknown_identity = {'u', 'n', 'k', 'n', 'o', 'w', 'n', '-', 'p', 's', 'k'};

    test_tls13_openssl_external_psk_case("OpenSSL TLS 1.3 SHA-256 external PSK interop with bidirectional application data", identity_sha256, identity_sha256, psk_sha256,
                                         crypto::hash_algorithm_t::sha2_256, 0x1301, "TLS_AES_128_GCM_SHA256", true);
    test_tls13_openssl_external_psk_case("OpenSSL TLS 1.3 SHA-384 external PSK interop with bidirectional application data", identity_sha384, identity_sha384, psk_sha384,
                                         crypto::hash_algorithm_t::sha2_384, 0x1302, "TLS_AES_256_GCM_SHA384", true);
    test_tls13_openssl_external_psk_case("OpenSSL TLS 1.3 unknown external-PSK identity falls back to certificate authentication", unknown_identity, identity_sha256,
                                         psk_sha256, crypto::hash_algorithm_t::sha2_256, 0x1301, "TLS_AES_128_GCM_SHA256", false);
}

#else

void testcase_gpt_openssl_external_psk() {
    // Scenario under test: the build's OpenSSL version does not provide TLS 1.3 external-PSK session callbacks.
    // Action: execute the registered interoperability entry point without the required OpenSSL API.
    // Expected: report not_supported rather than classify the unsupported peer API as a Trial TLS failure.
    _test_case.begin("OpenSSL TLS 1.3 external-PSK interoperability");
    _test_case.test(errorcode_t::not_supported, __FUNCTION__, "OpenSSL 1.1.1 or later is required for TLS 1.3 external-PSK session callbacks");
}

#endif
