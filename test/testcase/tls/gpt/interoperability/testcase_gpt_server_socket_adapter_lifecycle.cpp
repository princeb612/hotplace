/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file testcase_gpt_server_socket_adapter_lifecycle.cpp
 * @desc Unit coverage for the TLS server-socket adapter ownership used by httpserver1.
 *
 * The applet creates a backend adapter, lets http_server initialize its TLS socket,
 * then releases the server and adapter. This testcase stops at that adapter boundary:
 * it does not build an HTTP server, open a listener, start workers, or accept clients.
 */

#include "sample.hpp"

static const char* server_socket_adapter_ciphersuites() {
    return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:"
           "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:"
           "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:"
           "TLS_AES_128_CCM_SHA256";
}

static void test_server_socket_adapter_lifecycle(uint32 backend_scheme, const char* backend_name, const char* cert_file, const char* key_file,
                                                 bool shutdown_before_release) {
    _test_case.begin("%s server socket adapter lifecycle (%s)", backend_name, shutdown_before_release ? "shutdown" : "destructor");

    server_socket_builder builder;
    server_socket_adapter* adapter = builder.set(backend_scheme).build_adapter();
    bool valid = (nullptr != adapter);
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "%s adapter construction", backend_name);
    if (false == valid) {
        return;
    }

    return_t ret = adapter->startup(socket_scheme_tls, cert_file, key_file, server_socket_adapter_ciphersuites(), 0);
    _test_case.test(ret, __FUNCTION__, "%s TLS socket startup", backend_name);
    valid = (errorcode_t::success == ret);

    if (valid) {
        server_socket* socket = adapter->get_server_socket(socket_scheme_tls);
        valid = (nullptr != socket) && socket->support_tls();
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "%s adapter owns a TLS server socket", backend_name);
        if (valid) {
            ret = adapter->enable_alpn("h2");
            _test_case.test(ret, __FUNCTION__, "%s adapter configures the TLS ALPN selector", backend_name);
        }
    }

    if (shutdown_before_release) {
        ret = adapter->shutdown(socket_scheme_tls);
        _test_case.test(ret, __FUNCTION__, "%s TLS socket shutdown", backend_name);
    }

    /*
     * In the shutdown case the adapter map is already empty.
     * Otherwise its destructor must release the still-registered socket.
     * LSan observes both ownership paths when the testcase process exits.
     */
    adapter->release();
}

void testcase_gpt_server_socket_adapter_lifecycle() {
    // OpenSSL loads the applet's certificate and private key into its SSL_CTX.
    test_server_socket_adapter_lifecycle(socket_scheme_openssl, "OpenSSL", "server-ecdsa.crt", "server-ecdsa.key", true);
    test_server_socket_adapter_lifecycle(socket_scheme_openssl, "OpenSSL", "server-ecdsa.crt", "server-ecdsa.key", false);

    // The applet preloads Trial credentials into tls_advisor before creating its adapter.
    return_t ret = load_certificate("server-ecdsa.crt", "server-ecdsa.key", nullptr);
    _test_case.test(ret, __FUNCTION__, "load the applet's Trial server identity");
    if (errorcode_t::success != ret) {
        return;
    }

    test_server_socket_adapter_lifecycle(socket_scheme_trial, "Trial", "", "", true);
    test_server_socket_adapter_lifecycle(socket_scheme_trial, "Trial", "", "", false);
}
