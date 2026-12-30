/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file testcase_gpt_tls_backend_cross_interop.cpp
 * @desc TLS 1.3 loopback interoperability between the OpenSSL and Trial backends.
 *
 * Each direction uses one backend for the server and the other for the client.
 * The test verifies handshake completion, application-data echo, and orderly
 * listener/adapter teardown.
 */

#include "../../../net/gpt/network_server_loopback.hpp"
#include "testcase_gpt_common.hpp"

namespace hotplace {
namespace net {

static const char* tls_backend_cross_ciphersuites() {
    return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:"
           "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:"
           "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:"
           "TLS_AES_128_CCM_SHA256";
}

static void testcase_tls_backend_cross_case(bool openssl_server) {
    const char* server_backend = openssl_server ? "OpenSSL" : "Trial";
    const char* client_backend = openssl_server ? "Trial" : "OpenSSL";
    _test_case.begin("TLS 1.3 cross-backend loopback: %s server / %s client", server_backend, client_backend);

    if (false == openssl_server) {
        return_t ret = load_certificate("server-ecdsa.crt", "server-ecdsa.key", nullptr);
        _test_case.test(ret, __FUNCTION__, "install the applet's server identity for the Trial backend");
        if (errorcode_t::success != ret) {
            return;
        }
    }

    server_socket_builder builder;
    server_socket_adapter* adapter = builder.set(openssl_server ? socket_scheme_openssl : socket_scheme_trial).build_adapter();
    bool valid = (nullptr != adapter);
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "%s server adapter construction", server_backend);
    if (false == valid) {
        return;
    }

    const char* cert_file = openssl_server ? "server-ecdsa.crt" : "";
    const char* key_file = openssl_server ? "server-ecdsa.key" : "";
    return_t ret = adapter->startup(socket_scheme_tls, cert_file, key_file, tls_backend_cross_ciphersuites(), 0);
    _test_case.test(ret, __FUNCTION__, "%s server TLS startup", server_backend);
    if (errorcode_t::success != ret) {
        adapter->release();
        return;
    }

    server_socket* socket = adapter->get_server_socket(socket_scheme_tls);
    valid = (nullptr != socket) && socket->support_tls();
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "%s adapter exposes its TLS server socket", server_backend);

    test_network_server_loopback_state state;
    uint16 listen_port = 0;
    if (valid) {
        ret = test_network_server_loopback_select_port(&listen_port);
        valid = (errorcode_t::success == ret) && (0 != listen_port);
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "%s server selects a loopback port for the backend exchange",
                        server_backend);
    }
    if (valid && openssl_server) {
        trial_tls_client_socket client(tls1_3);
        test_network_server_loopback_run_case("OpenSSL server / Trial client TLS 1.3 echo", socket, client, true, &state, listen_port);
    } else if (valid) {
        openssl_tls_context client_context(tlscontext_flag_tls | tlscontext_flag_allow_tls1_3);
        client_context.set_verify(0);
        openssl_tls* client_tls = new openssl_tls(&client_context);
        openssl_tls_client_socket client(client_tls);
        client_tls->release();
        test_network_server_loopback_run_case("Trial server / OpenSSL client TLS 1.3 echo", socket, client, true, &state, listen_port);
    }

    ret = adapter->shutdown(socket_scheme_tls);
    _test_case.test(ret, __FUNCTION__, "%s server adapter releases its TLS socket after the loopback exchange", server_backend);
    adapter->release();
}

}  // namespace net
}  // namespace hotplace

void testcase_gpt_tls_backend_cross_interop() {
    hotplace::net::testcase_tls_backend_cross_case(true);
    hotplace::net::testcase_tls_backend_cross_case(false);
}
