/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp_network_server.cpp
 * @author GPT
 * @desc   TLS-owned Network Server loopback coverage for Trial and OpenSSL adapters.
 */

#include <algorithm>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <new>
#include <utility>
#include <vector>
#if defined __linux__
#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#endif

#include "../../../net/gpt/network_server_loopback.hpp"
#include "../../../net/gpt/network_session_test_support.hpp"
#include "testcase_gpt_common.hpp"

namespace hotplace {
namespace net {

class test_network_server_loopback_trial_socket : public trial_tls_server_socket {
   public:
    test_network_server_loopback_trial_socket(test_network_server_loopback_state* state, class test_network_server_loopback_identity* identity);
    return_t open(socket_context_t** handle, unsigned int family, uint16 port) override {
        return_t ret = naive_tcp_server_socket::open(handle, family, port);
        if (errorcode_t::success == ret) {
            ret = test_network_server_loopback_capture_port(handle, _state);
        }
        return ret;
    }
    return_t tls_accept(socket_context_t** handle, socket_t cli_socket) override;

   private:
    test_network_server_loopback_state* _state;
    class test_network_server_loopback_identity* _identity;
};

class test_network_server_loopback_openssl_socket : public openssl_tls_server_socket {
   public:
    test_network_server_loopback_openssl_socket(test_network_server_loopback_state* state, openssl_tls* tls) : openssl_tls_server_socket(tls), _state(state) {}
    return_t open(socket_context_t** handle, unsigned int family, uint16 port) override {
        return_t ret = naive_tcp_server_socket::open(handle, family, port);
        if (errorcode_t::success == ret) {
            ret = test_network_server_loopback_capture_port(handle, _state);
        }
        return ret;
    }

   private:
    test_network_server_loopback_state* _state;
};

class test_network_server_loopback_identity {
   public:
    bool create() {
        crypto::EVP_PKEY_CTX_ptr key_context(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
        if (false == assert_step((nullptr != key_context.get()), __FUNCTION__, "allocate ephemeral RSA key context")) {
            return false;
        }

        int result = EVP_PKEY_keygen_init(key_context.get());
        if (false == assert_step((1 == result), __FUNCTION__, "initialize ephemeral RSA key generation")) {
            return false;
        }
        result = EVP_PKEY_CTX_set_rsa_keygen_bits(key_context.get(), 2048);
        if (false == assert_step((1 == result), __FUNCTION__, "configure ephemeral RSA key size")) {
            return false;
        }

        EVP_PKEY* key = nullptr;
        result = EVP_PKEY_keygen(key_context.get(), &key);
        _key.reset(key);
        if (false == assert_step((1 == result) && (nullptr != _key.get()), __FUNCTION__, "generate ephemeral RSA key")) {
            return false;
        }

        _certificate.reset(X509_new());
        if (false == assert_step((nullptr != _certificate.get()), __FUNCTION__, "allocate ephemeral X509 certificate")) {
            return false;
        }
        result = X509_set_version(_certificate.get(), 2);
        if (false == assert_step((1 == result), __FUNCTION__, "set X509 certificate version")) {
            return false;
        }
        result = ASN1_INTEGER_set(X509_get_serialNumber(_certificate.get()), 1);
        if (false == assert_step((1 == result), __FUNCTION__, "set X509 certificate serial number")) {
            return false;
        }
        bool valid = (nullptr != X509_gmtime_adj(X509_get_notBefore(_certificate.get()), 0));
        if (false == assert_step(valid, __FUNCTION__, "set X509 certificate notBefore")) {
            return false;
        }
        valid = (nullptr != X509_gmtime_adj(X509_get_notAfter(_certificate.get()), 3600));
        if (false == assert_step(valid, __FUNCTION__, "set X509 certificate notAfter")) {
            return false;
        }
        result = X509_set_pubkey(_certificate.get(), _key.get());
        if (false == assert_step((1 == result), __FUNCTION__, "set X509 certificate public key")) {
            return false;
        }

        std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)> subject(X509_NAME_new(), X509_NAME_free);
        if (false == assert_step((nullptr != subject.get()), __FUNCTION__, "allocate X509 subject name")) {
            return false;
        }
        static const unsigned char common_name[] = "network-server-loopback";
        result = X509_NAME_add_entry_by_txt(subject.get(), "CN", MBSTRING_ASC, common_name, -1, -1, 0);
        if (false == assert_step((1 == result), __FUNCTION__, "add X509 common name")) {
            return false;
        }
        result = X509_set_subject_name(_certificate.get(), subject.get());
        if (false == assert_step((1 == result), __FUNCTION__, "set X509 subject name")) {
            return false;
        }
        result = X509_set_issuer_name(_certificate.get(), subject.get());
        if (false == assert_step((1 == result), __FUNCTION__, "set X509 issuer name")) {
            return false;
        }
        result = X509_sign(_certificate.get(), _key.get(), EVP_sha256());
        if (false == assert_step((result > 0), __FUNCTION__, "sign ephemeral X509 certificate with SHA-256")) {
            return false;
        }
        result = X509_verify(_certificate.get(), _key.get());
        if (false == assert_step((1 == result), __FUNCTION__, "verify ephemeral X509 certificate signature")) {
            return false;
        }
        return true;
    }

    return_t install_trial(tls_session* session) const {
        if ((nullptr == session) || (nullptr == _key.get()) || (nullptr == _certificate.get())) {
            return errorcode_t::invalid_parameter;
        }
        crypto_key_object private_key(_key.get(), keydesc(KID_TLS_SERVER_CERTIFICATE_PRIVATE));
        crypto_key_object public_certificate(_key.get(), _certificate.get(), keydesc(KID_TLS_SERVER_CERTIFICATE_PUBLIC));
        auto& keys = session->get_tls_protection().get_key();
        return_t ret = keys.add(std::move(private_key), true);
        if (errorcode_t::success == ret) {
            ret = keys.add(std::move(public_certificate), true);
        }
        return ret;
    }

    return_t install_openssl(SSL_CTX* context) const {
        if ((nullptr == context) || (nullptr == _key.get()) || (nullptr == _certificate.get())) {
            return errorcode_t::invalid_parameter;
        }
        if ((1 != SSL_CTX_use_certificate(context, _certificate.get())) || (1 != SSL_CTX_use_PrivateKey(context, _key.get())) ||
            (1 != SSL_CTX_check_private_key(context))) {
            return errorcode_t::invalid_context;
        }
        return errorcode_t::success;
    }

   private:
    bool assert_step(bool valid, const char* function, const char* message) const {
        _test_case.test((valid) ? errorcode_t::success : errorcode_t::invalid_parameter, function, message);
        return valid;
    }

    crypto::EVP_PKEY_ptr _key;
    crypto::X509_ptr _certificate;
};

inline test_network_server_loopback_trial_socket::test_network_server_loopback_trial_socket(test_network_server_loopback_state* state,
                                                                                            test_network_server_loopback_identity* identity)
    : trial_tls_server_socket(tls1_3, tls1_3), _state(state), _identity(identity) {}

inline return_t test_network_server_loopback_trial_socket::tls_accept(socket_context_t** handle, socket_t cli_socket) {
    return_t ret = trial_tls_server_socket::tls_accept(handle, cli_socket);
    if ((errorcode_t::success == ret) && handle && *handle && _identity) {
        ret = _identity->install_trial((*handle)->handle.session);
        if (errorcode_t::success != ret) {
            close(*handle);
            *handle = nullptr;
        }
    }
    return ret;
}

// Scenario: reject TLS Network Server startup when TLS-Accept worker capacity is disabled.
// Action: open a listener with zero concurrent TLS-Accept workers.
// Expected: startup fails without publishing a Network Server context; the listener fixture is released.
static void testcase_network_server_tls_accept_worker_start_failure() {
    _test_case.begin("network_server rejects TLS startup without a TLS Accept worker");

    test_network_server_loopback_state state;
    test_network_server_loopback_trial_socket* socket = new test_network_server_loopback_trial_socket(&state, nullptr);
    network_server server;
    network_multiplexer_context_t* handle = nullptr;
    server_conf conf;
    conf.set(netserver_config_t::serverconf_concurrent_tls_accept, 0);

    return_t ret = server.open(&handle, AF_INET, 0, socket, &conf, test_network_server_loopback_callback, &state);
    bool valid = (errorcode_t::max_reached == ret) && (nullptr == handle) && (0 != state.port.load());
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "TLS Network Server open propagates the absence of configured TLS Accept worker capacity");

    if (nullptr != handle) {
        server.close(handle);
    }
    socket->release();
}

// Scenario: compare TLS 1.3 loopback application-data exchange through the Trial and OpenSSL server adapters.
// Action: create a fresh server identity and run each adapter with its own listener, client and callback state.
// Expected: each independent peer completes the handshake and exchanges the expected application data.
static void testcase_network_server_loopback_tls() {
    _test_case.begin("network_server TLS adapter loopback backends");
    testcase_network_server_tls_accept_worker_start_failure();
    test_network_server_loopback_identity identity;
    bool identity_ready = identity.create();

    if (identity_ready) {
        {
            test_network_server_loopback_state state;
            test_network_server_loopback_trial_socket* socket = new test_network_server_loopback_trial_socket(&state, &identity);
            trial_tls_client_socket client(tls1_3);
            test_network_server_loopback_run_case("network_server Trial TLS 1.3 loopback echo", socket, client, true, &state);
            socket->release();
        }
        {
            test_network_server_loopback_state state;
            openssl_tls_context server_context(tlscontext_flag_tls | tlscontext_flag_allow_tls1_3);
            server_context.set_verify(0);
            return_t identity_ret = identity.install_openssl(server_context.get_ctx());
            _test_case.test((errorcode_t::success == identity_ret) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                            "install OpenSSL loopback identity");
            openssl_tls* server_tls = new openssl_tls(&server_context);
            test_network_server_loopback_openssl_socket* socket = new test_network_server_loopback_openssl_socket(&state, server_tls);
            server_tls->release();

            openssl_tls_context client_context(tlscontext_flag_tls | tlscontext_flag_allow_tls1_3);
            client_context.set_verify(0);
            openssl_tls* client_tls = new openssl_tls(&client_context);
            openssl_tls_client_socket client(client_tls);
            client_tls->release();
            test_network_server_loopback_run_case("network_server OpenSSL TLS 1.3 loopback echo", socket, client, true, &state);
            socket->release();
        }
    }
}

struct test_https_raw_handoff_state {
    test_network_server_loopback_state transport;
    critical_section lock;
    std::condition_variable_any changed;
    std::string request_bytes;
    std::string raw_received;
    bool upgrade_sent;
    return_t callback_result;

    test_https_raw_handoff_state() : upgrade_sent(false), callback_result(errorcode_t::unexpected) {}
};

static return_t test_https_raw_handoff_callback(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* parameter) {
    (void)callback_control;
    test_https_raw_handoff_state* state = reinterpret_cast<test_https_raw_handoff_state*>(parameter);
    if (nullptr == state) {
        return errorcode_t::invalid_parameter;
    }
    if (multiplexer_event_type_t::mux_read != type) {
        return errorcode_t::success;
    }
    if ((nullptr == data_array) || (data_count < 4) || (nullptr == data_array[1]) || (nullptr == data_array[3])) {
        return errorcode_t::invalid_parameter;
    }

    const char* input = reinterpret_cast<const char*>(data_array[1]);
    const size_t input_size = reinterpret_cast<size_t>(data_array[2]);
    network_session* session = reinterpret_cast<network_session*>(data_array[3]);
    bool send_upgrade = false;
    bool echo_raw = false;
    {
        critical_section_guard guard(state->lock);
        if (state->upgrade_sent) {
            state->raw_received.append(input, input_size);
            echo_raw = true;
        } else {
            state->request_bytes.append(input, input_size);
            if (std::string::npos != state->request_bytes.find("\r\n\r\n")) {
                state->upgrade_sent = true;
                send_upgrade = true;
            }
        }
    }

    return_t ret = errorcode_t::success;
    if (send_upgrade) {
        const std::string response =
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Connection: Upgrade\r\n"
            "Upgrade: tls-raw-test\r\n"
            "\r\n"
            "TLS-PREFACE";
        ret = session->send(response.data(), response.size());
    } else if (echo_raw) {
        ret = session->send(input, input_size);
    }

    {
        critical_section_guard guard(state->lock);
        state->callback_result = ret;
    }
    state->changed.notify_all();
    return ret;
}

static bool test_https_raw_handoff_read_exact(http_client& client, const std::string& expected) {
    std::string actual;
    char buffer[4] = {};
    bool valid = true;
    for (uint32 i = 0; (i < 32) && (actual.size() < expected.size()); ++i) {
        size_t received = 0;
        return_t ret = client.read_raw(buffer, sizeof(buffer), &received);
        if ((errorcode_t::success != ret) && (errorcode_t::more_data != ret)) {
            valid = false;
            break;
        }
        if (0 == received) {
            valid = false;
            break;
        }
        actual.append(buffer, received);
    }
    return valid && (actual == expected);
}

// Scenario: preserve the established TLS stream when HTTP/1.1 switches protocols with status 101.
// Action: run an HTTPS client against a fresh OpenSSL-backed Network Server and hand raw bytes to the callback.
// Expected: bytes after the HTTP response remain available as application data on the same TLS connection.
static void testcase_network_server_https_raw_handoff() {
    _test_case.begin("HTTPS client preserves the TLS stream after HTTP/1.1 101 handoff");

    test_network_server_loopback_identity identity;
    const bool identity_ready = identity.create();
    _test_case.test(identity_ready ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "create an ephemeral TLS server identity");
    if (false == identity_ready) {
        return;
    }

    test_https_raw_handoff_state state;
    openssl_tls_context server_context(tlscontext_flag_tls | tlscontext_flag_allow_tls1_3);
    server_context.set_verify(0);
    return_t ret = identity.install_openssl(server_context.get_ctx());
    _test_case.test(ret, __FUNCTION__, "install the ephemeral identity into the OpenSSL server context");
    if (errorcode_t::success != ret) {
        return;
    }

    openssl_tls* server_tls = new openssl_tls(&server_context);
    test_network_server_loopback_openssl_socket* socket = new test_network_server_loopback_openssl_socket(&state.transport, server_tls);
    server_tls->release();

    network_server server;
    network_multiplexer_context_t* handle = nullptr;
    ret = server.open(&handle, AF_INET, 0, socket, nullptr, test_https_raw_handoff_callback, &state);
    socket->release();
    bool opened = (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.transport.port.load());
    _test_case.test(opened ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "open an ephemeral OpenSSL TLS Network Server listener");
    if (false == opened) {
        if (nullptr != handle) {
            server.close(handle);
        }
        return;
    }

    ret = server.consumer_loop_run(handle, 1);
    const bool consumer_started = (errorcode_t::success == ret);
    _test_case.test(consumer_started ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "start the TLS Network Server Consumer");
    if (consumer_started) {
        ret = server.event_loop_run(handle, 1);
    }
    const bool event_started = (errorcode_t::success == ret);
    _test_case.test(event_started ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "start the TLS Network Server event loop");

    http_client client;
    client.set_wto(5000);
    http_response* response = nullptr;
    if (event_started) {
        const std::string url = "https://127.0.0.1:" + std::to_string(state.transport.port.load()) + "/upgrade";
        client.request(url, &response);
    }
    const bool response_valid = (nullptr != response) && (101 == response->status_code());
    _test_case.test(response_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "http_client completes HTTPS response parsing and returns 101");
    const bool preface_valid = response_valid && test_https_raw_handoff_read_exact(client, "TLS-PREFACE");
    _test_case.test(preface_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "read the buffered raw preface from the established TLS transport");

    const std::string raw_payload = "tls-client-probe";
    ret = preface_valid ? client.write_raw(raw_payload.data(), raw_payload.size()) : static_cast<return_t>(errorcode_t::invalid_context);
    _test_case.test(ret, __FUNCTION__, "write raw application bytes through the handed-off TLS transport");
    const bool echo_valid = (errorcode_t::success == ret) && test_https_raw_handoff_read_exact(client, raw_payload);
    _test_case.test(echo_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "read raw TLS application bytes after the HTTP handoff");

    bool callback_valid = false;
    {
        critical_section_guard critical_guard_0(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_0);
        callback_valid = state.changed.wait_for(guard, std::chrono::milliseconds(5000), [&]() { return state.raw_received.size() >= raw_payload.size(); });
    }
    {
        critical_section_guard guard(state.lock);
        callback_valid = callback_valid && (state.request_bytes.find("GET /upgrade HTTP/1.1") != std::string::npos) && (state.raw_received == raw_payload) &&
                         (errorcode_t::success == state.callback_result);
    }
    _test_case.test(callback_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "TLS peer receives the HTTP request and exact post-handoff raw payload");

    if (nullptr != response) {
        response->release();
    }
    client.close();
    const return_t close_result = server.close(handle);
    _test_case.test(close_result, __FUNCTION__, "close the HTTPS raw-handoff Network Server");
}

struct test_https_connect_raw_handoff_state {
    test_network_server_loopback_state transport;
    critical_section lock;
    std::condition_variable_any changed;
    std::string request_bytes;
    std::string raw_received;
    bool tunnel_established;
    return_t callback_result;

    test_https_connect_raw_handoff_state() : tunnel_established(false), callback_result(errorcode_t::unexpected) {}
};

static return_t test_https_connect_raw_handoff_callback(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* parameter) {
    (void)callback_control;
    test_https_connect_raw_handoff_state* state = reinterpret_cast<test_https_connect_raw_handoff_state*>(parameter);
    if (nullptr == state) {
        return errorcode_t::invalid_parameter;
    }
    if (multiplexer_event_type_t::mux_read != type) {
        return errorcode_t::success;
    }
    if ((nullptr == data_array) || (data_count < 4) || (nullptr == data_array[1]) || (nullptr == data_array[3])) {
        return errorcode_t::invalid_parameter;
    }

    const char* input = reinterpret_cast<const char*>(data_array[1]);
    const size_t input_size = reinterpret_cast<size_t>(data_array[2]);
    network_session* session = reinterpret_cast<network_session*>(data_array[3]);
    bool send_established = false;
    bool echo_raw = false;
    {
        critical_section_guard guard(state->lock);
        if (state->tunnel_established) {
            state->raw_received.append(input, input_size);
            echo_raw = true;
        } else {
            state->request_bytes.append(input, input_size);
            if (std::string::npos != state->request_bytes.find("\r\n\r\n")) {
                state->tunnel_established = true;
                send_established = true;
            }
        }
    }

    return_t ret = errorcode_t::success;
    if (send_established) {
        const std::string response =
            "HTTP/1.1 200 Connection Established\r\n"
            "\r\n"
            "TLS-CONNECT-PREFACE";
        ret = session->send(response.data(), response.size());
    } else if (echo_raw) {
        ret = session->send(input, input_size);
    }

    {
        critical_section_guard guard(state->lock);
        state->callback_result = ret;
    }
    state->changed.notify_all();
    return ret;
}

// Scenario: preserve the TLS stream after a successful HTTP CONNECT response.
// Action: tunnel raw application bytes through a fresh HTTPS / Network Server loopback fixture.
// Expected: the client receives the tunnel payload without a second TLS connection or lost buffered bytes.
static void testcase_network_server_https_connect_raw_handoff() {
    _test_case.begin("HTTPS client preserves the TLS stream after successful CONNECT");

    test_https_connect_raw_handoff_state state;
    test_network_server_loopback_identity identity;
    const bool identity_ready = identity.create();
    _test_case.test(identity_ready ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "create an ephemeral TLS server identity");
    if (false == identity_ready) {
        return;
    }

    openssl_tls_context server_context(tlscontext_flag_tls | tlscontext_flag_allow_tls1_3);
    server_context.set_verify(0);
    return_t ret = identity.install_openssl(server_context.get_ctx());
    _test_case.test(ret, __FUNCTION__, "install the ephemeral identity into the OpenSSL server context");
    if (errorcode_t::success != ret) {
        return;
    }

    openssl_tls* server_tls = new openssl_tls(&server_context);
    test_network_server_loopback_openssl_socket* socket = new test_network_server_loopback_openssl_socket(&state.transport, server_tls);
    server_tls->release();

    network_server server;
    network_multiplexer_context_t* handle = nullptr;
    ret = server.open(&handle, AF_INET, 0, socket, nullptr, test_https_connect_raw_handoff_callback, &state);
    socket->release();
    const bool opened = (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.transport.port.load());
    _test_case.test(opened ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "open an ephemeral OpenSSL TLS Network Server listener");
    if (false == opened) {
        if (nullptr != handle) {
            server.close(handle);
        }
        return;
    }

    ret = server.consumer_loop_run(handle, 1);
    const bool consumer_started = (errorcode_t::success == ret);
    _test_case.test(consumer_started ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "start the TLS Network Server Consumer");
    if (consumer_started) {
        ret = server.event_loop_run(handle, 1);
    }
    const bool event_started = (errorcode_t::success == ret);
    _test_case.test(event_started ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "start the TLS Network Server event loop");

    http_request connect_request;
    const std::string request_wire = "CONNECT tunnel.example:443 HTTP/1.1\r\nHost: tunnel.example:443\r\n\r\n";
    ret = connect_request.open(request_wire);
    const bool request_valid = (errorcode_t::success == ret);
    _test_case.test(request_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "compose an authority-form CONNECT request");

    http_client client;
    client.set_wto(5000);
    client.set_url("https://127.0.0.1:" + std::to_string(state.transport.port.load()) + "/");
    http_response* response = nullptr;
    if (event_started && request_valid) {
        client.request(connect_request, &response);
    }
    const bool response_valid = (nullptr != response) && (200 == response->status_code());
    _test_case.test(response_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "http_client completes HTTPS CONNECT and returns the successful response");

    const bool preface_valid = response_valid && test_https_raw_handoff_read_exact(client, "TLS-CONNECT-PREFACE");
    _test_case.test(preface_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "read the buffered CONNECT tunnel preface from the established TLS transport");

    const std::string raw_payload = "tls-connect-probe";
    ret = preface_valid ? client.write_raw(raw_payload.data(), raw_payload.size()) : static_cast<return_t>(errorcode_t::invalid_context);
    _test_case.test(ret, __FUNCTION__, "write raw application bytes through the handed-off TLS tunnel");
    const bool echo_valid = (errorcode_t::success == ret) && test_https_raw_handoff_read_exact(client, raw_payload);
    _test_case.test(echo_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "read raw TLS tunnel bytes after the successful CONNECT handoff");

    bool callback_valid = false;
    {
        critical_section_guard critical_guard_1(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_1);
        callback_valid = state.changed.wait_for(guard, std::chrono::milliseconds(5000), [&]() { return state.raw_received.size() >= raw_payload.size(); });
    }
    {
        critical_section_guard guard(state.lock);
        callback_valid = callback_valid && (state.request_bytes.find("CONNECT tunnel.example:443 HTTP/1.1") == 0) && (state.raw_received == raw_payload) &&
                         (errorcode_t::success == state.callback_result);
    }
    _test_case.test(callback_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "TLS peer receives the CONNECT request and exact post-handoff raw payload");

    if (nullptr != response) {
        response->release();
    }
    client.close();
    const return_t close_result = server.close(handle);
    _test_case.test(close_result, __FUNCTION__, "close the HTTPS CONNECT raw-handoff Network Server");
}

// Scenario: exercise the same successful CONNECT raw-stream handoff with the Trial TLS server adapter.
// Action: create a fresh Trial-backed listener and run the HTTPS CONNECT client exchange.
// Expected: the adapter-independent tunnel contract is preserved by the Trial backend.
static void testcase_network_server_https_connect_raw_handoff_trial_server() {
    _test_case.begin("HTTPS CONNECT raw-stream handoff through the Trial TLS server adapter");

    test_https_connect_raw_handoff_state state;
    test_network_server_loopback_identity identity;
    const bool identity_ready = identity.create();
    _test_case.test(identity_ready ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "create an ephemeral TLS server identity");
    if (false == identity_ready) {
        return;
    }

    test_network_server_loopback_trial_socket* socket = new test_network_server_loopback_trial_socket(&state.transport, &identity);
    network_server server;
    network_multiplexer_context_t* handle = nullptr;
    return_t ret = server.open(&handle, AF_INET, 0, socket, nullptr, test_https_connect_raw_handoff_callback, &state);
    socket->release();
    const bool opened = (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.transport.port.load());
    _test_case.test(opened ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "open an ephemeral Trial TLS Network Server listener");
    if (false == opened) {
        if (nullptr != handle) {
            server.close(handle);
        }
        return;
    }

    ret = server.consumer_loop_run(handle, 1);
    const bool consumer_started = (errorcode_t::success == ret);
    _test_case.test(consumer_started ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "start the Trial TLS Network Server Consumer");
    if (consumer_started) {
        ret = server.event_loop_run(handle, 1);
    }
    const bool event_started = (errorcode_t::success == ret);
    _test_case.test(event_started ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "start the Trial TLS Network Server event loop");

    http_request connect_request;
    const std::string request_wire = "CONNECT trial-tunnel.example:443 HTTP/1.1\r\nHost: trial-tunnel.example:443\r\n\r\n";
    ret = connect_request.open(request_wire);
    const bool request_valid = (errorcode_t::success == ret);
    _test_case.test(request_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "compose an authority-form CONNECT request for the Trial TLS adapter");

    http_client client;
    client.set_wto(5000);
    client.set_url("https://127.0.0.1:" + std::to_string(state.transport.port.load()) + "/");
    http_response* response = nullptr;
    if (event_started && request_valid) {
        client.request(connect_request, &response);
    }
    const bool response_valid = (nullptr != response) && (200 == response->status_code());
    _test_case.test(response_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "complete HTTPS CONNECT through the Trial TLS server adapter");

    const bool preface_valid = response_valid && test_https_raw_handoff_read_exact(client, "TLS-CONNECT-PREFACE");
    _test_case.test(preface_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "read the preserved CONNECT preface from the Trial TLS transport");

    const std::string raw_payload = "trial-tls-connect-probe";
    ret = preface_valid ? client.write_raw(raw_payload.data(), raw_payload.size()) : static_cast<return_t>(errorcode_t::invalid_context);
    _test_case.test(ret, __FUNCTION__, "write raw application bytes through the Trial TLS tunnel");
    const bool echo_valid = (errorcode_t::success == ret) && test_https_raw_handoff_read_exact(client, raw_payload);
    _test_case.test(echo_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "read exact raw echo through the Trial TLS server adapter");

    bool callback_valid = false;
    {
        critical_section_guard critical_guard_2(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_2);
        callback_valid = state.changed.wait_for(guard, std::chrono::milliseconds(5000), [&]() { return state.raw_received.size() >= raw_payload.size(); });
    }
    {
        critical_section_guard guard(state.lock);
        callback_valid = callback_valid && (state.request_bytes.find("CONNECT trial-tunnel.example:443 HTTP/1.1") == 0) && (state.raw_received == raw_payload) &&
                         (errorcode_t::success == state.callback_result);
    }
    _test_case.test(callback_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "Trial TLS peer receives the CONNECT request and exact raw payload");

    if (nullptr != response) {
        response->release();
    }
    client.close();
    const return_t close_result = server.close(handle);
    _test_case.test(close_result, __FUNCTION__, "close the Trial TLS HTTPS CONNECT Network Server");
}

struct network_server_tls_shutdown_test_state {
    critical_section lock;
    std::condition_variable_any changed;
    std::atomic<socket_t> listener_fd;
    std::atomic<uint16> port;
    std::atomic<uint32> accepted_count;
    std::atomic<uint32> tryconnect_count;
    std::atomic<uint32> tls_accept_count;
    std::atomic<uint32> tls_accept_fail_count;
    std::atomic<uint32> tls_stop_count;
    std::atomic<uint32> adapter_context_close_count;
    std::atomic<uint32> connect_callback_count;
    std::atomic<uint32> disconnect_callback_count;
    std::atomic<int> handshake_recv_result;
    bool tls_accept_entered;
    bool block_tls_stop_accept;
    bool tls_stop_accept_entered;
    bool release_tls_stop_accept;
    socket_t session_event_socket;
    network_session* session;
    std::vector<char> cleartext_bytes;

    network_server_tls_shutdown_test_state()
        : listener_fd(INVALID_SOCKET),
          port(0),
          accepted_count(0),
          tryconnect_count(0),
          tls_accept_count(0),
          tls_accept_fail_count(0),
          tls_stop_count(0),
          adapter_context_close_count(0),
          connect_callback_count(0),
          disconnect_callback_count(0),
          handshake_recv_result(-2),
          tls_accept_entered(false),
          block_tls_stop_accept(false),
          tls_stop_accept_entered(false),
          release_tls_stop_accept(false),
          session_event_socket(INVALID_SOCKET),
          session(nullptr) {}
};

class network_server_tls_shutdown_test_protocol : public network_protocol {
   public:
    using network_protocol::read_stream;

    return_t is_kind_of(void* stream, size_t stream_size) const override {
        return (nullptr != stream && 0 != stream_size) ? errorcode_t::success : errorcode_t::more_data;
    }

    return_t read_stream(basic_stream* stream, size_t* consumed_size, protocol_state_t* state, int* priority = nullptr) override {
        if ((nullptr == stream) || (nullptr == consumed_size) || (nullptr == state)) {
            return errorcode_t::invalid_parameter;
        }
        if (priority) {
            *priority = 0;
        }
        if (0 == stream->size()) {
            *consumed_size = 0;
            *state = protocol_state_t::data;
            return errorcode_t::more_data;
        }
        *consumed_size = stream->size();
        *state = protocol_state_t::complete;
        return errorcode_t::success;
    }

    const char* protocol_id() const override { return "network-server-tls-shutdown-probe"; }
};

class network_server_tls_shutdown_test_socket : public naive_tcp_server_socket {
   public:
    explicit network_server_tls_shutdown_test_socket(network_server_tls_shutdown_test_state* state) : _state(state) {}

    return_t open(socket_context_t** handle, unsigned int family, uint16 port) override {
        return_t ret = naive_tcp_server_socket::open(handle, family, port);
        if (errorcode_t::success == ret && handle && *handle) {
            sockaddr_in address = {};
#if defined _WIN32 || defined _WIN64
            int address_length = sizeof(address);
#else
            socklen_t address_length = sizeof(address);
#endif
            if (0 == getsockname((*handle)->fd, (sockaddr*)&address, &address_length)) {
                _state->listener_fd.store((*handle)->fd);
                _state->port.store(ntohs(address.sin_port));
            } else {
                ret = get_lasterror(-1);
            }
        }
        return ret;
    }

    return_t close(socket_context_t* handle) override {
        if (handle && _state) {
            if (handle->fd != _state->listener_fd.load()) {
                _state->adapter_context_close_count.fetch_add(1);
            }
        }
        return server_socket::close(handle);
    }

    return_t accept(socket_t* client_socket, socket_t listen_socket, struct sockaddr* addr, socklen_t* addrlen) override {
        return_t ret = naive_tcp_server_socket::accept(client_socket, listen_socket, addr, addrlen);
        if (errorcode_t::success == ret) {
            _state->accepted_count.fetch_add(1);
            _state->changed.notify_all();
        }
        return ret;
    }

    return_t tls_accept(socket_context_t** handle, socket_t cli_socket) override {
        _state->tls_accept_count.fetch_add(1);
        {
            critical_section_guard guard(_state->lock);
            _state->tls_accept_entered = true;
        }
        _state->changed.notify_all();

        /*
         * Mirror the production TLS adapter's nonblocking handshake loop.
         * A blocking recv() is not reliably interrupted by shutdown(SD_BOTH)
         * on Windows, which would make this test double unlike SSL_accept().
         * Retry nonblocking reads around a bounded readiness wait so the
         * shutdown-induced socket state is observed without a client write.
         */
#if defined _WIN32 || defined _WIN64
        u_long nonblocking = 1;
        if (0 != ioctlsocket(cli_socket, FIONBIO, &nonblocking)) {
            _state->handshake_recv_result.store(-1);
            return errorcode_t::disconnect;
        }
#else
        int original_flags = fcntl(cli_socket, F_GETFL, 0);
        if ((-1 == original_flags) || (0 != fcntl(cli_socket, F_SETFL, original_flags | O_NONBLOCK))) {
            _state->handshake_recv_result.store(-1);
            return errorcode_t::disconnect;
        }
#endif

        char probe = 0;
        int received = -1;
        for (;;) {
            received = (int)::recv(cli_socket, &probe, sizeof(probe), 0);
            if (0 <= received) {
                break;
            }

#if defined _WIN32 || defined _WIN64
            int socket_error = WSAGetLastError();
            bool would_block = (WSAEWOULDBLOCK == socket_error);
            bool interrupted = (WSAEINTR == socket_error);
#else
            int socket_error = errno;
            bool would_block = (EAGAIN == socket_error) || (EWOULDBLOCK == socket_error);
            bool interrupted = (EINTR == socket_error);
#endif
            if (interrupted) {
                continue;
            }
            if (false == would_block) {
                break;
            }

            /*
             * Use the shared socket readiness abstraction also used by the
             * production OpenSSL handshake path. Timeout is only a polling
             * interval here; retry recv() to observe shutdown state.
             */
            return_t wait_ret = hotplace::io::wait_socket(cli_socket, 100, hotplace::io::SOCK_WAIT_READABLE);
            if (errorcode_t::timeout == wait_ret) {
                continue;
            }
            if (errorcode_t::success != wait_ret) {
                received = -1;
                break;
            }
        }

#if defined _WIN32 || defined _WIN64
        nonblocking = 0;
        ioctlsocket(cli_socket, FIONBIO, &nonblocking);
#else
        fcntl(cli_socket, F_SETFL, original_flags);
#endif
        _state->handshake_recv_result.store(received);
        if (0 >= received) {
            return errorcode_t::disconnect;
        }

        *handle = new socket_context_t(cli_socket, closesocket_ondestroy);
        return errorcode_t::success;
    }

    return_t read(socket_context_t* handle, int mode, char* ptr_data, size_t size_data, size_t* cbread) override {
        if ((nullptr == handle) || (nullptr == ptr_data) || (nullptr == cbread)) {
            return errorcode_t::invalid_parameter;
        }
        *cbread = 0;

        size_t wire_size = size_data;
        if (0 != (mode & tls_io_flag_t::read_socket_recv)) {
            return_t ret = naive_tcp_server_socket::read(handle, mode, ptr_data, size_data, &wire_size);
            if (errorcode_t::success != ret) {
                *cbread = wire_size;
                return ret;
            }
        }

        if (0 != (mode & tls_io_flag_t::read_bio_write)) {
            try {
                critical_section_guard guard(_state->lock);
                if (0 != wire_size) {
                    _state->cleartext_bytes.insert(_state->cleartext_bytes.end(), ptr_data, ptr_data + wire_size);
                }
            } catch (const std::bad_alloc&) {
                return errorcode_t::out_of_memory;
            } catch (...) {
                return errorcode_t::unexpected;
            }
            *cbread = wire_size;
        }

        if (0 != (mode & tls_io_flag_t::read_ssl_read)) {
            critical_section_guard guard(_state->lock);
            if (_state->cleartext_bytes.empty()) {
                return errorcode_t::empty;
            }
            size_t count = std::min(size_data, _state->cleartext_bytes.size());
            std::copy_n(_state->cleartext_bytes.begin(), count, ptr_data);
            _state->cleartext_bytes.erase(_state->cleartext_bytes.begin(), _state->cleartext_bytes.begin() + count);
            *cbread = count;
            return errorcode_t::success;
        }

        return (0 != (mode & (tls_io_flag_t::read_socket_recv | tls_io_flag_t::read_bio_write))) ? static_cast<return_t>(errorcode_t::success)
                                                                                                 : static_cast<return_t>(errorcode_t::not_supported);
    }

    return_t tls_accept_fails(socket_t socket) override {
        _state->tls_accept_fail_count.fetch_add(1);
        return close_socket(socket, true, 0);
    }

    return_t tls_stop_accept() override {
        _state->tls_stop_count.fetch_add(1);
        if (_state->block_tls_stop_accept) {
            critical_section_guard critical_guard_3(_state->lock, false);
            std::unique_lock<critical_section_guard> guard(critical_guard_3);
            _state->tls_stop_accept_entered = true;
            _state->changed.notify_all();
            _state->changed.wait(guard, [&]() { return _state->release_tls_stop_accept; });
        }
        return errorcode_t::success;
    }

    bool support_tls() const override { return true; }

   private:
    network_server_tls_shutdown_test_state* _state;
};

static return_t network_server_tls_shutdown_callback(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* parameter) {
    (void)data_count;
    (void)callback_control;
    network_server_tls_shutdown_test_state* state = static_cast<network_server_tls_shutdown_test_state*>(parameter);
    if (nullptr != state) {
        if (multiplexer_event_type_t::mux_tryconnect == type) {
            {
                critical_section_guard guard(state->lock);
                state->tryconnect_count.fetch_add(1);
            }
            state->changed.notify_all();
        } else if (multiplexer_event_type_t::mux_connect == type) {
            netsocket_t* socket_info = (nullptr != data_array) ? static_cast<netsocket_t*>(data_array[0]) : nullptr;
            {
                critical_section_guard guard(state->lock);
                state->session_event_socket = (nullptr != socket_info) ? socket_info->get_event_socket() : INVALID_SOCKET;
                state->connect_callback_count.fetch_add(1);
            }
            state->changed.notify_all();
        } else if (multiplexer_event_type_t::mux_read == type) {
            network_session* session = ((nullptr != data_array) && (data_count >= 4)) ? static_cast<network_session*>(data_array[3]) : nullptr;
            if (nullptr != session) {
                critical_section_guard guard(state->lock);
                if (nullptr == state->session) {
                    session->addref();
                    state->session = session;
                }
                state->changed.notify_all();
            }
        } else if (multiplexer_event_type_t::mux_disconnect == type) {
            {
                critical_section_guard guard(state->lock);
                state->disconnect_callback_count.fetch_add(1);
            }
            state->changed.notify_all();
        }
    }
    return errorcode_t::success;
}

struct network_server_tls_close_thread_state {
    network_server* server;
    network_multiplexer_context_t* handle;
    network_server_tls_shutdown_test_state* observer;
    std::atomic<int32_t> close_result;
    std::atomic<bool> close_completed;

    network_server_tls_close_thread_state(network_server* server_object, network_server_tls_shutdown_test_state* state)
        : server(server_object), handle(nullptr), observer(state), close_result((int32_t)errorcode_t::unexpected), close_completed(false) {}
};

static return_t network_server_tls_close_thread(void* parameter) {
    network_server_tls_close_thread_state* state = static_cast<network_server_tls_close_thread_state*>(parameter);
    if ((nullptr == state) || (nullptr == state->server) || (nullptr == state->handle) || (nullptr == state->observer)) {
        return errorcode_t::invalid_parameter;
    }
    return_t ret = state->server->close(state->handle);
    {
        critical_section_guard guard(state->observer->lock);
        state->close_result.store((int32_t)ret);
        state->close_completed.store(true);
    }
    state->observer->changed.notify_all();
    return ret;
}

static return_t exercise_network_server_tls_accept_shutdown_quiescence(bool fail_close_worker_start, const char* testcase_name) {
    return_t ret = errorcode_t::success;
    network_server_tls_shutdown_test_state state;
    network_server server;
    network_server_tls_shutdown_test_socket* server_socket = new network_server_tls_shutdown_test_socket(&state);
    network_multiplexer_context_t* handle = nullptr;
    socket_t first_client = INVALID_SOCKET;
    socket_t queued_client = INVALID_SOCKET;
    network_server_tls_close_thread_state close_state(&server, &state);
    bool close_completed = false;
    int32_t close_result = (int32_t)errorcode_t::unexpected;
    bool valid = true;

    ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_server_tls_shutdown_callback, &state);
    valid = valid && (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port.load());

    if (valid) {
        ret = server.event_loop_run(handle, 1);
        valid = valid && (errorcode_t::success == ret);
    }

    if (valid) {
        first_client = network_server_shutdown_connect(state.port.load());
        valid = valid && (INVALID_SOCKET != first_client);
    }

    if (valid) {
        critical_section_guard critical_guard_4(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_4);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.tls_accept_entered; });
    }

    if (valid) {
        queued_client = network_server_shutdown_connect(state.port.load());
        valid = valid && (INVALID_SOCKET != queued_client);
    }

    if (valid) {
        critical_section_guard critical_guard_wait(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_wait);
        state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return 2 == state.tryconnect_count.load(); });
        valid = (2 == state.tryconnect_count.load()) && (2 == state.accepted_count.load());
    }

    std::unique_ptr<hotplace::thread> closer;
    if (nullptr != handle) {
        close_state.handle = handle;
        closer.reset(new hotplace::thread(network_server_tls_close_thread, &close_state));
        if (fail_close_worker_start) {
            thread_start_test_state start_state(1);
            hotplace::thread_test_access::set_start_test_hook(thread_start_test_hook, &start_state);
            ret = closer->start();
            hotplace::thread_test_access::set_start_test_hook(nullptr, nullptr);
            valid = valid && (errorcode_t::failed == ret) && (1 == start_state.calls);
        } else {
            ret = closer->start();
            valid = valid && (errorcode_t::success == ret);
        }
        bool close_finished = false;
        if (errorcode_t::success != ret) {
            closer.reset();
        }
        if (closer) {
            critical_section_guard critical_guard_wait(state.lock, false);
            std::unique_lock<critical_section_guard> guard(critical_guard_wait);
            close_finished = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return close_state.close_completed.load(); });
        }
        if (false == close_finished) {
            /* Bound the regression even if shutdown fails to interrupt the adapter. */
            if (INVALID_SOCKET != first_client) {
#if defined _WIN32 || defined _WIN64
                ::shutdown(first_client, SD_SEND);
#else
                ::shutdown(first_client, SHUT_WR);
#endif
            }
            valid = valid && fail_close_worker_start;
        }
    }

    if (closer) {
        ret = closer->join();
        valid = valid && (errorcode_t::success == ret);
        close_completed = close_state.close_completed.load();
        close_result = close_state.close_result.load();
    } else if (nullptr != handle) {
        /* A failed Worker start must not leave the Server Context or TLS Worker alive. */
        ret = server.close(handle);
        close_result = (int32_t)ret;
        close_completed = (errorcode_t::success == ret);
        if (errorcode_t::success == ret) {
            handle = nullptr;
        }
    }

    char received = 0;
    return_t first_peer_wait = (INVALID_SOCKET != first_client) ? hotplace::io::wait_socket(first_client, 5000, hotplace::io::SOCK_WAIT_READABLE)
                                                                : static_cast<return_t>(errorcode_t::invalid_parameter);
    auto first_peer_result = (errorcode_t::success == first_peer_wait) ? ::recv(first_client, &received, sizeof(received), 0) : -1;
    return_t queued_peer_wait = (INVALID_SOCKET != queued_client) ? hotplace::io::wait_socket(queued_client, 5000, hotplace::io::SOCK_WAIT_READABLE)
                                                                  : static_cast<return_t>(errorcode_t::invalid_parameter);
    auto queued_peer_result = (errorcode_t::success == queued_peer_wait) ? ::recv(queued_client, &received, sizeof(received), 0) : -1;
    bool peers_closed = (errorcode_t::success == first_peer_wait) && (errorcode_t::success == queued_peer_wait) && (0 >= first_peer_result) && (0 >= queued_peer_result);

    network_server_shutdown_close_client(first_client);
    network_server_shutdown_close_client(queued_client);
    server_socket->release();

    valid = valid && close_completed && (0 == close_result);
    valid = valid && (2 == state.accepted_count.load()) && (2 == state.tryconnect_count.load());
    valid = valid && (1 == state.tls_accept_count.load()) && (2 == state.tls_accept_fail_count.load());
    valid = valid && (1 == state.tls_stop_count.load()) && (0 == state.adapter_context_close_count.load());
    valid = valid && (0 >= state.handshake_recv_result.load()) && peers_closed;

    _test_case.test(
        valid ? errorcode_t::success : errorcode_t::invalid_parameter, testcase_name,
        "shutdown interrupts one in-flight TLS accept, closes the queued socket, and completes Context teardown with either a close Worker or synchronous fallback");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_server_tls_accept_shutdown_quiescence() { return exercise_network_server_tls_accept_shutdown_quiescence(false, __FUNCTION__); }

/*
 * Scenario: TLS-Accept shutdown must finish even when the dedicated close Worker
 * cannot be started.
 * Action: Inject one thread-start failure, half-close the active TLS peer, and
 * let the caller execute server.close(handle) synchronously.
 * Expected: the failed start is observed exactly once; the active handshake and
 * queued socket are closed; TLS-Accept is stopped and joined; and Context teardown
 * completes without waiting for a completion callback from a Worker that never ran.
 */
static return_t test_network_server_tls_accept_shutdown_quiescence_close_worker_start_failure() {
    return exercise_network_server_tls_accept_shutdown_quiescence(true, __FUNCTION__);
}

/*
 * Keep one accepted Session alive while a second TLS accept is being quiesced.
 * close() must mark the established Session RETIRING before tls_stop_accept()
 * can block, so no new Send is admitted during that worker-shutdown interval.
 */
static return_t test_network_server_shutdown_retires_sessions_before_tls_accept_quiescence() {
    network_server_tls_shutdown_test_state state;
    state.block_tls_stop_accept = true;
    network_server server;
    network_server_tls_shutdown_test_socket* server_socket = new network_server_tls_shutdown_test_socket(&state);
    network_server_tls_shutdown_test_protocol protocol;
    network_multiplexer_context_t* handle = nullptr;
    socket_t first_client = INVALID_SOCKET;
    socket_t second_client = INVALID_SOCKET;
    network_session* session = nullptr;
    network_server_tls_close_thread_state close_state(&server, &state);
    bool valid = true;

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_server_tls_shutdown_callback, &state);
    valid = valid && (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port.load());
    if (valid) {
        ret = server.add_protocol(handle, &protocol);
        valid = valid && (errorcode_t::success == ret);
    }
    if (valid) {
        ret = server.consumer_loop_run(handle, 1);
        valid = valid && (errorcode_t::success == ret);
    }
    if (valid) {
        ret = server.event_loop_run(handle, 1);
        valid = valid && (errorcode_t::success == ret);
    }

    if (valid) {
        first_client = network_server_shutdown_connect(state.port.load());
        valid = valid && (INVALID_SOCKET != first_client);
    }
    if (valid) {
        const char handshake_byte = 'H';
        valid = (1 == ::send(first_client, &handshake_byte, sizeof(handshake_byte), 0));
    }
    if (valid) {
        critical_section_guard critical_guard_5(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_5);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return 1 == state.connect_callback_count.load(); });
    }
    if (valid) {
        const char application_byte = 'R';
        valid = (1 == ::send(first_client, &application_byte, sizeof(application_byte), 0));
    }
    if (valid) {
        critical_section_guard critical_guard_6(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_6);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return nullptr != state.session; });
        session = state.session;
    }
    if (valid) {
        /* Receiving application data proves the Session admission callback boundary has completed. */
        ret = session->send("before", 6);
        valid = valid && (errorcode_t::success == ret);
    }

    if (valid) {
        second_client = network_server_shutdown_connect(state.port.load());
        valid = valid && (INVALID_SOCKET != second_client);
    }
    if (valid) {
        critical_section_guard critical_guard_wait(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_wait);
        state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return 2 == state.tls_accept_count.load(); });
        valid = valid && (2 == state.tls_accept_count.load());
    }

    std::unique_ptr<hotplace::thread> closer;
    if (nullptr != handle) {
        close_state.handle = handle;
        closer.reset(new hotplace::thread(network_server_tls_close_thread, &close_state));
        ret = closer->start();
        valid = valid && (errorcode_t::success == ret);
        if (errorcode_t::success != ret) {
            closer.reset();
        }

        bool stop_accept_entered = false;
        {
            critical_section_guard critical_guard_wait(state.lock, false);
            std::unique_lock<critical_section_guard> guard(critical_guard_wait);
            stop_accept_entered = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() {
                return state.tls_stop_accept_entered || close_state.close_completed.load();
            }) && state.tls_stop_accept_entered;
        }
        valid = valid && stop_accept_entered;
        if (stop_accept_entered && (nullptr != session)) {
            valid = valid && network_session_lifecycle_test_access::retiring(session);
        }

        if (stop_accept_entered) {
            /* Trigger a peer disconnect after manager retirement but before batch callbacks. */
            network_server_shutdown_close_client(first_client);
            first_client = INVALID_SOCKET;
        }

        if (stop_accept_entered && (nullptr != session)) {
            ret = session->send("after", 5);
            valid = valid && (errorcode_t::invalid_context == ret);
        }

        {
            critical_section_guard guard(state.lock);
            state.release_tls_stop_accept = true;
        }
        state.changed.notify_all();
    } else {
        critical_section_guard guard(state.lock);
        state.release_tls_stop_accept = true;
        state.changed.notify_all();
    }

    if (closer) {
        ret = closer->join();
        valid = valid && (errorcode_t::success == ret);
    } else if (nullptr != handle) {
        return_t close_ret = server.close(handle);
        handle = nullptr;
        valid = valid && (errorcode_t::success == close_ret);
    }

    if (nullptr != session) {
        {
            critical_section_guard guard(state.lock);
            state.session = nullptr;
        }
        session->release();
        session = nullptr;
    }
    network_server_shutdown_close_client(first_client);
    network_server_shutdown_close_client(second_client);
    server_socket->release();

    valid = valid && close_state.close_completed.load() && (0 == close_state.close_result.load());
    valid = valid && (1 == state.connect_callback_count.load()) && (1 == state.disconnect_callback_count.load()) && (2 == state.tryconnect_count.load());
    valid = valid && (2 == state.tls_accept_count.load()) && (1 == state.tls_accept_fail_count.load());
    valid = valid && (1 == state.tls_stop_count.load()) && (1 == state.adapter_context_close_count.load());
    valid = valid && (0 >= state.handshake_recv_result.load());

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "shutdown retires established Sessions before waiting for an in-flight TLS accept worker");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

#if defined _WIN32 || defined _WIN64
struct network_server_startup_rollback_test_state {
    std::atomic<uint32> listener_close_count;
    std::atomic<uint32> tls_stop_count;
    std::atomic<uint32> destroyed;
    std::atomic<bool> fail_listener_close_once;

    network_server_startup_rollback_test_state() : listener_close_count(0), tls_stop_count(0), destroyed(0), fail_listener_close_once(false) {}
};

class network_server_startup_rollback_test_socket : public naive_tcp_server_socket {
   public:
    explicit network_server_startup_rollback_test_socket(network_server_startup_rollback_test_state* state) : _state(state) {}
    ~network_server_startup_rollback_test_socket() override { _state->destroyed.fetch_add(1); }

    return_t close(socket_context_t* handle) override {
        if (handle) {
            _state->listener_close_count.fetch_add(1);
            if (_state->fail_listener_close_once.exchange(false)) {
                return errorcode_t::unexpected;
            }
        }
        return server_socket::close(handle);
    }

    bool support_tls() const override { return true; }

    return_t tls_stop_accept() override {
        _state->tls_stop_count.fetch_add(1);
        return errorcode_t::success;
    }

   private:
    network_server_startup_rollback_test_state* _state;
};
#endif
static return_t network_server_tls_cleanup_callback(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* parameter) {
    (void)type;
    (void)data_count;
    (void)data_array;
    (void)callback_control;
    (void)parameter;
    return errorcode_t::success;
}

#if defined _WIN32 || defined _WIN64
struct network_server_tls_queue_close_test_state {
    critical_section lock;
    std::condition_variable_any changed;
    std::atomic<uint16> port;
    std::atomic<uint32> tryconnect_count;
    std::atomic<uint32> tls_accept_fail_calls;
    std::atomic<uint32> raw_close_count;
    std::atomic<uint32> listener_close_count;
    std::atomic<uint32> tls_stop_count;
    std::atomic<uint32> destroyed;
    std::atomic<socket_t> retained_socket;

    network_server_tls_queue_close_test_state()
        : port(0),
          tryconnect_count(0),
          tls_accept_fail_calls(0),
          raw_close_count(0),
          listener_close_count(0),
          tls_stop_count(0),
          destroyed(0),
          retained_socket(INVALID_SOCKET) {}
};

class network_server_tls_queue_close_test_socket : public naive_tcp_server_socket {
   public:
    explicit network_server_tls_queue_close_test_socket(network_server_tls_queue_close_test_state* state) : _state(state) {}
    ~network_server_tls_queue_close_test_socket() override {
        if (_state) {
            _state->destroyed.fetch_add(1);
        }
    }

    bool support_tls() const override { return true; }

    return_t open(socket_context_t** handle, unsigned int family, uint16 port) override {
        return_t ret = naive_tcp_server_socket::open(handle, family, port);
        if (errorcode_t::success == ret && handle && *handle) {
            sockaddr_in address = {};
            int address_length = sizeof(address);
            if (0 != getsockname((*handle)->fd, (sockaddr*)&address, &address_length)) {
                return get_lasterror(-1);
            }
            _state->port.store(ntohs(address.sin_port));
        }
        return ret;
    }

    return_t close(socket_context_t* handle) override {
        if (handle && _state) {
            _state->listener_close_count.fetch_add(1);
        }
        return server_socket::close(handle);
    }

    return_t tls_accept_fails(socket_t socket) override {
        if (_state && (0 == _state->tls_accept_fail_calls.fetch_add(1))) {
            _state->retained_socket.store(socket);
            return errorcode_t::unexpected;
        }
        if (_state) {
            _state->raw_close_count.fetch_add(1);
        }
        return server_socket::tls_accept_fails(socket);
    }

    return_t tls_stop_accept() override {
        if (_state) {
            _state->tls_stop_count.fetch_add(1);
        }
        return errorcode_t::success;
    }

    void detach_state() { _state = nullptr; }

   private:
    network_server_tls_queue_close_test_state* _state;
};

static return_t network_server_tls_queue_close_callback(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* parameter) {
    (void)data_count;
    (void)data_array;
    (void)callback_control;
    network_server_tls_queue_close_test_state* state = static_cast<network_server_tls_queue_close_test_state*>(parameter);
    if (state && (multiplexer_event_type_t::mux_tryconnect == type)) {
        {
            critical_section_guard guard(state->lock);
            state->tryconnect_count.fetch_add(1);
        }
        state->changed.notify_all();
    }
    return errorcode_t::success;
}

static return_t test_network_server_close_retries_after_queued_tls_socket_close_failure() {
    network_server_tls_queue_close_test_state state;
    network_server server;
    network_server_tls_queue_close_test_socket* server_socket = new network_server_tls_queue_close_test_socket(&state);
    network_multiplexer_context_t* handle = nullptr;
    socket_t client = INVALID_SOCKET;
    bool caller_reference = true;
    bool valid = true;

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_server_tls_queue_close_callback, &state);
    valid = valid && (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port.load());

    /* Stop the TLS worker so the accepted socket remains in the pending queue. */
    if (valid) {
        ret = server.tls_accept_loop_break(handle, 1);
        valid = valid && (errorcode_t::success == ret) && (1 == state.tls_stop_count.load());
    }
    if (valid) {
        client = network_server_shutdown_connect(state.port.load());
        valid = valid && (INVALID_SOCKET != client);
    }
    if (valid) {
        critical_section_guard critical_guard_wait(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_wait);
        state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return 0 != state.tryconnect_count.load(); });
    }
    valid = valid && (1 == state.tryconnect_count.load());

    if (valid) {
        ret = server.close(handle);
        if (errorcode_t::success == ret) {
            handle = nullptr;
        }
        valid = valid && (errorcode_t::unexpected == ret) && (nullptr != handle) && (1 == state.tls_accept_fail_calls.load()) && (0 == state.raw_close_count.load()) &&
                (1 == state.listener_close_count.load()) && (0 == state.destroyed.load());
    }

    network_server_shutdown_close_client(client);
    client = INVALID_SOCKET;

    if (nullptr != handle) {
        ret = server.close(handle);
        if (errorcode_t::success == ret) {
            handle = nullptr;
        }
        valid = valid && (errorcode_t::success == ret) && (nullptr == handle) && (2 == state.tls_accept_fail_calls.load()) && (1 == state.raw_close_count.load()) &&
                (1 == state.listener_close_count.load()) && (1 == state.tls_stop_count.load());
    }

    if (caller_reference) {
        int remaining = server_socket->release();
        caller_reference = false;
        valid = valid && (0 == remaining) && (1 == state.destroyed.load());
    }

    /* Keep the fixture leak-free even when the assertion exposes the old behavior. */
    if (INVALID_SOCKET != state.retained_socket.load() && (0 == state.raw_close_count.load())) {
        network_server_shutdown_close_client(state.retained_socket.exchange(INVALID_SOCKET));
    }
    if (nullptr != handle) {
        server_socket->detach_state();
        server.close(handle);
    }

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "failed close of a queued TLS socket preserves queue ownership and makes Server close retryable");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}
#endif

struct network_server_tls_handshake_close_test_state {
    critical_section lock;
    std::condition_variable_any changed;
    std::atomic<uint16> port;
    std::atomic<bool> handshake_entered;
    std::atomic<bool> receive_timeout_configured;
    std::atomic<uint32> tls_accept_fail_calls;
    std::atomic<uint32> raw_close_count;
    std::atomic<uint32> listener_close_count;
    std::atomic<uint32> tls_stop_count;
    std::atomic<uint32> destroyed;

    network_server_tls_handshake_close_test_state()
        : port(0),
          handshake_entered(false),
          receive_timeout_configured(false),
          tls_accept_fail_calls(0),
          raw_close_count(0),
          listener_close_count(0),
          tls_stop_count(0),
          destroyed(0) {}
};

class network_server_tls_handshake_close_test_socket : public naive_tcp_server_socket {
   public:
    explicit network_server_tls_handshake_close_test_socket(network_server_tls_handshake_close_test_state* state) : _state(state) {}
    ~network_server_tls_handshake_close_test_socket() override {
        if (_state) {
            _state->destroyed.fetch_add(1);
        }
    }

    bool support_tls() const override { return true; }

    return_t open(socket_context_t** handle, unsigned int family, uint16 port) override {
        return_t ret = naive_tcp_server_socket::open(handle, family, port);
        if (errorcode_t::success == ret && handle && *handle) {
            sockaddr_in address = {};
#if defined _WIN32 || defined _WIN64
            int address_length = sizeof(address);
#else
            socklen_t address_length = sizeof(address);
#endif
            if (0 != getsockname((*handle)->fd, (sockaddr*)&address, &address_length)) {
                return get_lasterror(-1);
            }
            _state->port.store(ntohs(address.sin_port));
        }
        return ret;
    }

    return_t close(socket_context_t* handle) override {
        if (handle && _state) {
            _state->listener_close_count.fetch_add(1);
        }
        return server_socket::close(handle);
    }

    return_t tls_accept(socket_context_t** handle, socket_t socket) override {
        (void)handle;
        /*
         * Model a TLS handshake waiting for peer input. The bounded receive
         * keeps the fixture from hanging forever on Windows if shutdown()
         * does not interrupt an outstanding blocking recv on this provider.
         * close() still attempts to cancel the active socket before joining
         * this Worker; the timeout is only a deterministic test fallback.
         */
#if defined _WIN32 || defined _WIN64
        DWORD receive_timeout = 250;
        int timeout_result = setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, (const char*)&receive_timeout, sizeof(receive_timeout));
#elif defined __linux__
        timeval receive_timeout = {};
        receive_timeout.tv_usec = 250000;
        int timeout_result = setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, (const char*)&receive_timeout, sizeof(receive_timeout));
#endif
        if (0 != timeout_result) {
            return errorcode_t::unexpected;
        }
        if (_state) {
            {
                critical_section_guard guard(_state->lock);
                _state->receive_timeout_configured.store(true);
                /*
                 * The test may begin close() as soon as handshake_entered is
                 * observed. Publish readiness only after SO_RCVTIMEO is configured
                 * so shutdown cannot race the fixture's setsockopt() call.
                 */
                _state->handshake_entered.store(true);
            }
            _state->changed.notify_all();
        }
        char byte = 0;
        recv(socket, &byte, 1, 0);
        return errorcode_t::unexpected;
    }

    return_t tls_accept_fails(socket_t socket) override {
        if (_state && (0 == _state->tls_accept_fail_calls.fetch_add(1))) {
            return errorcode_t::unexpected;
        }
        if (_state) {
            _state->raw_close_count.fetch_add(1);
        }
        return server_socket::tls_accept_fails(socket);
    }

    return_t tls_stop_accept() override {
        if (_state) {
            _state->tls_stop_count.fetch_add(1);
        }
        return errorcode_t::success;
    }

    void detach_state() { _state = nullptr; }

   private:
    network_server_tls_handshake_close_test_state* _state;
};

static return_t test_network_server_close_retries_after_active_tls_handshake_failure() {
    network_server_tls_handshake_close_test_state state;
    network_server server;
    network_server_tls_handshake_close_test_socket* server_socket = new network_server_tls_handshake_close_test_socket(&state);
    network_multiplexer_context_t* handle = nullptr;
    socket_t client = INVALID_SOCKET;
    bool valid = true;

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_server_tls_cleanup_callback, nullptr);
    valid = valid && (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port.load());

#if defined __linux__
    /*
     * Linux accepts TCP connections from the Multiplexer Producer. Unlike the
     * Windows Accept Worker, it is started explicitly through event_loop_run().
     */
    if (valid) {
        ret = server.event_loop_run(handle, 1);
        valid = valid && (errorcode_t::success == ret);
    }
#endif

    if (valid) {
        client = network_server_shutdown_connect(state.port.load());
        valid = (INVALID_SOCKET != client);
    }
    if (valid) {
        critical_section_guard critical_guard_wait(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_wait);
        state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.handshake_entered.load(); });
    }
    valid = valid && state.handshake_entered.load();

    /*
     * The first cleanup pass interrupts the active handshake. Its Worker then
     * fails tls_accept_fails(), publishes the raw socket to the Context retry
     * queue, and exits. close() must join that Worker before its second pass.
     */
    if (valid) {
        ret = server.close(handle);
        if (errorcode_t::success == ret) {
            handle = nullptr;
        }
        valid = valid && (errorcode_t::success == ret) && (nullptr == handle) && state.receive_timeout_configured.load() && (2 == state.tls_accept_fail_calls.load()) &&
                (1 == state.raw_close_count.load()) && (1 == state.listener_close_count.load()) && (1 == state.tls_stop_count.load());
    }

    network_server_shutdown_close_client(client);
    if (nullptr != handle) {
        server_socket->detach_state();
        server.close(handle);
    }
    int release_result = server_socket->release();
    valid = valid && (0 == release_result) && (1 == state.destroyed.load());

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "an active TLS handshake interrupted by shutdown transfers a failed raw-socket close to Context cleanup, which retries after Worker join");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

struct network_server_tls_accept_signal_test_state {
    std::atomic<int> calls;
    std::atomic<uint32> listener_close_count;
    std::atomic<uint32> tls_stop_count;
    std::atomic<uint32> destroyed;
    network_server_tls_accept_signal_test_state() : calls(0), listener_close_count(0), tls_stop_count(0), destroyed(0) {}
};

class network_server_tls_accept_signal_test_socket : public naive_tcp_server_socket {
   public:
    explicit network_server_tls_accept_signal_test_socket(network_server_tls_accept_signal_test_state* state) : _state(state) {}
    ~network_server_tls_accept_signal_test_socket() override {
        if (_state) {
            _state->destroyed.fetch_add(1);
        }
    }

    bool support_tls() const override { return true; }

    return_t close(socket_context_t* handle) override {
        if (handle && _state) {
            _state->listener_close_count.fetch_add(1);
        }
        return server_socket::close(handle);
    }

    return_t tls_stop_accept() override {
        if (_state) {
            _state->tls_stop_count.fetch_add(1);
        }
        return errorcode_t::success;
    }

    void detach_state() { _state = nullptr; }

   private:
    network_server_tls_accept_signal_test_state* _state;
};

static return_t network_server_tls_accept_signal_fail_once(void* parameter) {
    network_server_tls_accept_signal_test_state* state = static_cast<network_server_tls_accept_signal_test_state*>(parameter);
    return (0 == state->calls.fetch_add(1)) ? errorcode_t::unexpected : errorcode_t::success;
}

static return_t test_network_server_close_retries_after_tls_accept_signal_failure() {
    network_server_tls_accept_signal_test_state state;
    network_server server;
    network_server_tls_accept_signal_test_socket* server_socket = new network_server_tls_accept_signal_test_socket(&state);
    network_multiplexer_context_t* handle = nullptr;
    bool caller_reference = true;
    bool valid = true;

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_server_tls_cleanup_callback, nullptr);
    valid = valid && (errorcode_t::success == ret) && (nullptr != handle);

    if (valid) {
        ret = network_server_test_access::set_tls_accept_signal_test_hook(handle, network_server_tls_accept_signal_fail_once, &state);
        valid = valid && (errorcode_t::success == ret);
    }

    if (valid) {
        ret = server.close(handle);
        if (errorcode_t::success == ret) {
            handle = nullptr;
        }
        valid = valid && (errorcode_t::unexpected == ret) && (nullptr != handle) && (1 == state.calls.load()) && (1 == state.listener_close_count.load()) &&
                (0 == state.tls_stop_count.load()) && (0 == state.destroyed.load());
    }

    if (caller_reference) {
        int remaining = server_socket->release();
        caller_reference = false;
        valid = valid && (1 == remaining) && (0 == state.destroyed.load());
        if (0 == remaining) {
            handle = nullptr;
        }
    }

    if (nullptr != handle) {
        ret = server.close(handle);
        if (errorcode_t::success == ret) {
            handle = nullptr;
        }
        valid = valid && (errorcode_t::success == ret) && (nullptr == handle) && (2 == state.calls.load()) && (1 == state.tls_stop_count.load()) &&
                (1 == state.destroyed.load());
    }

    if (nullptr != handle) {
        ret = server.close(handle);
        if (errorcode_t::success == ret) {
            handle = nullptr;
        }
    }

    valid = valid && (nullptr == handle) && (false == caller_reference) && (1 == state.listener_close_count.load()) && (1 == state.tls_stop_count.load()) &&
            (1 == state.destroyed.load());
    if (nullptr != handle) {
        server_socket->detach_state();
    }

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "a failed TLS-Accept stop signal retains the Context and Server Socket until retry signals, joins, stops TLS acceptance, and releases ownership");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

#if defined _WIN32 || defined _WIN64
static return_t test_network_server_open_rolls_back_partial_worker_start() {
    network_server_startup_rollback_test_state state;
    network_server_startup_rollback_test_socket* server_socket = new network_server_startup_rollback_test_socket(&state);
    network_server server;
    network_multiplexer_context_t* handle = nullptr;
    thread_start_test_state start_state(2);

    hotplace::thread_test_access::set_start_test_hook(thread_start_test_hook, &start_state);
    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_server_tls_cleanup_callback, nullptr);
    hotplace::thread_test_access::set_start_test_hook(nullptr, nullptr);

    const bool open_failed_without_retained_context = (errorcode_t::failed == ret) && (nullptr == handle);
    if (nullptr != handle) {
        if (errorcode_t::success == server.close(handle)) {
            handle = nullptr;
        }
    }
    bool valid = open_failed_without_retained_context && (nullptr == handle) && (2 == start_state.calls) && (1 == state.listener_close_count.load()) &&
                 (1 == state.tls_stop_count.load());

    int release_result = (nullptr == handle) ? server_socket->release() : -1;
    valid = valid && (0 == release_result) && (1 == state.destroyed.load());

    _test_case.test(
        valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
        "TLS-Accept starts before the injected Accept start failure; open rollback stops and joins TLS-Accept, closes the listener, and releases the context reference");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}
static return_t test_network_server_open_rollback_retains_context_when_close_fails() {
    network_server_startup_rollback_test_state state;
    state.fail_listener_close_once.store(true);
    network_server_startup_rollback_test_socket* server_socket = new network_server_startup_rollback_test_socket(&state);
    network_server server;
    network_multiplexer_context_t* handle = nullptr;
    thread_start_test_state start_state(2);

    hotplace::thread_test_access::set_start_test_hook(thread_start_test_hook, &start_state);
    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_server_tls_cleanup_callback, nullptr);
    hotplace::thread_test_access::set_start_test_hook(nullptr, nullptr);

    bool valid = (errorcode_t::unexpected == ret) && (nullptr != handle) && (2 == start_state.calls) && (1 == state.listener_close_count.load()) &&
                 (0 == state.tls_stop_count.load()) && (0 == state.destroyed.load());

    int caller_release = server_socket->release();
    valid = valid && (1 == caller_release) && (0 == state.destroyed.load());

    /*
     * If the reference-count assertion failed, do not dereference the Server
     * Socket through a possibly invalid retained Context during cleanup.
     */
    if ((nullptr != handle) && (0 < caller_release)) {
        ret = server.close(handle);
        if (errorcode_t::success == ret) {
            handle = nullptr;
        }
    }
    valid = valid && (errorcode_t::success == ret) && (nullptr == handle) && (2 == state.listener_close_count.load()) && (1 == state.tls_stop_count.load()) &&
            (1 == state.destroyed.load());

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "open rollback retains its Context and Server Socket reference when listener close fails, then retry joins TLS-Accept and completes cleanup");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

#endif

struct test_https_close_notify_peer_state {
    naive_tcp_server_socket* listener;
    socket_context_t* listener_context;
    SSL_CTX* tls_context;
    std::atomic<bool> completed;
    std::atomic<bool> close_notify_sent;

    test_https_close_notify_peer_state(naive_tcp_server_socket* socket, socket_context_t* context, SSL_CTX* tls)
        : listener(socket), listener_context(context), tls_context(tls), completed(false), close_notify_sent(false) {}
};

static return_t test_https_close_notify_peer(void* parameter) {
    test_https_close_notify_peer_state* state = reinterpret_cast<test_https_close_notify_peer_state*>(parameter);
    if ((nullptr == state) || (nullptr == state->listener) || (nullptr == state->listener_context) || (nullptr == state->tls_context)) {
        return errorcode_t::invalid_parameter;
    }

    socket_t accepted = INVALID_SOCKET;
    sockaddr_in peer_address = {};
#if defined _WIN32 || defined _WIN64
    int peer_length = sizeof(peer_address);
#else
    socklen_t peer_length = sizeof(peer_address);
#endif
    return_t ret = state->listener->accept(&accepted, state->listener_context->fd, (sockaddr*)&peer_address, &peer_length);
    bool valid = (errorcode_t::success == ret) && (INVALID_SOCKET != accepted);
    if (valid) {
        socket_context_t accepted_context(accepted, closesocket_ondestroy);
        SSL* ssl = SSL_new(state->tls_context);
        valid = (nullptr != ssl) && (1 == SSL_set_fd(ssl, static_cast<int>(accepted))) && (1 == SSL_accept(ssl));

        std::string request_bytes;
        char buffer[1024] = {};
        while (valid && (std::string::npos == request_bytes.find("\r\n\r\n"))) {
            const int received = SSL_read(ssl, buffer, sizeof(buffer));
            if (received <= 0) {
                valid = false;
            } else {
                request_bytes.append(buffer, static_cast<size_t>(received));
            }
        }

        const std::string response =
            "HTTP/1.1 200 OK\r\n"
            "Connection: close\r\n"
            "Content-Type: text/plain\r\n"
            "\r\n"
            "TLS-close-notify-body";
        size_t offset = 0;
        while (valid && (offset < response.size())) {
            const int sent = SSL_write(ssl, response.data() + offset, static_cast<int>(response.size() - offset));
            if (sent <= 0) {
                valid = false;
            } else {
                offset += static_cast<size_t>(sent);
            }
        }

        if (valid) {
            /*
             * This peer verifies one-way close_notify delivery. The client TLS
             * adapter uses memory BIOs and does not flush a reciprocal shutdown
             * alert from its SSL_ERROR_ZERO_RETURN path, so waiting for the
             * second half of the TLS shutdown handshake would block indefinitely.
             */
            const int shutdown_result = SSL_shutdown(ssl);
            const bool sent_close_notify = (0 != (SSL_get_shutdown(ssl) & SSL_SENT_SHUTDOWN));
            state->close_notify_sent.store(sent_close_notify);
            valid = sent_close_notify && (shutdown_result >= 0);
        }

        if (nullptr != ssl) {
            SSL_free(ssl);
        }
        accepted_context.close_fd(true);
    }
    state->completed.store(valid);
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

// Scenario: an HTTP/1.1 response without Content-Length or chunked framing ends at authenticated TLS close_notify.
// Action: receive the response from an independent OpenSSL TLS peer and let it send close_notify after the body.
// Expected: the HTTPS client treats TLS shutdown as HTTP EOF and returns the complete response body.
static void testcase_https_client_close_delimited_close_notify() {
    _test_case.begin("HTTPS client completes a close-delimited response on TLS close_notify");

    test_network_server_loopback_identity identity;
    const bool identity_ready = identity.create();
    _test_case.test(identity_ready ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "create an ephemeral TLS server identity");
    if (false == identity_ready) {
        return;
    }

    openssl_tls_context server_context(tlscontext_flag_tls | tlscontext_flag_allow_tls1_3);
    server_context.set_verify(0);
    return_t ret = identity.install_openssl(server_context.get_ctx());
    _test_case.test(ret, __FUNCTION__, "install the ephemeral identity into the OpenSSL peer context");
    if (errorcode_t::success != ret) {
        return;
    }

    naive_tcp_server_socket listener;
    socket_context_t* listener_context = nullptr;
    test_network_server_loopback_state transport;
    ret = listener.open(&listener_context, AF_INET, 0);
    if ((errorcode_t::success == ret) && (nullptr != listener_context)) {
        ret = test_network_server_loopback_capture_port(&listener_context, &transport);
    }
    const bool listener_open = (errorcode_t::success == ret) && (nullptr != listener_context) && (0 != transport.port.load());
    _test_case.test(listener_open ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "open an ephemeral TLS peer listener");
    if (false == listener_open) {
        if (nullptr != listener_context) {
            listener.close(listener_context);
        }
        return;
    }

    test_https_close_notify_peer_state peer_state(&listener, listener_context, server_context.get_ctx());
    hotplace::thread peer(test_https_close_notify_peer, &peer_state);
    const return_t peer_start = peer.start();
    _test_case.test(peer_start, __FUNCTION__, "start the TLS close_notify peer");

    http_client client;
    client.set_wto(5000);
    http_response* response = nullptr;
    if (errorcode_t::success == peer_start) {
        const std::string url = "https://127.0.0.1:" + std::to_string(transport.port.load()) + "/close-delimited";
        client.request(url, &response);
    }
    const std::string expected_body = "TLS-close-notify-body";
    const bool response_valid = (nullptr != response) && (200 == response->status_code()) && (nullptr != response->content()) &&
                                (expected_body.size() == response->content_size()) && (expected_body == std::string(response->content(), response->content_size()));
    _test_case.test(response_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "http_client returns the complete close-delimited body after receiving TLS close_notify");

    return_t peer_join = errorcode_t::invalid_context;
    if (errorcode_t::success == peer_start) {
        peer_join = peer.join();
    }
    const bool peer_valid =
        (errorcode_t::success == peer_start) && (errorcode_t::success == peer_join) && peer_state.completed.load() && peer_state.close_notify_sent.load();
    _test_case.test(peer_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "the TLS peer writes the response and sends close_notify without waiting for a reciprocal alert");

    if (nullptr != response) {
        response->release();
    }
    client.close();
    const return_t close_result = listener.close(listener_context);
    _test_case.test(close_result, __FUNCTION__, "close the TLS close_notify peer listener");
}

}  // namespace net
}  // namespace hotplace

// Study order: adapter loopback -> HTTP/1.1 protocol handoff -> TLS close_notify framing ->
// CONNECT tunnel handoff -> TLS-Accept shutdown/rollback and retry cases.
// Each top-level scenario creates its own identity, Session, listener and callback state;
// the order is for learning only and is not a prerequisite chain.
void testcase_gpt_loopback_tcp_network_server() {
    hotplace::net::testcase_network_server_loopback_tls();
    hotplace::net::testcase_network_server_https_raw_handoff();
    hotplace::net::testcase_https_client_close_delimited_close_notify();
    hotplace::net::testcase_network_server_https_connect_raw_handoff();
    hotplace::net::testcase_network_server_https_connect_raw_handoff_trial_server();
#if defined _WIN32 || defined _WIN64
    hotplace::net::test_network_server_close_retries_after_queued_tls_socket_close_failure();
    hotplace::net::test_network_server_open_rolls_back_partial_worker_start();
    hotplace::net::test_network_server_open_rollback_retains_context_when_close_fails();
#endif
    hotplace::net::test_network_server_close_retries_after_active_tls_handshake_failure();
    hotplace::net::test_network_server_close_retries_after_tls_accept_signal_failure();
    hotplace::net::test_network_server_tls_accept_shutdown_quiescence();
    hotplace::net::test_network_server_tls_accept_shutdown_quiescence_close_worker_start_failure();
    hotplace::net::test_network_server_shutdown_retires_sessions_before_tls_accept_quiescence();
}
