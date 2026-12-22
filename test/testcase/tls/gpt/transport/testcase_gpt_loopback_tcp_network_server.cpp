/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp_network_server.cpp
 * @author GPT
 * @desc   TLS-owned Network Server loopback coverage for Trial and OpenSSL adapters.
 */

#include <memory>
#include <utility>

#include "testcase_gpt_common.hpp"

#include "../../../net/gpt/network_server_loopback.hpp"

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

static void testcase_network_server_loopback_tls() {
    _test_case.begin("network_server TLS adapter loopback backends");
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
    std::mutex lock;
    std::condition_variable changed;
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
        std::lock_guard<std::mutex> guard(state->lock);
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
        std::lock_guard<std::mutex> guard(state->lock);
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
        std::unique_lock<std::mutex> guard(state.lock);
        callback_valid = state.changed.wait_for(guard, std::chrono::milliseconds(5000), [&]() { return state.raw_received.size() >= raw_payload.size(); });
    }
    {
        std::lock_guard<std::mutex> guard(state.lock);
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
    std::mutex lock;
    std::condition_variable changed;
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
        std::lock_guard<std::mutex> guard(state->lock);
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
        std::lock_guard<std::mutex> guard(state->lock);
        state->callback_result = ret;
    }
    state->changed.notify_all();
    return ret;
}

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
        std::unique_lock<std::mutex> guard(state.lock);
        callback_valid = state.changed.wait_for(guard, std::chrono::milliseconds(5000), [&]() { return state.raw_received.size() >= raw_payload.size(); });
    }
    {
        std::lock_guard<std::mutex> guard(state.lock);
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
        std::unique_lock<std::mutex> guard(state.lock);
        callback_valid = state.changed.wait_for(guard, std::chrono::milliseconds(5000), [&]() { return state.raw_received.size() >= raw_payload.size(); });
    }
    {
        std::lock_guard<std::mutex> guard(state.lock);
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

}  // namespace net
}  // namespace hotplace

void testcase_gpt_loopback_tcp_network_server() {
    hotplace::net::testcase_network_server_loopback_tls();
    hotplace::net::testcase_network_server_https_raw_handoff();
    hotplace::net::testcase_network_server_https_connect_raw_handoff();
    hotplace::net::testcase_network_server_https_connect_raw_handoff_trial_server();
}
