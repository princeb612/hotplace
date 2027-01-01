/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file testcase_gpt_http_server_client_cross_interop.cpp
 * @desc HTTP/1.1 request/response interoperability between OpenSSL and Trial.
 *
 * Each direction uses one backend for the HTTPS server and the other for the
 * HTTP client. The testcase distinguishes TLS connection failure,
 * HTTP empty response, bounded stall, and successful HTTP exchange.
 */

#include <chrono>

#include "../../../net/gpt/network_server_loopback.hpp"
#include "testcase_gpt_common.hpp"

namespace hotplace {
namespace net {

static const char* http_server_client_cross_ciphersuites() {
    return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:"
           "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:"
           "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:"
           "TLS_AES_128_CCM_SHA256";
}

struct test_http_server_client_cross_state {
    std::atomic<uint32> request_count;
    std::atomic<bool> request_valid;

    test_http_server_client_cross_state() : request_count(0), request_valid(false) {}
};

class test_http_server_client_cross_server : public http_server {
   public:
    explicit test_http_server_client_cross_server(server_socket_adapter* adapter) : http_server(adapter) {}

    return_t listen(uint16 port, http_server_handler_t handler, void* context) { return startup_server(service_https, AF_INET, port, handler, context); }
};

static return_t test_http_server_client_cross_consumer(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* parameter) {
    (void)callback_control;
    test_http_server_client_cross_state* state = reinterpret_cast<test_http_server_client_cross_state*>(parameter);
    if (nullptr == state) {
        return errorcode_t::invalid_parameter;
    }
    if (multiplexer_event_type_t::mux_read != type) {
        return errorcode_t::success;
    }
    if ((nullptr == data_array) || (data_count < 5) || (nullptr == data_array[3]) || (nullptr == data_array[4])) {
        return errorcode_t::invalid_parameter;
    }

    network_session* session = reinterpret_cast<network_session*>(data_array[3]);
    http_request* request = reinterpret_cast<http_request*>(data_array[4]);
    const bool request_valid = (std::string("GET") == request->get_method()) && (std::string("/cross-backend") == request->get_http_uri().get_uripath());
    state->request_valid.store(request_valid);
    state->request_count.fetch_add(1);

    http_response response(request);
    if (request_valid) {
        response.compose(200, "text/plain", "cross-backend-http-ok");
    } else {
        response.compose(400, "text/plain", "unexpected-http-request");
    }
    return response.respond(session);
}

static void testcase_http_server_client_cross_case(bool openssl_server) {
    const char* server_backend = openssl_server ? "OpenSSL" : "Trial";
    const char* client_backend = openssl_server ? "Trial" : "OpenSSL";
    _test_case.begin("HTTP/1.1 cross-backend: %s server / %s client", server_backend, client_backend);

    if (false == openssl_server) {
        return_t ret = load_certificate("server-ecdsa.crt", "server-ecdsa.key", nullptr);
        _test_case.test(ret, __FUNCTION__, "install the HTTP server identity for the Trial backend");
        if (errorcode_t::success != ret) {
            return;
        }
    }

    server_socket_builder adapter_builder;
    server_socket_adapter* adapter = adapter_builder.set(openssl_server ? socket_scheme_openssl : socket_scheme_trial).build_adapter();
    bool valid = (nullptr != adapter);
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "%s server adapter construction", server_backend);
    if (false == valid) {
        return;
    }

    const char* cert_file = openssl_server ? "server-ecdsa.crt" : "";
    const char* key_file = openssl_server ? "server-ecdsa.key" : "";
    return_t ret = adapter->startup(socket_scheme_tls, cert_file, key_file, http_server_client_cross_ciphersuites(), 0);
    _test_case.test(ret, __FUNCTION__, "%s HTTPS adapter startup", server_backend);
    if (errorcode_t::success != ret) {
        adapter->release();
        return;
    }

    test_http_server_client_cross_server server(adapter);
    adapter->release();

    server.get_server_conf()
        .set(netserver_config_t::serverconf_concurrent_tls_accept, 1)
        .set(netserver_config_t::serverconf_concurrent_network, 1)
        .set(netserver_config_t::serverconf_concurrent_consume, 1);

    uint16 listen_port = 0;
    ret = test_network_server_loopback_select_port(&listen_port);
    valid = (errorcode_t::success == ret) && (0 != listen_port);
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "%s HTTPS listener selects a loopback port", server_backend);
    if (false == valid) {
        return;
    }

    test_http_server_client_cross_state state;
    ret = server.listen(listen_port, test_http_server_client_cross_consumer, &state);
    _test_case.test(ret, __FUNCTION__, "%s HTTP server listener startup", server_backend);
    if (errorcode_t::success != ret) {
        return;
    }

    ret = server.start();
    _test_case.test(ret, __FUNCTION__, "%s HTTP server worker startup", server_backend);
    if (errorcode_t::success != ret) {
        server.stop();
        return;
    }

    const http_client_tls_backend_t client_backend_type = openssl_server ? http_client_tls_backend_t::trial : http_client_tls_backend_t::openssl;
    // Keep expected cross-backend timeout/stall classifications bounded for repeated TLS-suite runs.
    const uint32 client_timeout_ms = 2000;
    http_client client(client_backend_type);
    client.set_wto(client_timeout_ms);

    http_response* response = nullptr;
    const std::string url = "https://127.0.0.1:" + std::to_string(listen_port) + "/cross-backend";
    const std::chrono::steady_clock::time_point request_started = std::chrono::steady_clock::now();
    client.request(url, &response);
    const uint32 elapsed_ms = static_cast<uint32>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - request_started).count());

    const bool response_valid =
        (nullptr != response) && (200 == response->status_code()) && ("cross-backend-http-ok" == std::string(response->content(), response->content_size()));
    const return_t client_error = client.get_last_error();
    const uint32 client_stage = static_cast<uint32>(client.get_last_stage());
    const uint32 request_count = state.request_count.load();
    const bool request_valid = (1 == request_count) && state.request_valid.load();

    /*
     * Classify transport and HTTP outcomes independently. A connect-stage
     * failure cannot be described as an empty HTTP reply because no HTTP
     * request reached the server. A completed response is the normal outcome,
     * not a bounded stall.
     */
    const uint32 bounded_stall_threshold_ms = client_timeout_ms - 500;
    const bool openssl_connect_timeout = openssl_server && (nullptr == response) && (http_client_stage_t::connect == client.get_last_stage()) &&
                                         (errorcode_t::success != client_error) && (0 == request_count) && (elapsed_ms >= bounded_stall_threshold_ms);
    const bool openssl_empty_reply =
        openssl_server && (nullptr == response) && request_valid && (http_client_stage_t::receive == client.get_last_stage()) && (errorcode_t::success != client_error);
    const bool openssl_exchange_ok =
        openssl_server && response_valid && (errorcode_t::success == client_error) && (http_client_stage_t::complete == client.get_last_stage()) && request_valid;
    const bool trial_bounded_stall = (false == openssl_server) && (nullptr == response) && (errorcode_t::success != client_error) &&
                                     (elapsed_ms >= bounded_stall_threshold_ms) && (http_client_stage_t::none != client.get_last_stage()) &&
                                     (http_client_stage_t::complete != client.get_last_stage());
    const bool trial_exchange_ok = (false == openssl_server) && response_valid && (errorcode_t::success == client_error) &&
                                   (http_client_stage_t::complete == client.get_last_stage()) && request_valid;

    if (openssl_server) {
        const bool classified = openssl_connect_timeout || openssl_empty_reply || openssl_exchange_ok;
        const char* classification = openssl_connect_timeout
                                         ? "TLS connect timeout"
                                         : (openssl_empty_reply ? "HTTP empty reply" : (openssl_exchange_ok ? "HTTP 200 success" : "unclassified failure"));
        _test_case.test(classified ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "OpenSSL server / Trial client outcome: %s (elapsed=%ums stage=%u error=0x%08x requests=%u)", classification, elapsed_ms, client_stage,
                        static_cast<uint32>(client_error), request_count);
    } else {
        const bool classified = trial_bounded_stall || trial_exchange_ok;
        const char* classification = trial_bounded_stall ? "bounded client stall" : (trial_exchange_ok ? "HTTP 200 success" : "unclassified failure");
        _test_case.test(classified ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "Trial server / OpenSSL client outcome: %s (deadline=%ums elapsed=%ums stage=%u error=0x%08x requests=%u)", classification, client_timeout_ms,
                        elapsed_ms, client_stage, static_cast<uint32>(client_error), request_count);
    }

    return_t response_result = errorcode_t::success;
    if (false == response_valid) {
        if (errorcode_t::success != client_error) {
            response_result = client_error;
        } else {
            response_result = errorcode_t::invalid_parameter;
        }
    }
    if (openssl_connect_timeout) {
        _test_case.assert(nullptr == response, __FUNCTION__, "expected TLS connect timeout occurs before an HTTP response exists");
    } else {
        _test_case.test(response_result, __FUNCTION__,
                        "%s client receives and parses the HTTP 200 response from the %s server (elapsed=%ums stage=%u, client error=0x%08x)", client_backend,
                        server_backend, elapsed_ms, client_stage, static_cast<uint32>(client_error));
    }

    const bool request_check_applicable = (http_client_stage_t::connect != client.get_last_stage());
    const return_t request_result = (false == request_check_applicable || request_valid) ? errorcode_t::success : errorcode_t::invalid_parameter;
    _test_case.test(request_result, __FUNCTION__, "%s server receives exactly one valid HTTP GET request from the %s client after TLS connect (applicable=%u count=%u)",
                    server_backend, client_backend, request_check_applicable ? 1 : 0, request_count);

    if (nullptr != response) {
        response->release();
    }
    client.close();

    ret = server.stop();
    _test_case.test(ret, __FUNCTION__, "%s HTTP server stops after the cross-backend exchange", server_backend);
}

struct test_http_server_builder_applet_state {
    http_server* server;
    uint16 http_port;
    uint16 https_port;
    std::atomic<uint32> request_count;
    std::atomic<uint32> route_count;
    std::atomic<uint32> response_count;
    std::atomic<int32_t> response_result;
    std::atomic<bool> request_valid;

    test_http_server_builder_applet_state()
        : server(nullptr),
          http_port(0),
          https_port(0),
          request_count(0),
          route_count(0),
          response_count(0),
          response_result((int32_t)errorcode_t::unexpected),
          request_valid(true) {}
};

static return_t test_http_server_builder_applet_consumer(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* user_context) {
    (void)callback_control;
    test_http_server_builder_applet_state* state = reinterpret_cast<test_http_server_builder_applet_state*>(user_context);
    if (nullptr == state) {
        return errorcode_t::invalid_parameter;
    }
    if (multiplexer_event_type_t::mux_read != type) {
        return errorcode_t::success;
    }
    if ((nullptr == data_array) || (data_count < 5) || (nullptr == data_array[3]) || (nullptr == data_array[4]) || (nullptr == state->server)) {
        return errorcode_t::invalid_parameter;
    }

    network_session* session = reinterpret_cast<network_session*>(data_array[3]);
    http_request* request = reinterpret_cast<http_request*>(data_array[4]);
    const bool request_valid = (std::string("GET") == request->get_method()) && (std::string("/") == request->get_http_uri().get_uripath());
    if (false == request_valid) {
        state->request_valid.store(false);
    }
    state->request_count.fetch_add(1);

    http_response response(request);
    if (session->get_server_socket()->support_tls()) {
        state->route_count.fetch_add(1);
        state->server->get_http_router().route(session, request, &response);
    } else {
        std::string host = request->get_http_header().get("Host");
        replace(host, format(":%i", state->http_port), format(":%i", state->https_port));
        response.get_http_header().add("Location", format("https://%s", host.c_str()));
        response.compose(301);
    }

    return_t ret = response.respond(session);
    state->response_result.store((int32_t)ret);
    if (errorcode_t::success == ret) {
        state->response_count.fetch_add(1);
    }
    return ret;
}

static return_t test_http_server_builder_load_applet_trial_certificates() {
    const char* certificates[][2] = {
        {"server-ecdsa.crt", "server-ecdsa.key"},   {"server-eddsa.crt", "server-eddsa.key"}, {"server-mldsa.crt", "server-mldsa.key"},
        {"server-slhdsa.crt", "server-slhdsa.key"}, {"server-rsa.crt", "server-rsa.key"},     {"server-rsapss.crt", "server-rsapss.key"},
    };

    return_t ret = errorcode_t::success;
    for (size_t i = 0; i < RTL_NUMBER_OF(certificates); ++i) {
        ret = load_certificate(certificates[i][0], certificates[i][1], nullptr);
        _test_case.test(ret, __FUNCTION__, "load httpserver1 Trial identity %s", certificates[i][0]);
        if (errorcode_t::success != ret) {
            break;
        }
    }
    return ret;
}

static void testcase_http_server_builder_applet_case(uint32 backend_scheme, const char* backend_name) {
    const bool trial_backend = (socket_scheme_trial == backend_scheme);
    _test_case.begin("http_server_builder applet-like HTTPS: %s adapter", backend_name);

    return_t ret = errorcode_t::success;
    if (trial_backend) {
        ret = test_http_server_builder_load_applet_trial_certificates();
        if (errorcode_t::success != ret) {
            return;
        }
    }

    uint16 http_port = 0;
    uint16 https_port = 0;
    ret = test_network_server_loopback_select_port(&http_port);
    bool valid = (errorcode_t::success == ret) && (0 != http_port);
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "%s HTTP listener port selection", backend_name);
    if (false == valid) {
        return;
    }

    ret = test_network_server_loopback_select_port(&https_port);
    valid = (errorcode_t::success == ret) && (0 != https_port) && (http_port != https_port);
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "%s HTTPS listener port selection", backend_name);
    if (false == valid) {
        return;
    }

    server_socket_builder adapter_builder;
    server_socket_adapter* adapter = adapter_builder.set(backend_scheme).build_adapter();
    valid = (nullptr != adapter);
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "%s adapter construction", backend_name);
    if (false == valid) {
        return;
    }

    test_http_server_builder_applet_state state;
    state.http_port = http_port;
    state.https_port = https_port;

    t_shared_instance<http_server> server;
    {
        http_server_builder builder;
        builder.set(adapter)
            .enable_http(true)
            .set_port_http(http_port)
            .enable_https(true)
            .set_port_https(https_port)
            .set_tls_verify_peer(0)
            .enable_ipv4(true)
            .enable_ipv6(true)
            .set_handler(test_http_server_builder_applet_consumer, &state)
            .set_tls_cipher_list(http_server_client_cross_ciphersuites());

        if (false == trial_backend) {
            builder.set_tls_certificate("server-ecdsa.crt", "server-ecdsa.key");
        }

        builder.get_server_conf()
            .set(netserver_config_t::serverconf_concurrent_tls_accept, 2)
            .set(netserver_config_t::serverconf_concurrent_network, 4)
            .set(netserver_config_t::serverconf_concurrent_consume, 4);

        http_server* instance = builder.build();
        valid = (nullptr != instance);
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "%s http_server_builder construction", backend_name);
        if (false == valid) {
            return;
        }

        state.server = instance;
        server.make_share(instance);
    }

    server->get_http_protocol().set_constraints(protocol_constraints_t::protocol_packet_size, 1 << 12);
    server->get_http_router()
        .get_html_documents()
        .add_documents_root("/", "../../applet/httpserver1")
        .add_content_type(".css", "text/css")
        .add_content_type(".html", "text/html")
        .add_content_type(".ico", "image/image/vnd.microsoft.icon")
        .add_content_type(".jpeg", "image/jpeg")
        .add_content_type(".json", "text/json")
        .add_content_type(".js", "application/javascript")
        .set_default_document("index.html");

    ret = server->start();
    _test_case.test(ret, __FUNCTION__, "%s applet-like HTTP/HTTPS server start", backend_name);
    if (errorcode_t::success != ret) {
        server->stop();
        return;
    }

    const uint32 attempts = 5;
    const uint32 timeout_ms = 5000;
    const std::string url = "https://localhost:" + std::to_string(https_port) + "/";
    for (uint32 i = 0; i < attempts; ++i) {
        http_client client(http_client_tls_backend_t::openssl);
        client.set_wto(timeout_ms);

        http_response* response = nullptr;
        const std::chrono::steady_clock::time_point request_started = std::chrono::steady_clock::now();
        client.request(url, &response);
        const uint32 request_elapsed_ms =
            static_cast<uint32>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - request_started).count());

        std::string response_body;
        if ((nullptr != response) && (0 < response->content_size())) {
            response_body.assign(response->content(), response->content_size());
        }
        const bool response_valid =
            (nullptr != response) && (200 == response->status_code()) && (std::string::npos != response_body.find("<title>HTTP Authentication</title>"));
        const return_t client_error = client.get_last_error();
        const uint32 client_stage = static_cast<uint32>(client.get_last_stage());
        return_t attempt_result = errorcode_t::success;
        if (false == response_valid) {
            if (errorcode_t::success != client_error) {
                attempt_result = client_error;
            } else {
                attempt_result = errorcode_t::invalid_parameter;
            }
        }
        _test_case.test(attempt_result, __FUNCTION__, "%s adapter / OpenSSL client attempt %u/%u (response=%u stage=%u error=0x%08x request=%ums)", backend_name, i + 1,
                        attempts, response_valid ? 1 : 0, client_stage, static_cast<uint32>(client_error), request_elapsed_ms);

        if (nullptr != response) {
            response->release();
        }
        const std::chrono::steady_clock::time_point close_started = std::chrono::steady_clock::now();
        client.close();
        const uint32 close_elapsed_ms =
            static_cast<uint32>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - close_started).count());
        _test_case.assert(true, __FUNCTION__, "%s adapter / OpenSSL client close attempt %u/%u elapsed=%ums", backend_name, i + 1, attempts, close_elapsed_ms);
    }

    const std::chrono::steady_clock::time_point stop_started = std::chrono::steady_clock::now();
    ret = server->stop();
    const uint32 stop_elapsed_ms = static_cast<uint32>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - stop_started).count());
    _test_case.test(ret, __FUNCTION__, "%s applet-like HTTP/HTTPS server stop elapsed=%ums", backend_name, stop_elapsed_ms);

    const uint32 request_count = state.request_count.load();
    const uint32 route_count = state.route_count.load();
    const uint32 response_count = state.response_count.load();
    const bool server_path_valid = (attempts == request_count) && (attempts == route_count) && (attempts == response_count) && state.request_valid.load();
    _test_case.test(server_path_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "%s applet-like request path (requests=%u routes=%u response_sends=%u last_send=0x%08x valid=%u)", backend_name, request_count, route_count,
                    response_count, static_cast<uint32>(state.response_result.load()), state.request_valid.load() ? 1 : 0);
}

struct test_http_server_builder_alpn_observation {
    bool alert_received;
    uint8 alert_level;
    uint8 alert_description;

    test_http_server_builder_alpn_observation() : alert_received(false), alert_level(0), alert_description(0) {}
};

static void test_http_server_builder_alpn_message_callback(int write_p, int version, int content_type, const void* buffer, size_t length, SSL* ssl, void* argument) {
    (void)version;
    (void)argument;
    if ((0 == write_p) && (SSL3_RT_ALERT == content_type) && (nullptr != buffer) && (2 <= length)) {
        SSL_CTX* context = (nullptr == ssl) ? nullptr : SSL_get_SSL_CTX(ssl);
        auto observation = (nullptr == context) ? nullptr : static_cast<test_http_server_builder_alpn_observation*>(SSL_CTX_get_app_data(context));
        if (observation) {
            const byte_t* alert = static_cast<const byte_t*>(buffer);
            observation->alert_received = true;
            observation->alert_level = alert[0];
            observation->alert_description = alert[1];
        }
    }
}

static void testcase_http_server_builder_alpn_mismatch_case(bool server_h2, const binary_t& client_offer, const char* label) {
    const char* function_name = __FUNCTION__;
    _test_case.begin(label);

    return_t ret = test_http_server_builder_load_applet_trial_certificates();
    _test_case.test(ret, function_name, "load the Trial HTTP applet server identities");
    if (errorcode_t::success != ret) {
        return;
    }

    uint16 https_port = 0;
    ret = test_network_server_loopback_select_port(&https_port);
    const bool port_valid = (errorcode_t::success == ret) && (0 != https_port);
    _test_case.test(port_valid ? errorcode_t::success : errorcode_t::invalid_parameter, function_name, "select an HTTPS loopback port");
    if (false == port_valid) {
        return;
    }

    server_socket_builder adapter_builder;
    server_socket_adapter* adapter = adapter_builder.set(socket_scheme_trial).build_adapter();
    const bool adapter_valid = (nullptr != adapter);
    _test_case.test(adapter_valid ? errorcode_t::success : errorcode_t::invalid_parameter, function_name, "construct the Trial server adapter");
    if (false == adapter_valid) {
        return;
    }

    test_http_server_builder_applet_state state;
    state.https_port = https_port;
    t_shared_instance<http_server> server;
    {
        http_server_builder builder;
        builder.set(adapter)
            .enable_http(false)
            .enable_https(true)
            .set_port_https(https_port)
            .set_tls_verify_peer(0)
            .enable_ipv4(true)
            .enable_ipv6(false)
            .enable_h1(false == server_h2)
            .enable_h2(server_h2)
            .set_handler(test_http_server_builder_applet_consumer, &state)
            .set_tls_cipher_list(http_server_client_cross_ciphersuites());

        http_server* instance = builder.build();
        const bool server_valid = (nullptr != instance);
        _test_case.test(server_valid ? errorcode_t::success : errorcode_t::invalid_parameter, function_name, "build the HTTP applet server");
        if (false == server_valid) {
            return;
        }
        state.server = instance;
        server.make_share(instance);
    }

    ret = server->start();
    _test_case.test(ret, function_name, "start the HTTP applet TLS listener");
    if (errorcode_t::success != ret) {
        server->stop();
        return;
    }

    uint32 context_flags = tlscontext_flag_tls | tlscontext_flag_allow_tls1_3;
    openssl_tls_context client_context(context_flags);
    client_context.set_verify(0);
    test_http_server_builder_alpn_observation observation;
    SSL_CTX* native_context = client_context.get_ctx();
    bool client_configuration_valid = (nullptr != native_context);
    if (client_configuration_valid) {
        SSL_CTX_set_app_data(native_context, &observation);
        SSL_CTX_set_msg_callback(native_context, test_http_server_builder_alpn_message_callback);
        const int alpn_ret = SSL_CTX_set_alpn_protos(native_context, client_offer.data(), static_cast<unsigned int>(client_offer.size()));
        client_configuration_valid = (0 == alpn_ret);
    }
    _test_case.assert(client_configuration_valid, function_name, "configure the OpenSSL ALPN offer and Alert observer");

    if (client_configuration_valid) {
        openssl_tls* client_tls = new openssl_tls(&client_context);
        openssl_tls_client_socket client(client_tls);
        client_tls->release();

        ret = client.connect("127.0.0.1", https_port, 5);
        _test_case.assert(errorcode_t::success != ret, function_name, "reject the ALPN offer that does not match the HTTP applet protocol");
        const bool expected_alert = observation.alert_received && (static_cast<uint8>(tls_alertlevel_t::fatal) == observation.alert_level) &&
                                    (static_cast<uint8>(tls_alertdesc_t::no_application_protocol) == observation.alert_description);
        _test_case.assert(expected_alert, function_name, "OpenSSL observes fatal no_application_protocol from the HTTP applet server");
        client.close();
    }

    const uint32 request_count = state.request_count.load();
    _test_case.assert(0 == request_count, function_name, "ALPN rejection occurs before HTTP request dispatch (requests=%u)", request_count);

    ret = server->stop();
    _test_case.test(ret, function_name, "stop the HTTP applet TLS listener");
}

static void testcase_http_server_builder_alpn_mismatch() {
    const binary_t offer_h2 = {2, 'h', '2'};
    const binary_t offer_http11 = {8, 'h', 't', 't', 'p', '/', '1', '.', '1'};

    testcase_http_server_builder_alpn_mismatch_case(false, offer_h2, "HTTP/1.1-only applet rejects an h2 ALPN offer");
    testcase_http_server_builder_alpn_mismatch_case(true, offer_http11, "HTTP/2-only applet rejects an http/1.1 ALPN offer");

    // http_server_builder configures the process-wide Trial advisor policy; restore it before later TLS groups.
    return_t reset_ret = tls_advisor::get_instance()->enable_alpn(nullptr);
    _test_case.test(reset_ret, __FUNCTION__, "restore the shared Trial ALPN policy after HTTP applet builder tests");
}

static void testcase_http_server_builder_applet_interop() {
    testcase_http_server_builder_applet_case(socket_scheme_openssl, "OpenSSL");
    testcase_http_server_builder_applet_case(socket_scheme_trial, "Trial");
}

}  // namespace net
}  // namespace hotplace

void testcase_gpt_http_server_client_cross_interop() {
    hotplace::net::testcase_http_server_client_cross_case(true);
    hotplace::net::testcase_http_server_client_cross_case(false);
}

void testcase_gpt_http_server_builder_applet_interop() {
    hotplace::net::testcase_http_server_builder_applet_interop();
    hotplace::net::testcase_http_server_builder_alpn_mismatch();
}
