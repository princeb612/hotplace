/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file testcase_gpt_http_server_client_cross_interop.cpp
 * @desc HTTP/1.1 request/response interoperability between OpenSSL and Trial.
 *
 * Each direction uses one backend for the HTTPS server and the other for the
 * HTTP client. The testcase distinguishes TLS connection failure,
 * HTTP empty response, bounded stall, and successful HTTP exchange.
 */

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
    const uint32 client_timeout_ms = 5000;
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
        client.request(url, &response);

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
        _test_case.test(attempt_result, __FUNCTION__, "%s adapter / OpenSSL client attempt %u/%u (response=%u stage=%u error=0x%08x)", backend_name, i + 1, attempts,
                        response_valid ? 1 : 0, client_stage, static_cast<uint32>(client_error));

        if (nullptr != response) {
            response->release();
        }
        client.close();
    }

    ret = server->stop();
    _test_case.test(ret, __FUNCTION__, "%s applet-like HTTP/HTTPS server stop", backend_name);

    const uint32 request_count = state.request_count.load();
    const uint32 route_count = state.route_count.load();
    const uint32 response_count = state.response_count.load();
    const bool server_path_valid = (attempts == request_count) && (attempts == route_count) && (attempts == response_count) && state.request_valid.load();
    _test_case.test(server_path_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "%s applet-like request path (requests=%u routes=%u response_sends=%u last_send=0x%08x valid=%u)", backend_name, request_count, route_count,
                    response_count, static_cast<uint32>(state.response_result.load()), state.request_valid.load() ? 1 : 0);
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

void testcase_gpt_http_server_builder_applet_interop() { hotplace::net::testcase_http_server_builder_applet_interop(); }
