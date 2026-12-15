/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http_client.cpp
 * @author GPT
 * @desc   Independent HTTP/1.1 synchronous client loopback scenarios.
 */

#include <atomic>
#include <chrono>
#include <hotplace/test/testcase/net/sample.hpp>
#include <mutex>
#include <thread>

namespace {

class gpt_http_client_tcp_server_socket : public naive_tcp_server_socket {
   public:
    gpt_http_client_tcp_server_socket() : _port(0) {}

    return_t open(socket_context_t** handle, unsigned int family, uint16 port) override {
        return_t ret = naive_tcp_server_socket::open(handle, family, port);
        if ((errorcode_t::success == ret) && (nullptr != handle) && (nullptr != *handle)) {
            sockaddr_in address = {};
            socklen_t address_size = sizeof(address);
            if (0 == ::getsockname((*handle)->fd, (sockaddr*)&address, &address_size)) {
                _port = ntohs(address.sin_port);
            }
        }
        return ret;
    }

    uint16 get_bound_port() const { return _port; }

   private:
    uint16 _port;
};

class gpt_http_client_adapter : public server_socket_adapter {
   public:
    gpt_http_client_adapter() : _socket(nullptr) {}

    ~gpt_http_client_adapter() override {
        if (nullptr != _socket) {
            _socket->release();
        }
    }

    server_socket* get_server_socket(uint32 scheme) override {
        if (socket_scheme_tcp != (scheme & socket_scheme_mask)) {
            return server_socket_adapter::get_server_socket(scheme);
        }
        if (nullptr == _socket) {
            _socket = new gpt_http_client_tcp_server_socket;
        }
        return _socket;
    }

    uint16 get_bound_port() const { return (nullptr != _socket) ? _socket->get_bound_port() : 0; }

   private:
    gpt_http_client_tcp_server_socket* _socket;
};

enum class gpt_http_client_scenario_t {
    ordinary_response,
    interim_responses,
    incomplete_short_read,
    switching_protocols,
    close_delimited,
};

struct gpt_http_client_state_t {
    std::atomic<uint32> request_count;
    gpt_http_client_scenario_t scenario;
    mutable std::mutex request_target_mutex;
    std::string request_target;

    explicit gpt_http_client_state_t(gpt_http_client_scenario_t value) : request_count(0), scenario(value) {}

    void set_request_target(const char* value) {
        std::lock_guard<std::mutex> lock(request_target_mutex);
        request_target = (nullptr != value) ? value : "";
    }

    std::string get_request_target() const {
        std::lock_guard<std::mutex> lock(request_target_mutex);
        return request_target;
    }
};

return_t gpt_http_client_handler(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL*, void* user_context) {
    if ((mux_read == type) && (5 == data_count)) {
        gpt_http_client_state_t* state = (gpt_http_client_state_t*)user_context;
        network_session* session = (network_session*)data_array[3];
        http_request* request = (http_request*)data_array[4];
        if ((nullptr != state) && (nullptr != session) && (nullptr != request)) {
            state->set_request_target(request->get_http_uri().get_uri());
            state->request_count.fetch_add(1);

            if (gpt_http_client_scenario_t::switching_protocols == state->scenario) {
                const std::string response =
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Connection: Upgrade\r\n"
                    "Upgrade: test-protocol\r\n"
                    "\r\n";
                return session->send(response.data(), response.size());
            }

            if (gpt_http_client_scenario_t::close_delimited == state->scenario) {
                const std::string response =
                    "HTTP/1.1 200 OK\r\n"
                    "Connection: close\r\n"
                    "Content-Type: text/plain\r\n"
                    "\r\n"
                    "close-delimited-body";
                return_t ret = session->send(response.data(), response.size());
                session->getstream()->set_close_after_write();
                return ret;
            }

            const std::string final_response =
                "HTTP/1.1 200 OK\r\n"
                "Content-Length: 14\r\n"
                "\r\n"
                "http-client-ok";

            if (gpt_http_client_scenario_t::interim_responses == state->scenario) {
                const std::string response =
                    "HTTP/1.1 100 Continue\r\n"
                    "\r\n"
                    "HTTP/1.1 103 Early Hints\r\n"
                    "\r\n" +
                    final_response;
                return session->send(response.data(), response.size());
            }

            if (gpt_http_client_scenario_t::incomplete_short_read == state->scenario) {
                // Keep the first successful TCP read shorter than the client's 128-byte
                // buffer and leave the final response incomplete until the next read().
                const std::string response =
                    "HTTP/1.1 100 Continue\r\n"
                    "\r\n"
                    "HTTP/1.1 103 Early Hints\r\n"
                    "Link: </style.css>; rel=preload\r\n"
                    "\r\n" +
                    final_response;
                const size_t first_chunk_size = 120;
                if (response.size() <= first_chunk_size) {
                    return errorcode_t::invalid_parameter;
                }

                return_t ret = session->send(response.data(), first_chunk_size);
                if (errorcode_t::success == ret) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
                    ret = session->send(response.data() + first_chunk_size, response.size() - first_chunk_size);
                }
                return ret;
            }

            return session->send(final_response.data(), final_response.size());
        }
    }
    return errorcode_t::success;
}

class gpt_http_client_fixture {
   public:
    explicit gpt_http_client_fixture(gpt_http_client_scenario_t scenario)
        : _state(scenario), _adapter(new gpt_http_client_adapter), _server(nullptr), _port(0), _start_result(errorcode_t::not_specified) {
        http_server_builder builder;
        builder.set(_adapter).enable_http(true).set_port_http(0).enable_ipv4(true).enable_ipv6(false).enable_h1(true).enable_h2(false).enable_h3(false).set_handler(
            gpt_http_client_handler, &_state);
        builder.get_server_conf()
            .set(netserver_config_t::serverconf_concurrent_event, 64)
            .set(netserver_config_t::serverconf_concurrent_tls_accept, 1)
            .set(netserver_config_t::serverconf_concurrent_network, 1)
            .set(netserver_config_t::serverconf_concurrent_consume, 1);

        _server = builder.build();
        if (nullptr != _server) {
            _port = _adapter->get_bound_port();
            _start_result = _server->start();
        }
    }

    ~gpt_http_client_fixture() {
        if (nullptr != _server) {
            _server->stop();
            delete _server;
        }
    }

    bool ready() const { return (nullptr != _server) && (0 != _port) && (errorcode_t::success == _start_result); }
    std::string url() const { return (0 != _port) ? ("http://127.0.0.1:" + std::to_string(_port) + "/client") : std::string(); }
    uint32 request_count() const { return _state.request_count.load(); }
    std::string request_target() const { return _state.get_request_target(); }

   private:
    gpt_http_client_state_t _state;
    gpt_http_client_adapter* _adapter;
    http_server* _server;
    uint16 _port;
    return_t _start_result;
};

void test_gpt_http_client_response(http_client& client, const std::string& url, const char* name, int expected_status, const std::string& expected_body) {
    http_response* response = nullptr;
    client.request(url, &response);
    _test_case.assert(nullptr != response, name, "client returns a parsed response");
    if (nullptr != response) {
        _test_case.assert(expected_status == response->status_code(), name, "response status matches the selected scenario");
        const std::string actual(response->content(), response->content_size());
        _test_case.assert(expected_body == actual, name, "response body matches the selected scenario");
        response->release();
    }
}

void testcase_gpt_http_client_url_request() {
    const char* name = "HTTP/1.1 client URL overload selects the supplied endpoint";
    _test_case.begin(name);

    gpt_http_client_fixture fixture(gpt_http_client_scenario_t::ordinary_response);
    _test_case.assert(true == fixture.ready(), name, "independent loopback HTTP server starts on an ephemeral port");
    if (true == fixture.ready()) {
        http_client client;
        test_gpt_http_client_response(client, fixture.url(), name, 200, "http-client-ok");
        _test_case.assert(1 == fixture.request_count(), name, "only this scenario's request reaches its server");
        client.close();
    }
}

void testcase_gpt_http_client_omits_fragment() {
    const char* name = "HTTP/1.1 client omits the URI fragment from the request-target";
    _test_case.begin(name);

    gpt_http_client_fixture fixture(gpt_http_client_scenario_t::ordinary_response);
    _test_case.assert(true == fixture.ready(), name, "independent loopback HTTP server starts on an ephemeral port");
    if (true == fixture.ready()) {
        http_client client;
        http_request composed;
        composed.compose(http_method_t::HTTP_GET, "/client%23section?mode=study");
        _test_case.assert(std::string("/client%23section?mode=study") == composed.get_http_uri().get_uri(), name,
                          "request composition retains escaped request-target octets for serialization");
        basic_stream composed_stream;
        composed.get_request(composed_stream);
        const std::string composed_text(composed_stream.c_str(), composed_stream.size());
        _test_case.assert(std::string::npos != composed_text.find("GET /client%23section?mode=study HTTP/1.1\r\n"), name,
                          "serialize the escaped path octet and query in the GET request-line");
        _test_case.assert(composed.get_content().empty(), name, "keep GET query parameters out of the form body");

        const std::string url = fixture.url() + "%23section?mode=study#fragment";
        test_gpt_http_client_response(client, url, name, 200, "http-client-ok");
        _test_case.assert("/client#section?mode=study" == fixture.request_target(), name,
                          "preserve the escaped # path octet and query while excluding the literal fragment delimiter from the origin-form request-target");
        _test_case.assert(1 == fixture.request_count(), name, "only this scenario's request reaches its server");
        client.close();
    }
}

void testcase_gpt_http_client_interim_responses() {
    const char* name = "HTTP/1.1 client skips coalesced interim responses before the final response";
    _test_case.begin(name);

    gpt_http_client_fixture fixture(gpt_http_client_scenario_t::interim_responses);
    _test_case.assert(true == fixture.ready(), name, "independent loopback HTTP server starts on an ephemeral port");
    if (true == fixture.ready()) {
        http_client client;
        test_gpt_http_client_response(client, fixture.url(), name, 200, "http-client-ok");
        _test_case.assert(1 == fixture.request_count(), name, "one request receives the interim and final response sequence");
        client.close();
    }
}

void testcase_gpt_http_client_short_read() {
    const char* name = "HTTP/1.1 client continues after an incomplete successful short read";
    _test_case.begin(name);

    gpt_http_client_fixture fixture(gpt_http_client_scenario_t::incomplete_short_read);
    _test_case.assert(true == fixture.ready(), name, "independent loopback HTTP server starts on an ephemeral port");
    if (true == fixture.ready()) {
        http_client client;
        test_gpt_http_client_response(client, fixture.url(), name, 200, "http-client-ok");
        _test_case.assert(1 == fixture.request_count(), name, "one request receives the deliberately segmented response");
        client.close();
    }
}

void testcase_gpt_http_client_keep_alive_reuse() {
    const char* name = "HTTP/1.1 client reuses one keep-alive connection for a second request";
    _test_case.begin(name);

    gpt_http_client_fixture fixture(gpt_http_client_scenario_t::ordinary_response);
    _test_case.assert(true == fixture.ready(), name, "independent loopback HTTP server starts on an ephemeral port");
    if (true == fixture.ready()) {
        http_client client;
        test_gpt_http_client_response(client, fixture.url(), name, 200, "http-client-ok");
        test_gpt_http_client_response(client, fixture.url(), name, 200, "http-client-ok");
        _test_case.assert(2 == fixture.request_count(), name, "both requests are dispatched by this scenario's server");
        client.close();
    }
}

void testcase_gpt_http_client_reconnect_after_close() {
    const char* name = "HTTP/1.1 client reconnects after an explicit close";
    _test_case.begin(name);

    gpt_http_client_fixture fixture(gpt_http_client_scenario_t::ordinary_response);
    _test_case.assert(true == fixture.ready(), name, "independent loopback HTTP server starts on an ephemeral port");
    if (true == fixture.ready()) {
        http_client client;
        test_gpt_http_client_response(client, fixture.url(), name, 200, "http-client-ok");
        client.close();
        test_gpt_http_client_response(client, fixture.url(), name, 200, "http-client-ok");
        _test_case.assert(2 == fixture.request_count(), name, "both connections are served within this isolated scenario");
        client.close();
    }
}

void testcase_gpt_http_client_switching_protocols() {
    const char* name = "HTTP/1.1 client returns 101 Switching Protocols as a distinct response boundary";
    _test_case.begin(name);

    gpt_http_client_fixture fixture(gpt_http_client_scenario_t::switching_protocols);
    _test_case.assert(true == fixture.ready(), name, "independent loopback HTTP server starts on an ephemeral port");
    if (true == fixture.ready()) {
        http_client client;
        http_response* response = nullptr;
        client.request(fixture.url(), &response);
        _test_case.assert(nullptr != response, name, "101 response is returned to the caller");
        if (nullptr != response) {
            _test_case.assert(101 == response->status_code(), name, "101 is not discarded as an ordinary interim response");
            response->release();
        }
        _test_case.assert(1 == fixture.request_count(), name, "only this scenario's request reaches its server");
        client.close();
    }
}

void testcase_gpt_http_client_close_delimited_response() {
    const char* name = "HTTP/1.1 client completes a close-delimited body at peer EOF";
    _test_case.begin(name);

    gpt_http_client_fixture fixture(gpt_http_client_scenario_t::close_delimited);
    _test_case.assert(true == fixture.ready(), name, "independent loopback HTTP server starts on an ephemeral port");
    if (true == fixture.ready()) {
        http_client client;
        test_gpt_http_client_response(client, fixture.url(), name, 200, "close-delimited-body");
        _test_case.assert(1 == fixture.request_count(), name, "only this scenario's request reaches its server");
        client.close();
    }
}

}  // namespace

void testcase_gpt_http_client() {
    // Simple URL selection precedes response sequencing and connection lifecycle cases.
    testcase_gpt_http_client_url_request();
    testcase_gpt_http_client_omits_fragment();
    testcase_gpt_http_client_interim_responses();
    testcase_gpt_http_client_short_read();
    testcase_gpt_http_client_keep_alive_reuse();
    testcase_gpt_http_client_reconnect_after_close();
    testcase_gpt_http_client_switching_protocols();
    testcase_gpt_http_client_close_delimited_response();
}
