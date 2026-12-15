/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http_connection.cpp
 * @author GPT
 * @desc   HTTP/1.1 live HTTP server loopback regressions.
 */

#include <atomic>
#include <hotplace/test/testcase/net/sample.hpp>

namespace {

class gpt_http_connection_tcp_server_socket : public naive_tcp_server_socket {
   public:
    gpt_http_connection_tcp_server_socket() : _port(0), _short_send_once(false) {}

    void set_short_send_once(bool value) { _short_send_once = value; }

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

    return_t send(socket_context_t* handle, const char* data_ptr, size_t size_data, size_t* cbsent) override {
        if (true == _short_send_once) {
            _short_send_once = false;
            if (size_data > 1) {
                return naive_tcp_server_socket::send(handle, data_ptr, size_data - 1, cbsent);
            }
        }
        return naive_tcp_server_socket::send(handle, data_ptr, size_data, cbsent);
    }

   private:
    uint16 _port;
    bool _short_send_once;
};

class gpt_http_connection_adapter : public server_socket_adapter {
   public:
    explicit gpt_http_connection_adapter(bool short_send_once = false) : _socket(nullptr), _short_send_once(short_send_once) {}

    ~gpt_http_connection_adapter() override {
        if (nullptr != _socket) {
            _socket->release();
        }
    }

    server_socket* get_server_socket(uint32 scheme) override {
        if (socket_scheme_tcp != (scheme & socket_scheme_mask)) {
            return server_socket_adapter::get_server_socket(scheme);
        }
        if (nullptr == _socket) {
            _socket = new gpt_http_connection_tcp_server_socket;
            _socket->set_short_send_once(_short_send_once);
        }
        return _socket;
    }

    uint16 get_bound_port() const { return (nullptr != _socket) ? _socket->get_bound_port() : 0; }

   private:
    gpt_http_connection_tcp_server_socket* _socket;
    bool _short_send_once;
};

struct gpt_http_connection_state_t {
    std::atomic<uint32> request_count;
    std::string request_body;

    gpt_http_connection_state_t() : request_count(0) {}
};

return_t gpt_http_connection_handler(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL*, void* user_context) {
    return_t ret = errorcode_t::success;
    if ((mux_read == type) && (5 == data_count)) {
        gpt_http_connection_state_t* state = (gpt_http_connection_state_t*)user_context;
        network_session* session = (network_session*)data_array[3];
        http_request* request = (http_request*)data_array[4];
        if ((nullptr != state) && (nullptr != session) && (nullptr != request)) {
            state->request_body = request->get_content();
            state->request_count.fetch_add(1);
            http_response response(request);
            response.compose(200, "text/plain", "loopback-ok");
            ret = response.respond(session);
        }
    }
    return ret;
}

return_t gpt_http_connection_shutdown_handler(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL*, void* user_context) {
    if ((mux_read == type) && (5 == data_count)) {
        gpt_http_connection_state_t* state = (gpt_http_connection_state_t*)user_context;
        http_request* request = (http_request*)data_array[4];
        if ((nullptr != state) && (nullptr != request)) {
            state->request_count.fetch_add(1);
        }
    }
    return errorcode_t::success;
}

void test_gpt_http_connection_case(const char* name, const std::string& request, const char* expected_status, const char* expected_body, uint32 expected_request_count,
                                   bool expect_empty_response, const char* expected_request_body = nullptr, bool expect_peer_closed = true) {
    _test_case.begin(name);

    // Each scenario owns a fresh adapter, listener, server, client, and callback state.
    gpt_http_connection_state_t state;
    gpt_http_connection_adapter* adapter = new gpt_http_connection_adapter;

    http_server_builder builder;
    builder.set(adapter).enable_http(true).set_port_http(0).enable_ipv4(true).enable_ipv6(false).enable_h1(true).enable_h2(false).enable_h3(false).set_handler(
        gpt_http_connection_handler, &state);
    builder.get_server_conf()
        .set(netserver_config_t::serverconf_concurrent_event, 64)
        .set(netserver_config_t::serverconf_concurrent_tls_accept, 1)
        .set(netserver_config_t::serverconf_concurrent_network, 1)
        .set(netserver_config_t::serverconf_concurrent_consume, 1);

    http_server* server = builder.build();
    _test_case.assert(nullptr != server, name, "http_server_builder builds an isolated HTTP server");
    if (nullptr == server) {
        return;
    }

    uint16 port = adapter->get_bound_port();
    _test_case.assert(0 != port, name, "ephemeral loopback listener port is captured");

    return_t start_ret = server->start();
    _test_case.assert(errorcode_t::success == start_ret, name, "HTTP server event loops start");

    naive_tcp_client_socket client;
    client.set_wto(5000);

    return_t connect_ret = errorcode_t::not_open;
    if ((errorcode_t::success == start_ret) && (0 != port)) {
        connect_ret = client.connect("127.0.0.1", port, 5000);
    }
    _test_case.assert(errorcode_t::success == connect_ret, name, "loopback client connects");

    size_t cbsent = 0;
    return_t send_ret = errorcode_t::not_open;
    if (errorcode_t::success == connect_ret) {
        send_ret = client.send(request.data(), request.size(), &cbsent);
    }
    _test_case.assert(errorcode_t::success == send_ret, name, "scenario request is sent");
    _test_case.assert(request.size() == cbsent, name, "complete scenario request is sent");

    std::string response;
    bool peer_closed = false;
    if (errorcode_t::success == send_ret) {
        char buffer[4096] = {};
        for (;;) {
            size_t cbread = 0;
            return_t read_ret = client.read(buffer, sizeof(buffer), &cbread);
            if ((errorcode_t::success == read_ret) || (errorcode_t::more_data == read_ret)) {
                if (cbread) {
                    response.append(buffer, cbread);
                }
                if ((false == expect_peer_closed) && (nullptr != expected_body) && (std::string::npos != response.find(expected_body))) {
                    break;
                }
                continue;
            }
            peer_closed = (errorcode_t::closed == read_ret);
            break;
        }
    }

    if (nullptr != expected_status) {
        _test_case.assert(std::string::npos != response.find(expected_status), name, "expected HTTP status reaches the client");
    }
    if (nullptr != expected_body) {
        _test_case.assert(std::string::npos != response.find(expected_body), name, "expected application response body reaches the client");
    }
    if (true == expect_empty_response) {
        _test_case.assert(true == response.empty(), name, "connection closes without an invented HTTP status");
    }
    _test_case.assert(expected_request_count == state.request_count.load(), name, "application dispatch count matches this scenario");
    if (nullptr != expected_request_body) {
        _test_case.assert(expected_request_body == state.request_body, name, "application receives the de-framed request body");
    }
    if (true == expect_peer_closed) {
        _test_case.assert(true == peer_closed, name, "server closes the connection after handling the request");
    }

    if (INVALID_SOCKET != client.get_socket()) {
        client.close();
    }

    server->stop();
    delete server;
}

bool gpt_http_connection_read_until(naive_tcp_client_socket& client, const char* marker, std::string& response) {
    if (std::string::npos != response.find(marker)) {
        return true;
    }

    bool matched = false;
    for (uint32 i = 0; i < 16; ++i) {
        char buffer[1024] = {};
        size_t cbread = 0;
        return_t ret = client.read(buffer, sizeof(buffer), &cbread);
        if (cbread) {
            response.append(buffer, cbread);
        }
        if (std::string::npos != response.find(marker)) {
            matched = true;
            break;
        }
        if ((errorcode_t::success != ret) && (errorcode_t::more_data != ret)) {
            break;
        }
    }
    return matched;
}

void test_gpt_http_connection_expect_case(const char* name, const std::string& request_head, const std::string& request_body, bool wait_for_continue,
                                          const char* expected_status, const char* expected_body, uint32 expected_request_count, const char* expected_request_body,
                                          bool partial_control_send = false) {
    _test_case.begin(name);

    // Every expectation scenario owns its server, adapter, session, and callback state.
    gpt_http_connection_state_t state;
    gpt_http_connection_adapter* adapter = new gpt_http_connection_adapter(partial_control_send);

    http_server_builder builder;
    builder.set(adapter).enable_http(true).set_port_http(0).enable_ipv4(true).enable_ipv6(false).enable_h1(true).enable_h2(false).enable_h3(false).set_handler(
        gpt_http_connection_handler, &state);
    builder.get_server_conf()
        .set(netserver_config_t::serverconf_concurrent_event, 64)
        .set(netserver_config_t::serverconf_concurrent_tls_accept, 1)
        .set(netserver_config_t::serverconf_concurrent_network, 1)
        .set(netserver_config_t::serverconf_concurrent_consume, 1);

    http_server* server = builder.build();
    _test_case.assert(nullptr != server, name, "isolated HTTP/1.1 server builds");
    if (nullptr == server) {
        return;
    }

    const uint16 port = adapter->get_bound_port();
    _test_case.assert(0 != port, name, "ephemeral loopback port is captured");
    return_t start_ret = server->start();
    _test_case.assert(errorcode_t::success == start_ret, name, "HTTP server starts");

    naive_tcp_client_socket client;
    client.set_wto(5000);
    return_t connect_ret = errorcode_t::not_open;
    if (errorcode_t::success == start_ret && 0 != port) {
        connect_ret = client.connect("127.0.0.1", port, 5000);
    }
    _test_case.assert(errorcode_t::success == connect_ret, name, "independent loopback client connects");

    const std::string& first_write = request_head;

    size_t cbsent = 0;
    return_t send_ret = errorcode_t::not_open;
    if (errorcode_t::success == connect_ret) {
        send_ret = client.send(first_write.data(), first_write.size(), &cbsent);
    }
    _test_case.assert(errorcode_t::success == send_ret, name, "request header bytes are sent");
    _test_case.assert(first_write.size() == cbsent, name, "complete first write is sent");

    std::string response;
    if ((errorcode_t::success == send_ret) && (true == partial_control_send)) {
        bool peer_closed = false;
        for (uint32 i = 0; i < 16; ++i) {
            char buffer[256] = {};
            size_t cbread = 0;
            return_t read_ret = client.read(buffer, sizeof(buffer), &cbread);
            if (cbread) {
                response.append(buffer, cbread);
            }
            if (errorcode_t::closed == read_ret) {
                peer_closed = true;
                break;
            }
            if ((errorcode_t::success != read_ret) && (errorcode_t::more_data != read_ret)) {
                break;
            }
        }
        const std::string complete_continue = "HTTP/1.1 100 Continue\r\n\r\n";
        _test_case.assert(true == peer_closed, name, "server closes after a partial 100 Continue socket send");
        _test_case.assert(std::string::npos == response.find(complete_continue), name, "a partial interim response is not treated as a complete 100");
        _test_case.assert(0 == state.request_count.load(), name, "application handler is not dispatched after a partial control send");
        if (INVALID_SOCKET != client.get_socket()) {
            client.close();
        }
        server->stop();
        delete server;
        return;
    }

    bool final_response_expected = (errorcode_t::success == send_ret);
    if (final_response_expected && wait_for_continue) {
        const bool received_continue = gpt_http_connection_read_until(client, "HTTP/1.1 100 Continue", response);
        _test_case.assert(true == received_continue, name, "server sends 100 Continue before waiting for the body");
        _test_case.assert(0 == state.request_count.load(), name, "application handler is not dispatched before the body");
        final_response_expected = received_continue;
        if (received_continue && false == request_body.empty()) {
            cbsent = 0;
            send_ret = client.send(request_body.data(), request_body.size(), &cbsent);
            _test_case.assert(errorcode_t::success == send_ret, name, "request body is sent after 100 Continue");
            _test_case.assert(request_body.size() == cbsent, name, "complete request body is sent");
            final_response_expected = (errorcode_t::success == send_ret);
        }
    } else if (final_response_expected && false == request_body.empty()) {
        cbsent = 0;
        send_ret = client.send(request_body.data(), request_body.size(), &cbsent);
        _test_case.assert(errorcode_t::success == send_ret, name, "request body is sent");
        _test_case.assert(request_body.size() == cbsent, name, "complete request body is sent");
        final_response_expected = (errorcode_t::success == send_ret);
    }

    bool received_status = false;
    if (final_response_expected) {
        received_status = gpt_http_connection_read_until(client, expected_status, response);
    }
    _test_case.assert(true == received_status, name, "expected final response status reaches the client");
    if (nullptr != expected_body) {
        const bool received_body = gpt_http_connection_read_until(client, expected_body, response);
        _test_case.assert(true == received_body, name, "expected application response body reaches the client");
    }

    const std::string interim_marker = "HTTP/1.1 100 Continue";
    size_t interim_count = 0;
    size_t interim_pos = 0;
    while (std::string::npos != (interim_pos = response.find(interim_marker, interim_pos))) {
        ++interim_count;
        interim_pos += interim_marker.size();
    }
    _test_case.assert((wait_for_continue ? 1U : 0U) == interim_count, name, "interim 100 Continue count matches the scenario");

    const bool expect_peer_closed = (nullptr != expected_status) && (std::string::npos != std::string(expected_status).find("417"));
    if (expect_peer_closed) {
        bool peer_closed = false;
        for (uint32 i = 0; i < 16; ++i) {
            char buffer[1024] = {};
            size_t cbread = 0;
            return_t read_ret = client.read(buffer, sizeof(buffer), &cbread);
            if (cbread) {
                response.append(buffer, cbread);
            }
            if (errorcode_t::closed == read_ret) {
                peer_closed = true;
                break;
            }
            if ((errorcode_t::success != read_ret) && (errorcode_t::more_data != read_ret)) {
                break;
            }
        }
        _test_case.assert(true == peer_closed, name, "417 response is followed by connection closure");
    }

    _test_case.assert(expected_request_count == state.request_count.load(), name, "application dispatch count matches the scenario");
    if (nullptr != expected_request_body) {
        _test_case.assert(expected_request_body == state.request_body, name, "application receives the expected de-framed request body");
    }

    if (INVALID_SOCKET != client.get_socket()) {
        client.close();
    }
    server->stop();
    delete server;
}

void testcase_gpt_http_connection_expect_partial_control_send() {
    const std::string request_head =
        "POST /expect-partial-send HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Expect: 100-continue\r\n"
        "Content-Length: 8\r\n"
        "\r\n";
    test_gpt_http_connection_expect_case("HTTP/1.1 Expect closes after a partial 100 Continue socket send", request_head, "", true, nullptr, nullptr, 0, nullptr, true);
}

void testcase_gpt_http_connection_expect_100_continue() {
    const std::string request_head =
        "POST /expect HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Expect: 100-continue\r\n"
        "Content-Length: 8\r\n"
        "\r\n";
    test_gpt_http_connection_expect_case("HTTP/1.1 server sends 100 Continue before reading a fixed-length request body", request_head, "continue", true, "HTTP/1.1 200",
                                         "loopback-ok", 1, "continue");
}

void testcase_gpt_http_connection_expect_chunked_100_continue() {
    const std::string request_head =
        "POST /expect-chunked HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Expect: 100-continue\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n";
    const std::string chunked_body = "8\r\ncontinue\r\n0\r\n\r\n";
    test_gpt_http_connection_expect_case("HTTP/1.1 server sends 100 Continue before reading a chunked request body", request_head, chunked_body, true, "HTTP/1.1 200",
                                         "loopback-ok", 1, "continue");
}

void testcase_gpt_http_connection_expect_no_body() {
    const std::string request_head =
        "POST /expect-empty HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Expect: 100-continue\r\n"
        "Content-Length: 0\r\n"
        "\r\n";
    test_gpt_http_connection_expect_case("HTTP/1.1 server does not send 100 Continue for a zero-length request body", request_head, "", false, "HTTP/1.1 200",
                                         "loopback-ok", 1, "");
}

void testcase_gpt_http_connection_expect_unsupported() {
    const std::string request_head =
        "POST /expect-unsupported HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Expect: extension-token\r\n"
        "Content-Length: 8\r\n"
        "\r\n";
    test_gpt_http_connection_expect_case("HTTP/1.1 server rejects an unsupported expectation with 417 before body reception", request_head, "", false,
                                         "HTTP/1.1 417 Expectation Failed", nullptr, 0, nullptr);
}

void testcase_gpt_http_connection_expect_http10() {
    const std::string request_head =
        "POST /expect-http10 HTTP/1.0\r\n"
        "Host: 127.0.0.1\r\n"
        "Expect: 100-continue\r\n"
        "Content-Length: 8\r\n"
        "\r\n";
    test_gpt_http_connection_expect_case("HTTP/1.0 request is rejected without an HTTP/1.1 100 Continue response", request_head, "", false,
                                         "HTTP/1.1 417 Expectation Failed", nullptr, 0, nullptr);
}

void testcase_gpt_http_connection_chunked_body() {
    const std::string request =
        "POST /chunked HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "4;name=value\r\n"
        "Wiki\r\n"
        "5\r\n"
        "pedia\r\n"
        "0\r\n"
        "X-Trailer: ignored\r\n"
        "\r\n";

    test_gpt_http_connection_case("HTTP/1.1 loopback delivers de-framed chunked request body", request, "HTTP/1.1 200", "loopback-ok", 1, false, "Wikipedia", false);
}

void testcase_gpt_http_connection_empty_chunked_body() {
    const std::string request =
        "POST /empty-chunked HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "0\r\n"
        "\r\n";

    test_gpt_http_connection_case("HTTP/1.1 loopback delivers an empty de-framed chunked body", request, "HTTP/1.1 200", "loopback-ok", 1, false, "", false);
}

void testcase_gpt_http_connection_unsupported_transfer_coding() {
    const std::string request =
        "POST /unsupported-transfer HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Transfer-Encoding: gzip\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "4\r\n"
        "Wiki\r\n"
        "0\r\n"
        "\r\n";

    test_gpt_http_connection_case("HTTP/1.1 unsupported transfer coding returns 501 and closes", request, "HTTP/1.1 501 Not Implemented", "Unsupported Transfer-Encoding",
                                  0, false);
}

void testcase_gpt_http_connection_te_cl() {
    const std::string first =
        "POST /first HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Content-Length: 1\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "4\r\nWiki\r\n0\r\n\r\n";
    const std::string second = "GET /second HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";

    test_gpt_http_connection_case("HTTP/1.1 loopback TE+CL dispatches once and drops pipelined input", first + second, "HTTP/1.1 200", "loopback-ok", 1, false);
}

void testcase_gpt_http_connection_malformed_framing() {
    const std::string request =
        "POST /malformed HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Content-Length: 1\r\n"
        "Content-Length: 2\r\n"
        "\r\n"
        "x";

    test_gpt_http_connection_case("HTTP/1.1 loopback conflicting Content-Length returns 400 without dispatch", request, "HTTP/1.1 400 Bad Request", nullptr, 0, false);
}

void testcase_gpt_http_connection_input_limit() {
    const std::string request =
        "POST /large HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Content-Length: 4096\r\n"
        "\r\n" +
        std::string(4096, 'x');

    test_gpt_http_connection_case("HTTP/1.1 loopback input limit closes silently without dispatch", request, nullptr, nullptr, 0, true);
}

void testcase_gpt_http_connection_shutdown_idle_peer() {
    const char* name = "HTTP/1.1 loopback idle peer is closed during server shutdown";
    _test_case.begin(name);

    gpt_http_connection_state_t state;
    gpt_http_connection_adapter* adapter = new gpt_http_connection_adapter;

    http_server_builder builder;
    builder.set(adapter).enable_http(true).set_port_http(0).enable_ipv4(true).enable_ipv6(false).enable_h1(true).enable_h2(false).enable_h3(false).set_handler(
        gpt_http_connection_shutdown_handler, &state);
    builder.get_server_conf()
        .set(netserver_config_t::serverconf_concurrent_event, 64)
        .set(netserver_config_t::serverconf_concurrent_tls_accept, 1)
        .set(netserver_config_t::serverconf_concurrent_network, 1)
        .set(netserver_config_t::serverconf_concurrent_consume, 1);

    http_server* server = builder.build();
    _test_case.assert(nullptr != server, name, "http_server_builder builds an isolated HTTP server");
    if (nullptr == server) {
        return;
    }

    uint16 port = adapter->get_bound_port();
    _test_case.assert(0 != port, name, "ephemeral loopback listener port is captured");

    return_t start_ret = server->start();
    _test_case.assert(errorcode_t::success == start_ret, name, "HTTP server event loops start");

    naive_tcp_client_socket client;
    client.set_wto(5000);

    return_t connect_ret = errorcode_t::not_open;
    if ((errorcode_t::success == start_ret) && (0 != port)) {
        connect_ret = client.connect("127.0.0.1", port, 5000);
    }
    _test_case.assert(errorcode_t::success == connect_ret, name, "loopback client connects");

    const std::string request = "GET /shutdown HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    size_t cbsent = 0;
    return_t send_ret = errorcode_t::not_open;
    if (errorcode_t::success == connect_ret) {
        send_ret = client.send(request.data(), request.size(), &cbsent);
    }
    _test_case.assert(errorcode_t::success == send_ret, name, "idle-session request is sent");
    _test_case.assert(request.size() == cbsent, name, "complete idle-session request is sent");

    bool request_dispatched = false;
    for (uint32 i = 0; i < 500; ++i) {
        if (0 != state.request_count.load()) {
            request_dispatched = true;
            break;
        }
        msleep(10);
    }
    _test_case.assert(true == request_dispatched, name, "server dispatches the request before shutdown");

    server->stop();
    delete server;
    server = nullptr;

    char buffer[16] = {};
    size_t cbread = 0;
    return_t read_ret = client.read(buffer, sizeof(buffer), &cbread);
    _test_case.assert(errorcode_t::closed == read_ret, name, "server shutdown closes the accepted idle peer");
    _test_case.assert(0 == cbread, name, "shutdown does not leave response bytes pending");

    if (INVALID_SOCKET != client.get_socket()) {
        client.close();
    }
}

struct gpt_http_basic_authentication_state_t {
    http_router* router;
    std::atomic<uint32> application_handler_count;

    gpt_http_basic_authentication_state_t() : router(nullptr), application_handler_count(0) {}
};

return_t gpt_http_basic_authentication_handler(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL*, void* user_context) {
    return_t ret = errorcode_t::success;
    if ((mux_read == type) && (5 == data_count)) {
        gpt_http_basic_authentication_state_t* state = (gpt_http_basic_authentication_state_t*)user_context;
        network_session* session = (network_session*)data_array[3];
        http_request* request = (http_request*)data_array[4];
        if ((nullptr != state) && (nullptr != state->router) && (nullptr != session) && (nullptr != request)) {
            http_response response(request);
            state->router->route(session, request, &response);
            ret = response.respond(session);
        }
    }
    return ret;
}

std::string test_gpt_http_basic_authentication_exchange(uint16 port, const std::string& request, const char* name) {
    std::string response;
    naive_tcp_client_socket client;
    client.set_wto(5000);

    return_t connect_ret = client.connect("127.0.0.1", port, 5000);
    _test_case.assert(errorcode_t::success == connect_ret, name, "loopback client connects to the Basic-authenticated HTTP server");

    size_t cbsent = 0;
    return_t send_ret = errorcode_t::not_open;
    if (errorcode_t::success == connect_ret) {
        send_ret = client.send(request.data(), request.size(), &cbsent);
    }
    _test_case.assert(errorcode_t::success == send_ret, name, "HTTP request is sent");
    _test_case.assert(request.size() == cbsent, name, "complete HTTP request is sent");

    bool peer_closed = false;
    if (errorcode_t::success == send_ret) {
        for (uint32 i = 0; i < 64; ++i) {
            char buffer[2048] = {};
            size_t cbread = 0;
            return_t read_ret = client.read(buffer, sizeof(buffer), &cbread);
            if (cbread) {
                response.append(buffer, cbread);
            }
            if (errorcode_t::closed == read_ret) {
                peer_closed = true;
                break;
            }
            if ((errorcode_t::success != read_ret) && (errorcode_t::more_data != read_ret)) {
                break;
            }
        }
    }
    _test_case.assert(true == peer_closed, name, "server closes the connection after the response");
    if (INVALID_SOCKET != client.get_socket()) {
        client.close();
    }
    return response;
}

void testcase_gpt_http_connection_basic_authentication_loopback() {
    const char* name = "HTTP/1.1 Basic authentication loopback challenge and credential retry";
    _test_case.begin(name);

    const std::string realm = "gpt-loopback-basic";
    gpt_http_basic_authentication_state_t state;
    gpt_http_connection_adapter* adapter = new gpt_http_connection_adapter;

    http_server_builder builder;
    builder.set(adapter).enable_http(true).set_port_http(0).enable_ipv4(true).enable_ipv6(false).enable_h1(true).enable_h2(false).enable_h3(false).set_handler(
        gpt_http_basic_authentication_handler, &state);
    builder.get_server_conf()
        .set(netserver_config_t::serverconf_concurrent_event, 64)
        .set(netserver_config_t::serverconf_concurrent_tls_accept, 1)
        .set(netserver_config_t::serverconf_concurrent_network, 1)
        .set(netserver_config_t::serverconf_concurrent_consume, 1);

    http_server* server = builder.build();
    _test_case.assert(nullptr != server, name, "http_server_builder builds an isolated HTTP server");
    if (nullptr == server) {
        return;
    }

    const uint16 port = adapter->get_bound_port();
    _test_case.assert(0 != port, name, "ephemeral loopback listener port is captured");

    state.router = &server->get_http_router();
    state.router->add(
        "/basic",
        [&](network_session*, http_request*, http_response* response, http_router*) {
            state.application_handler_count.fetch_add(1);
            response->compose(200, "text/plain", "basic-loopback-ok");
        },
        new basic_authentication_provider(realm));
    state.router->get_authenticate_resolver().get_basic_credentials(realm).add("loopback-user", "loopback-pass");

    return_t start_ret = server->start();
    _test_case.assert(errorcode_t::success == start_ret, name, "HTTP server event loops start");

    const std::string unauthenticated_request = "GET /basic HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    const std::string challenge_response = test_gpt_http_basic_authentication_exchange(port, unauthenticated_request, name);
    _test_case.assert(std::string::npos != challenge_response.find("HTTP/1.1 401"), name, "missing credentials receive HTTP 401");
    _test_case.assert(std::string::npos != challenge_response.find("WWW-Authenticate: Basic realm=\"" + realm + "\""), name,
                      "401 response carries the configured Basic realm challenge");
    _test_case.assert(std::string::npos != challenge_response.find("Connection: close"), name, "401 response advertises connection closure");
    _test_case.assert(0 == state.application_handler_count.load(), name, "unauthenticated request does not reach the application handler");

    const std::string rejected_request = "GET /basic HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic d3Jvbmc6Y3JlZGVudGlhbA==\r\nConnection: close\r\n\r\n";
    const std::string rejected_response = test_gpt_http_basic_authentication_exchange(port, rejected_request, name);
    _test_case.assert(std::string::npos != rejected_response.find("HTTP/1.1 401"), name, "incorrect credentials receive HTTP 401");
    _test_case.assert(std::string::npos != rejected_response.find("WWW-Authenticate: Basic realm=\"" + realm + "\""), name,
                      "incorrect credentials receive the Basic challenge");
    _test_case.assert(std::string::npos != rejected_response.find("Connection: close"), name, "rejected response advertises connection closure");
    _test_case.assert(0 == state.application_handler_count.load(), name, "incorrect credentials do not reach the application handler");

    const std::string authenticated_request =
        "GET /basic HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic bG9vcGJhY2stdXNlcjpsb29wYmFjay1wYXNz\r\nConnection: close\r\n\r\n";
    const std::string authenticated_response = test_gpt_http_basic_authentication_exchange(port, authenticated_request, name);
    _test_case.assert(std::string::npos != authenticated_response.find("HTTP/1.1 200"), name, "valid credentials receive HTTP 200");
    _test_case.assert(std::string::npos != authenticated_response.find("basic-loopback-ok"), name, "authenticated request reaches the application handler");
    _test_case.assert(std::string::npos != authenticated_response.find("Connection: close"), name, "authenticated response advertises connection closure");
    _test_case.assert(1 == state.application_handler_count.load(), name, "only the authenticated request reaches the application handler");

    server->stop();
    delete server;
}

}  // namespace

void testcase_gpt_http_connection() {
    // Study order: zero-length and supported Expect flows, rejection cases, body framing, then connection/error boundaries.
    testcase_gpt_http_connection_expect_no_body();
    testcase_gpt_http_connection_expect_100_continue();
    testcase_gpt_http_connection_expect_chunked_100_continue();
    testcase_gpt_http_connection_expect_unsupported();
    testcase_gpt_http_connection_expect_http10();
    testcase_gpt_http_connection_empty_chunked_body();
    testcase_gpt_http_connection_chunked_body();
    testcase_gpt_http_connection_unsupported_transfer_coding();
    testcase_gpt_http_connection_malformed_framing();
    testcase_gpt_http_connection_te_cl();
    testcase_gpt_http_connection_input_limit();
    testcase_gpt_http_connection_shutdown_idle_peer();
    testcase_gpt_http_connection_basic_authentication_loopback();
    // Injected short-write failure is deliberately last: it verifies the transport failure boundary.
    testcase_gpt_http_connection_expect_partial_control_send();
}
