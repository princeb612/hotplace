/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_http1_client_server_loopback.cpp
 * @desc   HTTP/1.1 client/server connection behavior and Plain TCP loopback integration.
 *
 * Scenario:
 *   client request -> Plain TCP listener -> HTTP/1.1 Protocol
 *     -> application callback -> Router -> handler
 *     -> http_response -> Network Session Send -> client response.
 *   Expectation rejection is handled before the application callback:
 *     unsupported -> 417 / close-after-flush; malformed -> 400 / close-after-flush.
 *   Control-output regressions cover partial Adapter preparation and Session
 *   retirement after both immediate and resumed Send failures.
 *
 * The listener and callback state are shared only within this test group;
 * each client flow opens a fresh TCP connection and snapshots its own
 * callback baseline. The pipelined Expect case intentionally uses one
 * connection for both requests. This is Plain TCP HTTP/1.1 coverage only.
 */
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <hotplace/test/testcase/net/sample.hpp>
#include <string>
#include <vector>

namespace {

class test_http_client_send_access : public http_client {
   public:
    static return_t send_all(client_socket* client, const char* data, size_t size_data) { return http_client::send_all(client, data, size_data); }
};

class test_http_client_scripted_socket : public client_socket {
   public:
    explicit test_http_client_scripted_socket(const std::vector<size_t>& writes) : _writes(writes), _next(0) {}

    return_t send(const char* data, size_t size_data, size_t* cbsent) override {
        if ((nullptr == data && 0 != size_data) || nullptr == cbsent) {
            return errorcode_t::invalid_parameter;
        }
        *cbsent = 0;
        if (_next >= _writes.size()) {
            return errorcode_t::send_failure;
        }

        const size_t sent = std::min(_writes[_next++], size_data);
        if (sent) {
            _written.append(data, sent);
        }
        *cbsent = sent;
        return errorcode_t::success;
    }

    const std::string& written() const { return _written; }
    size_t calls() const { return _next; }

   private:
    std::vector<size_t> _writes;
    size_t _next;
    std::string _written;
};

struct test_http1_server_loopback_state {
    critical_section lock;
    std::condition_variable_any changed;
    std::atomic<uint16> port;
    std::atomic<uint32> callback_count;
    std::atomic<uint32> route_count;
    std::atomic<int32_t> callback_result;
    std::atomic<size_t> send_prepare_limit;
    std::atomic<uint32> send_prepare_fail_at;
    std::atomic<uint32> send_prepare_calls;
    std::atomic<bool> ordered_first_entered;
    std::atomic<bool> ordered_first_release;
    std::atomic<bool> ordered_second_entered;
    std::string method;
    std::string path;
    std::string uri;
    http_server* server;

    test_http1_server_loopback_state()
        : port(0),
          callback_count(0),
          route_count(0),
          callback_result((int32_t)errorcode_t::unexpected),
          send_prepare_limit(0),
          send_prepare_fail_at(0),
          send_prepare_calls(0),
          ordered_first_entered(false),
          ordered_first_release(false),
          ordered_second_entered(false),
          server(nullptr) {}

    template <typename Predicate>
    bool wait_for(Predicate predicate, uint32 timeout_ms = 5000) {
        critical_section_guard lock_guard(lock, false);
        std::unique_lock<critical_section_guard> guard(lock_guard);
        return changed.wait_for(guard, std::chrono::milliseconds(timeout_ms), predicate);
    }

    void delay_for(uint32 timeout_ms) {
        critical_section_guard lock_guard(lock, false);
        std::unique_lock<critical_section_guard> guard(lock_guard);
        changed.wait_for(guard, std::chrono::milliseconds(timeout_ms), []() { return false; });
    }
};

class test_http1_server_loopback_socket : public naive_tcp_server_socket {
   public:
    explicit test_http1_server_loopback_socket(test_http1_server_loopback_state* state) : _state(state) {}

    return_t open(socket_context_t** handle, unsigned int family, uint16 port) override {
        return_t ret = naive_tcp_server_socket::open(handle, family, port);
        if (errorcode_t::success != ret) {
            return ret;
        }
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
        return errorcode_t::success;
    }

    return_t prepare_send(socket_context_t* handle, const char* data, size_t size_data, size_t* prepared) override {
        if (nullptr == prepared) {
            return errorcode_t::invalid_parameter;
        }
        *prepared = 0;
        const uint32 call = _state->send_prepare_calls.fetch_add(1) + 1;
        const uint32 fail_at = _state->send_prepare_fail_at.load();
        if (0 != fail_at && call == fail_at) {
            return errorcode_t::send_failure;
        }
        const size_t limit = _state->send_prepare_limit.load();
        const size_t chunk = (0 != limit && limit < size_data) ? limit : size_data;
        return server_socket::prepare_send(handle, data, chunk, prepared);
    }

   private:
    test_http1_server_loopback_state* _state;
};

class test_http1_server_loopback_adapter : public server_socket_adapter {
   public:
    explicit test_http1_server_loopback_adapter(test_http1_server_loopback_state* state) : _socket(new test_http1_server_loopback_socket(state)) {}

    ~test_http1_server_loopback_adapter() override {
        if (_socket) {
            _socket->release();
        }
    }

    server_socket* get_server_socket(uint32 scheme) override {
        if (socket_scheme_tcp == (scheme & socket_scheme_mask)) {
            return _socket;
        }
        return nullptr;
    }

   private:
    test_http1_server_loopback_socket* _socket;
};

class test_http1_server_loopback_server : public http_server {
   public:
    explicit test_http1_server_loopback_server(server_socket_adapter* adapter) : http_server(adapter) {}

    return_t listen(http_server_handler_t handler, void* context) { return startup_server(service_http, AF_INET, 0, handler, context); }

    return_t close_listeners() { return shutdown_server(); }
};

static return_t test_http1_server_loopback_callback(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* parameter) {
    (void)callback_control;
    test_http1_server_loopback_state* state = reinterpret_cast<test_http1_server_loopback_state*>(parameter);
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
    std::string path;
    {
        critical_section_guard guard(state->lock);
        state->method = request->get_method();
        state->path = request->get_http_uri().get_uripath();
        state->uri = request->get_http_uri().get_uri();
        path = state->path;
    }

    if ("/ordered-first" == path) {
        state->ordered_first_entered.store(true);
        state->changed.notify_all();
        critical_section_guard lock_guard(state->lock, false);
        std::unique_lock<critical_section_guard> guard(lock_guard);
        state->changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state->ordered_first_release.load(); });
    } else if ("/ordered-second" == path) {
        state->ordered_second_entered.store(true);
        state->changed.notify_all();
    }

    return_t ret = errorcode_t::success;
    if ("/ordered-first" == path || "/ordered-second" == path) {
        /* The ordering regression observes callback entry and does not need a response. */
    } else if ("/upgrade" == path) {
        const std::string response =
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Connection: Upgrade\r\n"
            "Upgrade: test\r\n"
            "\r\n"
            "raw-preface";
        ret = session->send(response.data(), response.size());
    } else if ("/upgrade-empty" == path) {
        const std::string response = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n";
        ret = session->send(response.data(), response.size());
        if (errorcode_t::success == ret) {
            state->delay_for(50);
            ret = session->send("later", 5);
        }
    } else if ("/upgrade-interim" == path) {
        const std::string response =
            "HTTP/1.1 100 Continue\r\n\r\n"
            "HTTP/1.1 103 Early Hints\r\n\r\n"
            "HTTP/1.1 101 Switching Protocols\r\n\r\n"
            "interim-raw";
        ret = session->send(response.data(), response.size());
    } else if ("/upgrade-split" == path) {
        const std::string response =
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n"
            "split-raw";
        const size_t first_chunk_size = response.find("\r\n\r\n") + 2;
        ret = session->send(response.data(), first_chunk_size);
        if (errorcode_t::success == ret) {
            state->delay_for(50);
            ret = session->send(response.data() + first_chunk_size, response.size() - first_chunk_size);
        }
    } else if ("/interim" == path) {
        const std::string response =
            "HTTP/1.1 100 Continue\r\n"
            "\r\n"
            "HTTP/1.1 103 Early Hints\r\n"
            "\r\n"
            "HTTP/1.1 200 OK\r\n"
            "Content-Length: 14\r\n"
            "\r\n"
            "http-client-ok";
        ret = session->send(response.data(), response.size());
    } else if ("/split" == path) {
        const std::string response =
            "HTTP/1.1 100 Continue\r\n"
            "\r\n"
            "HTTP/1.1 103 Early Hints\r\n"
            "Link: </style.css>; rel=preload\r\n"
            "\r\n"
            "HTTP/1.1 200 OK\r\n"
            "Content-Length: 14\r\n"
            "\r\n"
            "http-client-ok";
        const size_t first_chunk_size = 120;
        if (response.size() <= first_chunk_size) {
            ret = errorcode_t::invalid_parameter;
        } else {
            ret = session->send(response.data(), first_chunk_size);
            if (errorcode_t::success == ret) {
                state->delay_for(50);
                ret = session->send(response.data() + first_chunk_size, response.size() - first_chunk_size);
            }
        }
    } else {
        http_response response(request);
        ret = state->server->get_http_router().route(session, request, &response);
        if (errorcode_t::success == ret) {
            ret = response.respond(session);
        }
    }
    {
        critical_section_guard guard(state->lock);
        state->callback_result.store((int32_t)ret);
        state->callback_count.fetch_add(1);
    }
    state->changed.notify_all();
    return ret;
}

static bool test_http1_socket_send_all(naive_tcp_client_socket& client, const std::string& bytes) {
    size_t offset = 0;
    while (offset < bytes.size()) {
        size_t sent = 0;
        return_t ret = client.send(bytes.data() + offset, bytes.size() - offset, &sent);
        if (errorcode_t::success != ret || 0 == sent) {
            return false;
        }
        offset += sent;
    }
    return true;
}

static bool test_http1_socket_read_until_close(naive_tcp_client_socket& client, std::string* received) {
    if (nullptr == received) {
        return false;
    }
    for (uint32 i = 0; i < 8; ++i) {
        char buffer[1024] = {};
        size_t count = 0;
        return_t ret = client.read(buffer, sizeof(buffer), &count);
        if (count) {
            received->append(buffer, count);
        }
        if (errorcode_t::closed == ret || errorcode_t::disconnect == ret) {
            return true;
        }
        if ((errorcode_t::success == ret || errorcode_t::more_data == ret) && count > 0) {
            continue;
        }
        return false;
    }
    return false;
}

static size_t test_http1_count_occurrences(const std::string& value, const std::string& marker) {
    size_t count = 0;
    size_t offset = 0;
    while (std::string::npos != (offset = value.find(marker, offset))) {
        ++count;
        offset += marker.size();
    }
    return count;
}

static bool test_http1_socket_read_until(naive_tcp_client_socket& client, const std::string& marker, size_t expected_count, std::string* received) {
    if (nullptr == received || marker.empty()) {
        return false;
    }
    for (uint32 i = 0; i < 64; ++i) {
        if (test_http1_count_occurrences(*received, marker) >= expected_count) {
            return true;
        }
        char buffer[1024] = {};
        size_t count = 0;
        return_t ret = client.read(buffer, sizeof(buffer), &count);
        if (count) {
            received->append(buffer, count);
        }
        if (test_http1_count_occurrences(*received, marker) >= expected_count) {
            return true;
        }
        if ((errorcode_t::success != ret) && (errorcode_t::more_data != ret)) {
            return false;
        }
        if (0 == count) {
            return false;
        }
    }
    return test_http1_count_occurrences(*received, marker) >= expected_count;
}

struct test_http1_raw_peer_worker_state {
    naive_tcp_server_socket* listener;
    socket_context_t* listener_context;
    std::atomic<bool>* completed;
    std::string response;
    std::string expected_raw;
    std::string acknowledgement;
};

static return_t test_http1_raw_peer_worker(void* parameter) {
    test_http1_raw_peer_worker_state* state = reinterpret_cast<test_http1_raw_peer_worker_state*>(parameter);
    if (nullptr == state || nullptr == state->listener || nullptr == state->listener_context || nullptr == state->completed) {
        return errorcode_t::invalid_parameter;
    }
    socket_t accepted = INVALID_SOCKET;
    sockaddr_in peer_address = {};
    socklen_t peer_length = sizeof(peer_address);
    return_t accept_result = state->listener->accept(&accepted, state->listener_context->fd, (sockaddr*)&peer_address, &peer_length);
    bool completed = (errorcode_t::success == accept_result) && (INVALID_SOCKET != accepted);
    if (completed) {
        socket_context_t accepted_context(accepted, closesocket_ondestroy);
        std::string request_bytes;
        char request_buffer[256] = {};
        while (std::string::npos == request_bytes.find("\r\n\r\n")) {
            int received = ::recv(accepted, request_buffer, sizeof(request_buffer), 0);
            if (received <= 0) {
                completed = false;
                break;
            }
            request_bytes.append(request_buffer, (size_t)received);
        }
        size_t offset = 0;
        while (completed && offset < state->response.size()) {
            int flags = 0;
#if defined __linux__
            flags = MSG_NOSIGNAL;
#endif
            int sent = ::send(accepted, state->response.data() + offset, (int)(state->response.size() - offset), flags);
            if (sent <= 0) {
                completed = false;
                break;
            }
            offset += (size_t)sent;
        }
        completed = completed && (offset == state->response.size());
        if (completed && !state->expected_raw.empty()) {
            std::string raw_request;
            while (completed && raw_request.size() < state->expected_raw.size()) {
                int received = ::recv(accepted, request_buffer, sizeof(request_buffer), 0);
                if (received <= 0) {
                    completed = false;
                    break;
                }
                raw_request.append(request_buffer, (size_t)received);
            }
            completed = completed && (state->expected_raw == raw_request);
        }
        if (completed && !state->acknowledgement.empty()) {
            size_t ack_offset = 0;
            while (completed && ack_offset < state->acknowledgement.size()) {
                int flags = 0;
#if defined __linux__
                flags = MSG_NOSIGNAL;
#endif
                int sent = ::send(accepted, state->acknowledgement.data() + ack_offset, (int)(state->acknowledgement.size() - ack_offset), flags);
                if (sent <= 0) {
                    completed = false;
                    break;
                }
                ack_offset += (size_t)sent;
            }
            completed = completed && (ack_offset == state->acknowledgement.size());
        }
        accepted_context.close_fd(true);
    }
    state->completed->store(completed);
    return completed ? errorcode_t::success : errorcode_t::invalid_parameter;
}

}  // namespace

void testcase_http1_client_server_loopback() {
    _test_case.begin("HTTP/1.1 client/server connection and server facade loopback");

    const std::string request_bytes("request-body");
    test_http_client_scripted_socket partial_socket({2, 3, 7});
    return_t send_ret = test_http_client_send_access::send_all(&partial_socket, request_bytes.data(), request_bytes.size());
    const bool all_request_bytes_sent = (errorcode_t::success == send_ret) && (request_bytes == partial_socket.written()) && (3 == partial_socket.calls());
    _test_case.test(all_request_bytes_sent ? errorcode_t::success : errorcode_t::send_failure, __FUNCTION__,
                    "http_client retries successful short writes until the complete request is sent");

    test_http_client_scripted_socket stalled_socket({0});
    send_ret = test_http_client_send_access::send_all(&stalled_socket, request_bytes.data(), request_bytes.size());
    const bool zero_progress_rejected = (errorcode_t::send_failure == send_ret) && (0 == stalled_socket.written().size()) && (1 == stalled_socket.calls());
    _test_case.test(zero_progress_rejected ? errorcode_t::success : errorcode_t::send_failure, __FUNCTION__,
                    "http_client rejects a successful send that makes no forward progress");

    test_http1_server_loopback_state state;
    auto adapter = new test_http1_server_loopback_adapter(&state);
    test_http1_server_loopback_server server(adapter);
    adapter->release();
    state.server = &server;

    server.get_server_conf().set(netserver_config_t::serverconf_concurrent_network, 1).set(netserver_config_t::serverconf_concurrent_consume, 2);

    server.get_http_router().add("/health", http_request_function_t([&](network_session*, http_request* request, http_response* response, http_router*) {
                                     bool valid = (nullptr != request) && (nullptr != response) && ("GET" == request->get_method()) &&
                                                  (std::string("/health") == request->get_http_uri().get_uripath());
                                     if (valid) {
                                         state.route_count.fetch_add(1);
                                         response->compose(200, "text/plain", "http-handler-ok");
                                     }
                                 }));

    server.get_http_router().add("/client", http_request_function_t([&](network_session*, http_request* request, http_response* response, http_router*) {
                                     bool valid = (nullptr != request) && (nullptr != response) && ("GET" == request->get_method()) &&
                                                  (std::string("/client") == request->get_http_uri().get_uripath());
                                     if (valid) {
                                         state.route_count.fetch_add(1);
                                         response->compose(200, "text/plain", "fragment-free-ok");
                                     }
                                 }));

    server.get_http_router().add("/expect", http_request_function_t([&](network_session*, http_request* request, http_response* response, http_router*) {
                                     bool valid = (nullptr != request) && (nullptr != response) && ("POST" == request->get_method()) &&
                                                  (std::string("/expect") == request->get_http_uri().get_uripath());
                                     if (valid) {
                                         state.route_count.fetch_add(1);
                                         response->compose(200, "text/plain", "expect-ok");
                                     }
                                 }));

    return_t ret = server.listen(test_http1_server_loopback_callback, &state);
    bool opened = (errorcode_t::success == ret) && (0 != state.port.load());
    _test_case.test(opened ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "HTTP server opens an ephemeral Plain TCP listener");

    bool started = false;
    if (opened) {
        ret = server.start();
        started = (errorcode_t::success == ret);
    }
    _test_case.test(started ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "HTTP server starts Network event and Consumer loops");

    /*
     * Force two Consumer threads to receive work for the same TCP Session.
     * The first callback remains blocked while the second request arrives.
     * The second callback must not enter until the first callback is released.
     */
    {
        const uint32 ordered_callback_baseline = state.callback_count.load();
        naive_tcp_client_socket ordered_client;
        ordered_client.set_wto(5000);
        return_t connect_ret = errorcode_t::invalid_context;
        if (started) {
            connect_ret = ordered_client.connect("127.0.0.1", state.port.load(), 5000);
        }
        const std::string first_request = "GET /ordered-first HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        const std::string second_request = "GET /ordered-second HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        bool first_sent = (errorcode_t::success == connect_ret) && test_http1_socket_send_all(ordered_client, first_request);
        const bool first_entered = first_sent && state.wait_for([&]() { return state.ordered_first_entered.load(); });
        bool second_sent = first_entered && test_http1_socket_send_all(ordered_client, second_request);
        const bool second_overtook = second_sent && state.wait_for([&]() { return state.ordered_second_entered.load(); }, 500);
        state.ordered_first_release.store(true);
        state.changed.notify_all();
        const bool second_eventually_entered = second_sent && state.wait_for([&]() { return state.ordered_second_entered.load(); }, 5000);
        const bool ordered_callbacks_completed =
            second_eventually_entered && state.wait_for([&]() { return state.callback_count.load() >= ordered_callback_baseline + 2; });
        _test_case.test(first_entered && second_sent && (false == second_overtook) && second_eventually_entered && ordered_callbacks_completed
                            ? errorcode_t::success
                            : errorcode_t::invalid_parameter,
                        __FUNCTION__, "same-Session pipelined callbacks remain ordered and complete before the next request");
        ordered_client.close();
    }

    /* Each client flow opens a fresh connection. Per-case baselines prevent an earlier failed flow from cascading into later callback-count assertions. */
    const uint32 health_callback_baseline = state.callback_count.load();
    const uint32 health_route_baseline = state.route_count.load();
    naive_tcp_client_socket client;
    bool connected = false;
    if (started) {
        client.set_wto(5000);
        ret = client.connect("127.0.0.1", state.port.load(), 5000);
        connected = (errorcode_t::success == ret);
    }
    _test_case.test(connected ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "HTTP loopback client connects");

    const std::string request("GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    bool request_sent = connected;
    size_t sent_total = 0;
    while (request_sent && (sent_total < request.size())) {
        size_t sent = 0;
        ret = client.send(request.data() + sent_total, request.size() - sent_total, &sent);
        if ((errorcode_t::success != ret) || (0 == sent)) {
            request_sent = false;
            break;
        }
        sent_total += sent;
    }
    request_sent = request_sent && (sent_total == request.size());
    _test_case.test(request_sent ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "HTTP/1.1 request bytes are sent");

    bool callback_received = false;
    if (request_sent) {
        callback_received = state.wait_for([&]() { return health_callback_baseline + 1 == state.callback_count.load(); });
    }
    callback_received = callback_received && (health_callback_baseline + 1 == state.callback_count.load());
    _test_case.test(callback_received ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "http_server dispatches exactly one parsed request to the application callback");

    bool request_parsed = false;
    {
        critical_section_guard guard(state.lock);
        request_parsed = ("GET" == state.method) && ("/health" == state.path);
    }
    _test_case.test(request_parsed ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "HTTP callback receives the expected method and request target");

    bool routed = (health_route_baseline + 1 == state.route_count.load());
    _test_case.test(routed ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "HTTP Router invokes the registered URI handler exactly once");

    std::string received;
    char buffer[1024] = {};
    bool response_received = connected;
    for (uint32 i = 0; response_received && (i < 8) && (std::string::npos == received.find("http-handler-ok")); ++i) {
        size_t count = 0;
        ret = client.read(buffer, sizeof(buffer), &count);
        if (((errorcode_t::success != ret) && (errorcode_t::more_data != ret)) || (0 == count)) {
            response_received = false;
            break;
        }
        received.append(buffer, count);
    }
    response_received = response_received && (std::string::npos != received.find("HTTP/1.1 200 OK")) && (std::string::npos != received.find("\r\n\r\nhttp-handler-ok"));
    _test_case.test(response_received ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "HTTP response is serialized and returned through network_session::send");

    bool callback_succeeded = ((int32_t)errorcode_t::success == state.callback_result.load());
    _test_case.test(callback_succeeded ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "HTTP callback and response path return success");

    client.close();

    {
        const uint32 callback_baseline = state.callback_count.load();
        state.send_prepare_calls.store(0);
        state.send_prepare_fail_at.store(1);
        state.send_prepare_limit.store(0);

        naive_tcp_client_socket response_send_error_client;
        response_send_error_client.set_wto(5000);
        return_t connect_ret = response_send_error_client.connect("127.0.0.1", state.port.load(), 5000);
        const std::string response_send_error_request =
            "GET /health HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Connection: close\r\n"
            "\r\n";
        const bool request_sent = (errorcode_t::success == connect_ret) && test_http1_socket_send_all(response_send_error_client, response_send_error_request);
        const bool callback_completed = request_sent && state.wait_for([&]() { return callback_baseline + 1 == state.callback_count.load(); });
        const bool send_error_propagated = (int32_t)errorcode_t::send_failure == state.callback_result.load();
        const bool one_failed_send = 1 == state.send_prepare_calls.load();
        _test_case.test((callback_completed && send_error_propagated && one_failed_send) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "http_response::respond propagates a failed Session Send to the application callback");
        response_send_error_client.close();
        state.send_prepare_fail_at.store(0);
    }

    const uint32 url_callback_baseline = state.callback_count.load();
    const uint32 url_route_baseline = state.route_count.load();
    http_client url_client;
    url_client.set_wto(5000);
    http_response* url_response = nullptr;
    const std::string url = "http://127.0.0.1:" + std::to_string(state.port.load()) + "/health";
    url_client.request(url, &url_response);
    const bool url_response_valid =
        (nullptr != url_response) && (200 == url_response->status_code()) && ("http-handler-ok" == std::string(url_response->content(), url_response->content_size()));
    _test_case.test(url_response_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "http_client URL overload selects the supplied endpoint and parses its response");

    bool url_callback_received = state.wait_for([&]() { return url_callback_baseline + 1 == state.callback_count.load(); });
    url_callback_received = url_callback_received && (url_route_baseline + 1 == state.route_count.load());
    _test_case.test(url_callback_received ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "http_client URL request reaches the HTTP callback and Router exactly once");
    if (nullptr != url_response) {
        url_response->release();
    }
    url_client.close();

    /*
     * A URL fragment is client-side reference information. The URL-based
     * client must preserve escaped path octets and the query while omitting
     * the literal fragment from the origin-form request-target.
     */
    {
        http_request composed;
        composed.compose(http_method_t::HTTP_GET, "/client%23section?mode=study");
        basic_stream composed_stream;
        composed.get_request(composed_stream);
        const std::string composed_text(composed_stream.c_str(), composed_stream.size());
        const bool composed_target_preserved =
            (std::string::npos != composed_text.find("GET /client%23section?mode=study HTTP/1.1\r\n")) && composed.get_content().empty();
        _test_case.test(composed_target_preserved ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "GET composition serializes the escaped path octet and query without moving them into a form body");

        const uint32 callback_baseline = state.callback_count.load();
        const uint32 route_baseline = state.route_count.load();
        http_client fragment_client;
        fragment_client.set_wto(5000);
        http_response* fragment_response = nullptr;
        const std::string fragment_url = "http://127.0.0.1:" + std::to_string(state.port.load()) + "/client%23section?mode=study#fragment";
        fragment_client.request(fragment_url, &fragment_response);
        const bool response_valid = (nullptr != fragment_response) && (200 == fragment_response->status_code()) &&
                                    ("fragment-free-ok" == std::string(fragment_response->content(), fragment_response->content_size()));
        const bool callback_received = state.wait_for([&]() { return callback_baseline + 1 == state.callback_count.load(); });
        std::string observed_uri;
        {
            critical_section_guard guard(state.lock);
            observed_uri = state.uri;
        }
        const bool fragment_omitted = callback_received && ("/client#section?mode=study" == observed_uri);
        const bool routed_once = (route_baseline + 1 == state.route_count.load());
        _test_case.test((response_valid && fragment_omitted && routed_once) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "URL request retains the encoded # path octet and query but does not transmit the literal fragment");
        if (nullptr != fragment_response) {
            fragment_response->release();
        }
        fragment_client.close();
    }

    const uint32 interim_callback_baseline = state.callback_count.load();
    http_client interim_client;
    interim_client.set_wto(5000);
    http_response* interim_response = nullptr;
    const std::string interim_url = "http://127.0.0.1:" + std::to_string(state.port.load()) + "/interim";
    interim_client.request(interim_url, &interim_response);
    const bool interim_response_valid = (nullptr != interim_response) && (200 == interim_response->status_code()) &&
                                        ("http-client-ok" == std::string(interim_response->content(), interim_response->content_size()));
    _test_case.test(interim_response_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "http_client skips coalesced 100 and 103 responses before returning the final response");
    const bool interim_callback_received = state.wait_for([&]() { return interim_callback_baseline + 1 == state.callback_count.load(); });
    _test_case.test(interim_callback_received ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "coalesced interim-response request reaches the server once");
    if (nullptr != interim_response) {
        interim_response->release();
    }
    interim_client.close();

    /*
     * Unsupported expectations must be rejected before the client sends its
     * request body. Malformed expectation lists use 400; valid but unsupported
     * expectation tokens use 417. Both responses close the connection after
     * the response bytes have drained.
     */
    auto verify_expectation_rejection = [&](const std::string& expectation, const std::string& expected_status, const char* description) -> bool {
        naive_tcp_client_socket rejected_client;
        rejected_client.set_wto(5000);
        return_t connect_result = rejected_client.connect("127.0.0.1", state.port.load(), 5000);
        const std::string rejected_request =
            "POST /expect HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Expect: " +
            expectation +
            "\r\n"
            "Content-Length: 8\r\n"
            "\r\n";
        bool sent = (errorcode_t::success == connect_result) && test_http1_socket_send_all(rejected_client, rejected_request);
        std::string rejection;
        const bool received = sent && test_http1_socket_read_until(rejected_client, "\r\n\r\n", 1, &rejection);
        const bool valid = received && (0 == rejection.find(expected_status)) && (std::string::npos != rejection.find("Connection: close"));
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, description);
        rejected_client.close();
        return valid;
    };
    verify_expectation_rejection("extension-token", "HTTP/1.1 417 Expectation Failed",
                                 "HTTP/1.1 server sends 417 immediately for an unsupported expectation without waiting for the body");
    verify_expectation_rejection("100-continue,", "HTTP/1.1 400 Bad Request",
                                 "HTTP/1.1 server sends 400 immediately for a malformed Expect list without waiting for the body");

    /*
     * HTTP/1.0 has no 100-continue handshake. Ignore the expectation and
     * process the request normally after its body arrives; never send 1xx.
     */
    {
        const uint32 callback_baseline = state.callback_count.load();
        naive_tcp_client_socket http10_client;
        http10_client.set_wto(5000);
        const return_t connect_ret = http10_client.connect("127.0.0.1", state.port.load(), 5000);
        const std::string request_head =
            "POST /expect HTTP/1.0\r\n"
            "Host: 127.0.0.1\r\n"
            "Expect: 100-continue\r\n"
            "Content-Length: 8\r\n"
            "\r\n";
        const bool sent_header = (errorcode_t::success == connect_ret) && test_http1_socket_send_all(http10_client, request_head);
        const bool sent_body = sent_header && test_http1_socket_send_all(http10_client, "continue");
        std::string response;
        const bool received_final = sent_body && test_http1_socket_read_until(http10_client, "expect-ok", 1, &response);
        const bool ignored_expectation = (std::string::npos == response.find("100 Continue")) && (std::string::npos == response.find("417 Expectation Failed"));
        const bool callback_once =
            state.wait_for([&]() { return callback_baseline + 1 == state.callback_count.load(); }) && (callback_baseline + 1 == state.callback_count.load());
        _test_case.test((received_final && ignored_expectation && callback_once) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "HTTP/1.0 server ignores 100-continue and processes the request without an interim response");
        http10_client.close();
    }

    const uint32 split_callback_baseline = state.callback_count.load();
    http_client split_client;
    split_client.set_wto(5000);
    http_response* split_response = nullptr;
    const std::string split_url = "http://127.0.0.1:" + std::to_string(state.port.load()) + "/split";
    split_client.request(split_url, &split_response);
    const bool split_response_valid = (nullptr != split_response) && (200 == split_response->status_code()) &&
                                      ("http-client-ok" == std::string(split_response->content(), split_response->content_size()));
    _test_case.test(split_response_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "http_client continues after a short read until the framed response is complete");
    const bool split_callback_received = state.wait_for([&]() { return split_callback_baseline + 1 == state.callback_count.load(); });
    _test_case.test(split_callback_received ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "segmented-response request reaches the server once");
    if (nullptr != split_response) {
        split_response->release();
    }
    split_client.close();

    const uint32 upgrade_callback_baseline = state.callback_count.load();
    http_client upgrade_client;
    upgrade_client.set_wto(5000);
    http_response* upgrade_response = nullptr;
    const std::string upgrade_url = "http://127.0.0.1:" + std::to_string(state.port.load()) + "/upgrade";
    upgrade_client.request(upgrade_url, &upgrade_response);
    const bool upgrade_response_valid = nullptr != upgrade_response && 101 == upgrade_response->status_code();
    _test_case.test(upgrade_response_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "http_client returns a 101 response and enters raw-stream mode");
    char raw_buffer[64] = {};
    auto read_raw_exact = [&](http_client& client, const std::string& expected, size_t read_capacity) -> bool {
        std::string actual;
        bool read_ok = true;
        while (actual.size() < expected.size()) {
            size_t read_size = 0;
            return_t read_result = client.read_raw(raw_buffer, read_capacity, &read_size);
            if ((errorcode_t::success != read_result) && (errorcode_t::more_data != read_result)) {
                read_ok = false;
                break;
            }
            if (0 == read_size) {
                read_ok = false;
                break;
            }
            actual.append(raw_buffer, read_size);
        }
        return read_ok && (expected == actual);
    };
    const bool buffered_raw_valid = read_raw_exact(upgrade_client, "raw-preface", 4);
    _test_case.test(buffered_raw_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "http_client delivers bytes following the 101 header before reading the transport");
    http_response* rejected_http_response = nullptr;
    upgrade_client.request(upgrade_url, &rejected_http_response);
    _test_case.test(nullptr == rejected_http_response ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "http_client rejects another HTTP request after raw handoff");
    if (nullptr != rejected_http_response) {
        rejected_http_response->release();
    }
    const bool upgrade_callback_received = state.wait_for([&]() { return upgrade_callback_baseline + 1 == state.callback_count.load(); });
    _test_case.test(upgrade_callback_received ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "101 handoff request reaches the server exactly once");
    if (nullptr != upgrade_response) {
        upgrade_response->release();
    }
    upgrade_client.close();

    const uint32 upgrade_empty_callback_baseline = state.callback_count.load();
    http_client upgrade_empty_client;
    upgrade_empty_client.set_wto(5000);
    http_response* upgrade_empty_response = nullptr;
    const std::string upgrade_empty_url = "http://127.0.0.1:" + std::to_string(state.port.load()) + "/upgrade-empty";
    upgrade_empty_client.request(upgrade_empty_url, &upgrade_empty_response);
    const bool transport_raw_valid = read_raw_exact(upgrade_empty_client, "later", sizeof(raw_buffer));
    _test_case.test(
        nullptr != upgrade_empty_response && 101 == upgrade_empty_response->status_code() && transport_raw_valid ? errorcode_t::success : errorcode_t::invalid_parameter,
        __FUNCTION__, "raw reads continue on the transport when the handoff buffer is empty");
    const bool upgrade_empty_callback_received = state.wait_for([&]() { return upgrade_empty_callback_baseline + 1 == state.callback_count.load(); });
    _test_case.test(upgrade_empty_callback_received ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "empty-buffer handoff request reaches the server exactly once");
    if (nullptr != upgrade_empty_response) {
        upgrade_empty_response->release();
    }
    upgrade_empty_client.close();

    const uint32 upgrade_interim_callback_baseline = state.callback_count.load();
    http_client upgrade_interim_client;
    upgrade_interim_client.set_wto(5000);
    http_response* upgrade_interim_response = nullptr;
    const std::string upgrade_interim_url = "http://127.0.0.1:" + std::to_string(state.port.load()) + "/upgrade-interim";
    upgrade_interim_client.request(upgrade_interim_url, &upgrade_interim_response);
    const bool upgrade_interim_valid = nullptr != upgrade_interim_response && 101 == upgrade_interim_response->status_code() &&
                                       read_raw_exact(upgrade_interim_client, "interim-raw", sizeof(raw_buffer));
    _test_case.test(upgrade_interim_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "http_client skips 100 and 103 before handing off the 101 response tail");
    const bool upgrade_interim_callback_received = state.wait_for([&]() { return upgrade_interim_callback_baseline + 1 == state.callback_count.load(); });
    _test_case.test(upgrade_interim_callback_received ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "interim upgrade request reaches the server exactly once");
    if (nullptr != upgrade_interim_response) {
        upgrade_interim_response->release();
    }
    upgrade_interim_client.close();

    const uint32 upgrade_split_callback_baseline = state.callback_count.load();
    http_client upgrade_split_client;
    upgrade_split_client.set_wto(5000);
    http_response* upgrade_split_response = nullptr;
    const std::string upgrade_split_url = "http://127.0.0.1:" + std::to_string(state.port.load()) + "/upgrade-split";
    upgrade_split_client.request(upgrade_split_url, &upgrade_split_response);
    const bool upgrade_split_valid =
        nullptr != upgrade_split_response && 101 == upgrade_split_response->status_code() && read_raw_exact(upgrade_split_client, "split-raw", sizeof(raw_buffer));
    _test_case.test(upgrade_split_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "http_client completes a fragmented 101 header before preserving the raw tail");
    const bool upgrade_split_callback_received = state.wait_for([&]() { return upgrade_split_callback_baseline + 1 == state.callback_count.load(); });
    _test_case.test(upgrade_split_callback_received ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "fragmented upgrade request reaches the server exactly once");
    if (nullptr != upgrade_split_response) {
        upgrade_split_response->release();
    }
    upgrade_split_client.close();

    naive_tcp_server_socket connect_listener;
    socket_context_t* connect_context = nullptr;
    ret = connect_listener.open(&connect_context, AF_INET, 0);
    uint16 connect_port = 0;
    if (errorcode_t::success == ret && nullptr != connect_context) {
        sockaddr_in address = {};
#if defined _WIN32 || defined _WIN64
        int address_length = sizeof(address);
#else
        socklen_t address_length = sizeof(address);
#endif
        if (0 == getsockname(connect_context->fd, (sockaddr*)&address, &address_length)) {
            connect_port = ntohs(address.sin_port);
        }
    }
    const bool connect_listener_open = (errorcode_t::success == ret) && (0 != connect_port);
    _test_case.test(connect_listener_open ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "CONNECT handoff fixture opens a Plain TCP listener");

    const std::string client_probe = "client-probe";
    http_request connect_request;
    const std::string connect_request_wire = "CONNECT tunnel.example:443 HTTP/1.1\r\nHost: tunnel.example:443\r\n\r\n";
    const return_t connect_request_open = connect_request.open(connect_request_wire);
    _test_case.test(connect_request_open == errorcode_t::success ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "CONNECT request is composed from an authority-form request target");
    std::atomic<bool> connect_peer_completed(false);
    const std::string connect_peer_response = "HTTP/1.1 200 Connection Established\r\n\r\nCONNECT-RAW";
    const std::string connect_peer_ack = "ACK";
    test_http1_raw_peer_worker_state connect_peer_state = {&connect_listener,     connect_context, &connect_peer_completed,
                                                           connect_peer_response, client_probe,    connect_peer_ack};
    hotplace::thread connect_peer(test_http1_raw_peer_worker, &connect_peer_state);
    return_t connect_peer_start = errorcode_t::invalid_context;
    if (connect_listener_open && errorcode_t::success == connect_request_open) {
        connect_peer_start = connect_peer.start();
    }

    http_client connect_client;
    connect_client.set_wto(5000);
    if (connect_listener_open) {
        connect_client.set_url("http://127.0.0.1:" + std::to_string(connect_port) + "/");
    }
    http_response* connect_response = nullptr;
    if (connect_listener_open && errorcode_t::success == connect_request_open) {
        connect_client.request(connect_request, &connect_response);
    }
    const bool connect_response_valid = nullptr != connect_response && 200 == connect_response->status_code();
    _test_case.test(connect_response_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "http_client enters raw-stream mode after a successful CONNECT response");
    const bool connect_raw_valid = connect_response_valid && read_raw_exact(connect_client, "CONNECT-RAW", 4);
    _test_case.test(connect_raw_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "http_client reads the buffered CONNECT tunnel prefix before transport data");
    const return_t connect_write_result =
        connect_raw_valid ? connect_client.write_raw(client_probe.data(), client_probe.size()) : static_cast<return_t>(errorcode_t::invalid_context);
    _test_case.test(connect_write_result == errorcode_t::success ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "http_client writes raw bytes through the handed-off Plain TCP transport");
    const bool connect_ack_valid = (errorcode_t::success == connect_write_result) && read_raw_exact(connect_client, "ACK", 3);
    _test_case.test(connect_ack_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "http_client continues raw reads on the same CONNECT tunnel transport");
    if (false == connect_ack_valid) {
        connect_client.close();
    }
    if (nullptr == connect_response && nullptr != connect_context) {
        connect_listener.close(connect_context);
        connect_context = nullptr;
    }
    return_t connect_peer_join = errorcode_t::success;
    if (errorcode_t::success == connect_peer_start) {
        connect_peer_join = connect_peer.join();
    }
    const bool connect_peer_worker_ok = (errorcode_t::success == connect_peer_start) && (errorcode_t::success == connect_peer_join);
    _test_case.test(connect_peer_worker_ok && connect_peer_completed.load() ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "CONNECT peer receives the exact raw client payload");
    if (nullptr != connect_response) {
        connect_response->release();
    }
    connect_client.close();
    if (nullptr != connect_context) {
        connect_listener.close(connect_context);
        connect_context = nullptr;
    }

    naive_tcp_server_socket close_delimited_listener;
    socket_context_t* close_delimited_context = nullptr;
    ret = close_delimited_listener.open(&close_delimited_context, AF_INET, 0);
    uint16 close_delimited_port = 0;
    if (errorcode_t::success == ret && nullptr != close_delimited_context) {
        sockaddr_in address = {};
#if defined _WIN32 || defined _WIN64
        int address_length = sizeof(address);
#else
        socklen_t address_length = sizeof(address);
#endif
        if (0 == getsockname(close_delimited_context->fd, (sockaddr*)&address, &address_length)) {
            close_delimited_port = ntohs(address.sin_port);
        }
    }
    const bool close_delimited_listener_open = (errorcode_t::success == ret) && (0 != close_delimited_port);
    _test_case.test(close_delimited_listener_open ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "close-delimited response fixture opens a Plain TCP listener");

    std::atomic<bool> close_delimited_peer_completed(false);
    const std::string close_delimited_body(300, 'x');
    const std::string close_delimited_peer_response = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n" + close_delimited_body;
    test_http1_raw_peer_worker_state close_delimited_peer_state = {
        &close_delimited_listener, close_delimited_context, &close_delimited_peer_completed, close_delimited_peer_response, "", ""};
    hotplace::thread close_delimited_peer(test_http1_raw_peer_worker, &close_delimited_peer_state);
    return_t close_delimited_peer_start = errorcode_t::invalid_context;
    if (close_delimited_listener_open) {
        close_delimited_peer_start = close_delimited_peer.start();
    }

    http_client close_delimited_client;
    close_delimited_client.set_wto(5000);
    http_response* close_delimited_response = nullptr;
    if (close_delimited_listener_open) {
        const std::string close_delimited_url = "http://127.0.0.1:" + std::to_string(close_delimited_port) + "/close-delimited";
        close_delimited_client.request(close_delimited_url, &close_delimited_response);
    }
    return_t close_delimited_peer_join = errorcode_t::success;
    if (errorcode_t::success == close_delimited_peer_start) {
        close_delimited_peer_join = close_delimited_peer.join();
    }
    const bool close_delimited_peer_worker_ok = (errorcode_t::success == close_delimited_peer_start) && (errorcode_t::success == close_delimited_peer_join);
    const std::string expected_close_delimited_body(300, 'x');
    const bool close_delimited_response_valid =
        close_delimited_peer_worker_ok && close_delimited_peer_completed.load() && nullptr != close_delimited_response &&
        200 == close_delimited_response->status_code() &&
        expected_close_delimited_body == std::string(close_delimited_response->content(), close_delimited_response->content_size());
    _test_case.test(close_delimited_response_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "http_client collects a close-delimited response body until Plain TCP EOF");
    if (nullptr != close_delimited_response) {
        close_delimited_response->release();
    }
    close_delimited_client.close();
    if (nullptr != close_delimited_context) {
        close_delimited_listener.close(close_delimited_context);
        close_delimited_context = nullptr;
    }

    {
        const uint32 callback_baseline = state.callback_count.load();
        naive_tcp_client_socket expect_client;
        expect_client.set_wto(5000);
        return_t connect_ret = expect_client.connect("127.0.0.1", state.port.load(), 5000);
        const std::string request_head =
            "POST /expect HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Expect: 100-continue\r\n"
            "Content-Length: 8\r\n"
            "\r\n";
        bool sent_header = (errorcode_t::success == connect_ret) && test_http1_socket_send_all(expect_client, request_head);
        std::string response;
        bool received_continue = sent_header && test_http1_socket_read_until(expect_client, "HTTP/1.1 100 Continue\r\n\r\n", 1, &response);
        _test_case.test(received_continue ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "HTTP/1.1 server sends 100 Continue before waiting for a fixed-length body");
        const bool not_dispatched_before_body = (callback_baseline == state.callback_count.load());
        _test_case.test(not_dispatched_before_body ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "incomplete Expect request is not dispatched to the application");
        const bool sent_body_prefix = received_continue && test_http1_socket_send_all(expect_client, "con");
        const bool sent_body_suffix = sent_body_prefix && test_http1_socket_send_all(expect_client, "tinue");
        const bool received_final = sent_body_suffix && test_http1_socket_read_until(expect_client, "expect-ok", 1, &response);
        const bool one_continue = (1 == test_http1_count_occurrences(response, "HTTP/1.1 100 Continue"));
        const bool callback_once =
            state.wait_for([&]() { return callback_baseline + 1 == state.callback_count.load(); }) && (callback_baseline + 1 == state.callback_count.load());
        _test_case.test((received_final && one_continue && callback_once) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "fixed-length Expect request completes after one interim response and one application dispatch");
        expect_client.close();
    }

    {
        const uint32 callback_baseline = state.callback_count.load();
        naive_tcp_client_socket pipeline_client;
        pipeline_client.set_wto(5000);
        return_t connect_ret = pipeline_client.connect("127.0.0.1", state.port.load(), 5000);
        const std::string first_header =
            "POST /expect HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Expect: 100-continue\r\n"
            "Content-Length: 8\r\n"
            "\r\n";
        const std::string second_header =
            "POST /expect HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Expect: 100-continue\r\n"
            "Content-Length: 8\r\n"
            "\r\n";
        bool sent_first_header = (errorcode_t::success == connect_ret) && test_http1_socket_send_all(pipeline_client, first_header);
        std::string response;
        bool received_first_continue = sent_first_header && test_http1_socket_read_until(pipeline_client, "HTTP/1.1 100 Continue\r\n\r\n", 1, &response);
        bool sent_first_body_prefix = received_first_continue && test_http1_socket_send_all(pipeline_client, "con");
        const std::string first_body_suffix_and_second_header = "tinue" + second_header;
        bool sent_first_body = sent_first_body_prefix && test_http1_socket_send_all(pipeline_client, first_body_suffix_and_second_header);
        bool received_first_final = sent_first_body && test_http1_socket_read_until(pipeline_client, "HTTP/1.1 200 OK", 1, &response);
        bool received_second_continue = received_first_final && test_http1_socket_read_until(pipeline_client, "HTTP/1.1 100 Continue\r\n\r\n", 2, &response);
        const size_t first_final_position = response.find("HTTP/1.1 200 OK");
        const size_t second_continue_position = response.find("HTTP/1.1 100 Continue", response.find("HTTP/1.1 100 Continue") + 1);
        const bool response_ordered =
            (std::string::npos != first_final_position) && (std::string::npos != second_continue_position) && (first_final_position < second_continue_position);
        _test_case.test(received_second_continue && response_ordered ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "pipelined successor receives 100 Continue after the preceding request callback");
        const bool sent_second_body = received_second_continue && test_http1_socket_send_all(pipeline_client, "continue");
        const bool received_both_finals = sent_second_body && test_http1_socket_read_until(pipeline_client, "expect-ok", 2, &response);
        const bool two_interims = (2 == test_http1_count_occurrences(response, "HTTP/1.1 100 Continue"));
        const bool two_finals = (2 == test_http1_count_occurrences(response, "HTTP/1.1 200 OK"));
        const bool two_callbacks =
            state.wait_for([&]() { return callback_baseline + 2 == state.callback_count.load(); }) && (callback_baseline + 2 == state.callback_count.load());
        _test_case.test((received_both_finals && two_interims && two_finals && two_callbacks) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "two pipelined Expect requests each receive one interim and one final response");
        pipeline_client.close();
    }

    {
        const uint32 callback_baseline = state.callback_count.load();
        naive_tcp_client_socket chunked_client;
        chunked_client.set_wto(5000);
        return_t connect_ret = chunked_client.connect("127.0.0.1", state.port.load(), 5000);
        const std::string request_head =
            "POST /expect HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Expect: 100-continue\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n";
        bool sent_header = (errorcode_t::success == connect_ret) && test_http1_socket_send_all(chunked_client, request_head);
        std::string response;
        bool received_continue = sent_header && test_http1_socket_read_until(chunked_client, "HTTP/1.1 100 Continue\r\n\r\n", 1, &response);
        bool sent_body_prefix = received_continue && test_http1_socket_send_all(chunked_client, "8\r\ncon");
        bool sent_body_suffix = sent_body_prefix && test_http1_socket_send_all(chunked_client, "tinue\r\n0\r\n\r\n");
        bool received_final = sent_body_suffix && test_http1_socket_read_until(chunked_client, "expect-ok", 1, &response);
        bool callback_once =
            state.wait_for([&]() { return callback_baseline + 1 == state.callback_count.load(); }) && (callback_baseline + 1 == state.callback_count.load());
        _test_case.test((received_final && callback_once && 1 == test_http1_count_occurrences(response, "HTTP/1.1 100 Continue")) ? errorcode_t::success
                                                                                                                                  : errorcode_t::invalid_parameter,
                        __FUNCTION__, "chunked Expect request receives 100 before its body and dispatches once");
        chunked_client.close();
    }

    {
        const uint32 callback_baseline = state.callback_count.load();
        const uint32 route_baseline = state.route_count.load();
        naive_tcp_client_socket ambiguous_client;
        ambiguous_client.set_wto(5000);
        const return_t connect_ret = ambiguous_client.connect("127.0.0.1", state.port.load(), 5000);
        const std::string request_head =
            "POST /expect HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Content-Length: 1\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n";
        const bool sent_header = (errorcode_t::success == connect_ret) && test_http1_socket_send_all(ambiguous_client, request_head);
        std::string response;
        const bool closed_after_rejection = sent_header && test_http1_socket_read_until_close(ambiguous_client, &response);
        const bool rejected =
            closed_after_rejection && (std::string::npos != response.find("HTTP/1.1 400 Bad Request")) && (std::string::npos != response.find("Connection: close"));
        const bool not_dispatched = (callback_baseline == state.callback_count.load()) && (route_baseline == state.route_count.load());
        _test_case.test((rejected && not_dispatched) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "server rejects TE plus CL at the header boundary with 400 and closes before application dispatch");
        ambiguous_client.close();
    }

    {
        const uint32 callback_baseline = state.callback_count.load();
        state.send_prepare_calls.store(0);
        state.send_prepare_fail_at.store(0);
        state.send_prepare_limit.store(3);

        naive_tcp_client_socket partial_continue_client;
        partial_continue_client.set_wto(5000);
        return_t connect_ret = partial_continue_client.connect("127.0.0.1", state.port.load(), 5000);
        const std::string request_head =
            "POST /expect HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Expect: 100-continue\r\n"
            "Content-Length: 8\r\n"
            "\r\n";
        const bool sent_header = (errorcode_t::success == connect_ret) && test_http1_socket_send_all(partial_continue_client, request_head);
        std::string response;
        const bool received_continue = sent_header && test_http1_socket_read_until(partial_continue_client, "HTTP/1.1 100 Continue\r\n\r\n", 1, &response);
        const bool partial_preparation = state.send_prepare_calls.load() > 1;
        state.send_prepare_limit.store(0);
        const bool sent_body = received_continue && test_http1_socket_send_all(partial_continue_client, "continue");
        const bool received_final = sent_body && test_http1_socket_read_until(partial_continue_client, "expect-ok", 1, &response);
        const bool callback_once =
            state.wait_for([&]() { return callback_baseline + 1 == state.callback_count.load(); }) && callback_baseline + 1 == state.callback_count.load();
        _test_case.test((received_continue && partial_preparation && received_final && callback_once) ? errorcode_t::success : errorcode_t::invalid_parameter,
                        __FUNCTION__, "100 Continue control output resumes after partial Adapter preparation and preserves the request");
        partial_continue_client.close();
    }

    {
        const uint32 callback_baseline = state.callback_count.load();
        state.send_prepare_calls.store(0);
        state.send_prepare_fail_at.store(0);
        state.send_prepare_limit.store(4);

        naive_tcp_client_socket partial_rejection_client;
        partial_rejection_client.set_wto(5000);
        return_t connect_ret = partial_rejection_client.connect("127.0.0.1", state.port.load(), 5000);
        const std::string request_head =
            "POST /expect HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Expect: 299-test\r\n"
            "Content-Length: 8\r\n"
            "\r\n";
        const bool sent_header = (errorcode_t::success == connect_ret) && test_http1_socket_send_all(partial_rejection_client, request_head);
        std::string response;
        const bool received_header = sent_header && test_http1_socket_read_until(partial_rejection_client, "\r\n\r\n", 1, &response);
        const bool closed_after_flush = received_header && test_http1_socket_read_until_close(partial_rejection_client, &response);
        const std::string expected = "HTTP/1.1 417 Expectation Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        const bool partial_preparation = state.send_prepare_calls.load() > 1;
        const bool not_dispatched = callback_baseline == state.callback_count.load();
        _test_case.test((closed_after_flush && partial_preparation && not_dispatched && expected == response) ? errorcode_t::success : errorcode_t::invalid_parameter,
                        __FUNCTION__, "417 control output completes across partial Adapter preparation before close-after-flush without application dispatch");
        state.send_prepare_limit.store(0);
        partial_rejection_client.close();
    }

    {
        const uint32 callback_baseline = state.callback_count.load();
        state.send_prepare_calls.store(0);
        state.send_prepare_limit.store(0);
        state.send_prepare_fail_at.store(1);

        naive_tcp_client_socket failed_rejection_client;
        failed_rejection_client.set_wto(5000);
        return_t connect_ret = failed_rejection_client.connect("127.0.0.1", state.port.load(), 5000);
        const std::string request_head =
            "POST /expect HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Expect: 299-test\r\n"
            "Content-Length: 8\r\n"
            "\r\n";
        const bool sent_header = (errorcode_t::success == connect_ret) && test_http1_socket_send_all(failed_rejection_client, request_head);
        std::string response;
        const bool closed_after_send_error = sent_header && test_http1_socket_read_until_close(failed_rejection_client, &response);
        const bool no_partial_response = response.empty();
        const bool one_failed_prepare = 1 == state.send_prepare_calls.load();
        const bool not_dispatched = callback_baseline == state.callback_count.load();
        _test_case.test((closed_after_send_error && no_partial_response && one_failed_prepare && not_dispatched) ? errorcode_t::success : errorcode_t::invalid_parameter,
                        __FUNCTION__, "failed 417 control output queues Abort and retires the incomplete-request Session");
        state.send_prepare_fail_at.store(0);
        failed_rejection_client.close();
    }

    {
        const uint32 callback_baseline = state.callback_count.load();
        state.send_prepare_calls.store(0);
        state.send_prepare_limit.store(3);
        state.send_prepare_fail_at.store(2);

        naive_tcp_client_socket failed_continue_client;
        failed_continue_client.set_wto(5000);
        return_t connect_ret = failed_continue_client.connect("127.0.0.1", state.port.load(), 5000);
        const std::string request_head =
            "POST /expect HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Expect: 100-continue\r\n"
            "Content-Length: 8\r\n"
            "\r\n";
        const bool sent_header = (errorcode_t::success == connect_ret) && test_http1_socket_send_all(failed_continue_client, request_head);
        std::string response;
        const bool closed_after_partial_error = sent_header && test_http1_socket_read_until_close(failed_continue_client, &response);
        const bool partial_prefix_only = "HTT" == response;
        const bool failed_second_prepare = 2 == state.send_prepare_calls.load();
        const bool not_dispatched = callback_baseline == state.callback_count.load();
        _test_case.test(
            (closed_after_partial_error && partial_prefix_only && failed_second_prepare && not_dispatched) ? errorcode_t::success : errorcode_t::invalid_parameter,
            __FUNCTION__, "Session retires when a later IOCP/epoll control-output preparation fails after partial progress");
        state.send_prepare_limit.store(0);
        state.send_prepare_fail_at.store(0);
        failed_continue_client.close();
    }

    return_t stop_ret = errorcode_t::success;
    if (started) {
        stop_ret = server.stop();
    }
    return_t close_ret = server.close_listeners();
    _test_case.test((errorcode_t::success == stop_ret && errorcode_t::success == close_ret) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "HTTP server stops and closes its Network listener");
}
