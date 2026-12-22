/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file testcase_network_server_lifecycle.cpp
 * @desc Network Server admission, worker, Session, and completion shutdown ordering.
 *
 * These scenarios use fresh local fixtures unless a multi-step sequence is
 * itself the behavior under test. No test relies on a preceding testcase.
 */
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <hotplace/test/testcase/net/sample.hpp>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#if defined __linux__
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#elif defined _WIN32 || defined _WIN64
#include <ws2tcpip.h>
#endif

#include "../network_server_loopback.hpp"
#include "../network_session_test_support.hpp"

struct network_server_shutdown_test_state {
    std::mutex lock;
    std::condition_variable changed;
    bool accept_control_entered;
    bool release_accept_control;
    bool listener_closed;
    bool block_accepted_context_close;
    bool accepted_context_close_entered;
    bool release_accepted_context_close;
    bool block_read_callback;
    bool read_callback_entered;
    bool release_read_callback;
    network_session* read_session;
    std::atomic<socket_t> listener_fd;
    std::atomic<uint16> port;
    std::atomic<uint32> listener_close_count;
    std::atomic<uint32> accepted_context_close_count;
    std::atomic<uint32> server_socket_destroy_count;
    std::atomic<uint32> connect_callback_count;
    std::atomic<uint32> disconnect_callback_count;
    std::atomic<uint32> read_callback_count;
    std::atomic<uint32> adapter_read_count;
    std::atomic<uint32> protocol_destroy_count;
    std::vector<void*> connected_session_keys;
    std::vector<void*> disconnected_session_keys;

    network_server_shutdown_test_state()
        : accept_control_entered(false),
          release_accept_control(false),
          listener_closed(false),
          block_accepted_context_close(false),
          accepted_context_close_entered(false),
          release_accepted_context_close(false),
          block_read_callback(false),
          read_callback_entered(false),
          release_read_callback(false),
          read_session(nullptr),
          listener_fd(INVALID_SOCKET),
          port(0),
          listener_close_count(0),
          accepted_context_close_count(0),
          server_socket_destroy_count(0),
          connect_callback_count(0),
          disconnect_callback_count(0),
          read_callback_count(0),
          adapter_read_count(0),
          protocol_destroy_count(0) {}
};

class network_server_shutdown_test_socket : public naive_tcp_server_socket {
   public:
    explicit network_server_shutdown_test_socket(network_server_shutdown_test_state* state) : _state(state) {}

    ~network_server_shutdown_test_socket() override {
        if (_state) {
            _state->server_socket_destroy_count.fetch_add(1);
        }
    }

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

    return_t read(socket_context_t* handle, int mode, char* data, size_t size, size_t* received) override {
        (void)handle;
        (void)mode;
        (void)data;
        (void)size;
        (void)received;
        if (_state) {
            _state->adapter_read_count.fetch_add(1);
        }
        return errorcode_t::unexpected;
    }

    return_t close(socket_context_t* handle) override {
        if (handle && _state) {
            if (handle->fd == _state->listener_fd.load()) {
                _state->listener_close_count.fetch_add(1);
                {
                    std::lock_guard<std::mutex> guard(_state->lock);
                    _state->listener_closed = true;
                }
                _state->changed.notify_all();
            } else {
                _state->accepted_context_close_count.fetch_add(1);
                std::unique_lock<std::mutex> guard(_state->lock);
                if (_state->block_accepted_context_close && false == _state->accepted_context_close_entered) {
                    _state->accepted_context_close_entered = true;
                    _state->changed.notify_all();
                    _state->changed.wait(guard, [&]() { return _state->release_accepted_context_close; });
                }
            }
        }
        return server_socket::close(handle);
    }

    void detach_state() { _state = nullptr; }

   private:
    network_server_shutdown_test_state* _state;
};

static return_t network_server_shutdown_accept_control(socket_t client_socket, sockaddr_storage_t* client_addr, CALLBACK_CONTROL* control, void* parameter) {
    (void)client_socket;
    (void)client_addr;
    network_server_shutdown_test_state* state = static_cast<network_server_shutdown_test_state*>(parameter);
    if ((nullptr == state) || (nullptr == control)) {
        return errorcode_t::invalid_parameter;
    }

    std::unique_lock<std::mutex> guard(state->lock);
    state->accept_control_entered = true;
    *control = CONTINUE_CONTROL;
    state->changed.notify_all();
    state->changed.wait(guard, [&]() { return state->release_accept_control; });
    return errorcode_t::success;
}

static return_t network_server_shutdown_callback(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* parameter) {
    (void)data_count;
    (void)data_array;
    (void)callback_control;
    network_server_shutdown_test_state* state = static_cast<network_server_shutdown_test_state*>(parameter);
    if (nullptr != state) {
        if (multiplexer_event_type_t::mux_connect == type) {
            state->connect_callback_count.fetch_add(1);
        } else if (multiplexer_event_type_t::mux_disconnect == type) {
            state->disconnect_callback_count.fetch_add(1);
        } else if (multiplexer_event_type_t::mux_read == type) {
            uint32 callback_index = state->read_callback_count.fetch_add(1);
            if (state->block_read_callback && (0 == callback_index)) {
                network_session* session = (data_array ? static_cast<network_session*>(data_array[3]) : nullptr);
                if (session) {
                    session->addref();
                }

                std::unique_lock<std::mutex> guard(state->lock);
                state->read_session = session;
                state->read_callback_entered = true;
                state->changed.notify_all();
                state->changed.wait(guard, [&]() { return state->release_read_callback; });
            }
        }
    }
    return errorcode_t::success;
}

static socket_t network_server_shutdown_connect(uint16 port) {
    socket_t client = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (INVALID_SOCKET == client) {
        return INVALID_SOCKET;
    }

    sockaddr_in address = {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);

    if (0 != ::connect(client, (sockaddr*)&address, sizeof(address))) {
#if defined _WIN32 || defined _WIN64
        closesocket(client);
#else
        ::close(client);
#endif
        return INVALID_SOCKET;
    }
    return client;
}

static void network_server_shutdown_close_client(socket_t client) {
    if (INVALID_SOCKET != client) {
#if defined _WIN32 || defined _WIN64
        closesocket(client);
#else
        ::close(client);
#endif
    }
}

static return_t network_server_concurrent_connection_callback(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* parameter) {
    (void)data_count;
    (void)callback_control;
    network_server_shutdown_test_state* state = static_cast<network_server_shutdown_test_state*>(parameter);
    if (nullptr == state) {
        return errorcode_t::invalid_parameter;
    }

    if ((multiplexer_event_type_t::mux_connect == type) || (multiplexer_event_type_t::mux_disconnect == type)) {
        void* session_key = data_array ? data_array[0] : nullptr;
        std::lock_guard<std::mutex> guard(state->lock);
        if (multiplexer_event_type_t::mux_connect == type) {
            state->connected_session_keys.push_back(session_key);
            state->connect_callback_count.fetch_add(1);
        } else {
            state->disconnected_session_keys.push_back(session_key);
            state->disconnect_callback_count.fetch_add(1);
        }
        state->changed.notify_all();
    }
    return errorcode_t::success;
}

static return_t test_network_server_concurrent_connection_admission() {
    const uint32 concurrent_clients = 8;
    network_server_shutdown_test_state state;
    network_server server;
    network_server_shutdown_test_socket* server_socket = new network_server_shutdown_test_socket(&state);
    network_multiplexer_context_t* handle = nullptr;
    std::vector<socket_t> clients(concurrent_clients, INVALID_SOCKET);
    std::atomic<uint32> ready_clients(0);
    std::mutex start_lock;
    std::condition_variable start_changed;
    bool start_clients = false;
    std::vector<std::thread> connect_threads;
    bool valid = true;

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_server_concurrent_connection_callback, &state);
    valid = valid && (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port.load());
    if (valid) {
        ret = server.set_accept_control_handler(handle, network_server_shutdown_accept_control);
        valid = valid && (errorcode_t::success == ret);
    }
    if (valid) {
        ret = server.event_loop_run(handle, 1);
        valid = valid && (errorcode_t::success == ret);
    }

    if (valid) {
        for (uint32 i = 0; i < concurrent_clients; ++i) {
            connect_threads.emplace_back([&, i]() {
                {
                    std::unique_lock<std::mutex> guard(start_lock);
                    ready_clients.fetch_add(1);
                    start_changed.notify_all();
                    start_changed.wait(guard, [&]() { return start_clients; });
                }
                clients[i] = network_server_shutdown_connect(state.port.load());
            });
        }

        {
            std::unique_lock<std::mutex> guard(start_lock);
            bool all_ready = start_changed.wait_for(guard, std::chrono::seconds(5), [&]() { return concurrent_clients == ready_clients.load(); });
            valid = valid && all_ready;
            start_clients = true;
        }
        start_changed.notify_all();

        for (auto& worker : connect_threads) {
            worker.join();
        }
    }

    uint32 successful_clients = 0;
    for (socket_t client : clients) {
        if (INVALID_SOCKET != client) {
            ++successful_clients;
        } else {
            valid = false;
        }
    }

    if (successful_clients) {
        std::unique_lock<std::mutex> guard(state.lock);
        bool first_accept_paused = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.accept_control_entered; });
        valid = valid && first_accept_paused;
        /* All client-side connect calls must complete while the first accept callback is held. */
        valid = valid && state.connected_session_keys.empty();
        state.release_accept_control = true;
    } else {
        std::lock_guard<std::mutex> guard(state.lock);
        state.release_accept_control = true;
    }
    state.changed.notify_all();

    if (successful_clients) {
        std::unique_lock<std::mutex> guard(state.lock);
        bool all_accepted = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return successful_clients == state.connected_session_keys.size(); });
        valid = valid && all_accepted;
    }

    {
        std::lock_guard<std::mutex> guard(state.lock);
        valid = valid && (successful_clients == state.connected_session_keys.size());
        for (size_t i = 0; i < state.connected_session_keys.size(); ++i) {
            valid = valid && (nullptr != state.connected_session_keys[i]);
            for (size_t j = i + 1; j < state.connected_session_keys.size(); ++j) {
                valid = valid && (state.connected_session_keys[i] != state.connected_session_keys[j]);
            }
        }
    }

    for (socket_t client : clients) {
        network_server_shutdown_close_client(client);
    }

    if (successful_clients) {
        std::unique_lock<std::mutex> guard(state.lock);
        bool all_disconnected = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return successful_clients == state.disconnected_session_keys.size(); });
        valid = valid && all_disconnected;
    }

    if (nullptr != handle) {
        return_t close_ret = server.close(handle);
        handle = nullptr;
        valid = valid && (errorcode_t::success == close_ret);
    }

    {
        std::lock_guard<std::mutex> guard(state.lock);
        valid = valid && (successful_clients == state.connected_session_keys.size());
        valid = valid && (successful_clients == state.disconnected_session_keys.size());
        for (void* connected : state.connected_session_keys) {
            uint32 disconnect_matches = 0;
            for (void* disconnected : state.disconnected_session_keys) {
                if (connected == disconnected) {
                    ++disconnect_matches;
                }
            }
            valid = valid && (1 == disconnect_matches);
        }
    }

    valid = valid && (successful_clients == state.accepted_context_close_count.load());
    valid = valid && (1 == state.listener_close_count.load());
    server_socket->release();

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "eight simultaneous TCP connect attempts complete while the first accept callback is paused, then receive distinct Sessions and retire once");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

/*
 * Consumer/queue shutdown contract:
 *
 *   producer posts Session reference A -> consumer owns A while callback runs
 *   producer posts Session reference B -> B remains queued behind the callback
 *   close retires manager ownership and stops/joins consumers
 *   callback A returns -> consumer releases A and exits on its stop signal
 *   event_queue.clear() discards B and releases its queue reference
 *   protocol registrations are cleared only after consumers have joined
 */
static return_t test_network_server_consumer_queue_shutdown_settlement() {
    network_server_shutdown_test_state state;
    state.block_read_callback = true;
    network_server server;
    network_server_shutdown_test_socket* server_socket = new network_server_shutdown_test_socket(&state);
    network_server_shutdown_protocol* protocol = new network_server_shutdown_protocol(&state.protocol_destroy_count);
    network_multiplexer_context_t* handle = nullptr;
    socket_t client = INVALID_SOCKET;
    network_session* retained_session = nullptr;
    std::atomic<int32_t> close_result((int32_t)errorcode_t::unexpected);
    std::atomic<bool> close_completed(false);
    bool valid = true;

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_server_shutdown_callback, &state);
    valid = valid && (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port.load());

    if (valid) {
        ret = server.add_protocol(handle, protocol);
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
        client = network_server_shutdown_connect(state.port.load());
        valid = valid && (INVALID_SOCKET != client);
    }

    if (valid) {
        for (uint32 i = 0; (i < 500) && (1 != state.connect_callback_count.load()); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        valid = (1 == state.connect_callback_count.load());
    }

    if (valid) {
        valid = (1 == ::send(client, "A", 1, 0));
    }
    if (valid) {
        std::unique_lock<std::mutex> guard(state.lock);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.read_callback_entered; });
        retained_session = state.read_session;
    }
    valid = valid && (0 == state.adapter_read_count.load());

    if (valid && retained_session) {
        valid = (1 == ::send(client, "B", 1, 0));
    } else {
        valid = false;
    }

    if (valid) {
        bool queued_input = false;
        for (uint32 i = 0; i < 500; ++i) {
            if (retained_session->getwire_stream()->ready()) {
                queued_input = true;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        valid = queued_input;
    }

    std::thread closer;
    if (nullptr != handle) {
        network_multiplexer_context_t* close_handle = handle;
        closer = std::thread([&, close_handle]() {
            return_t close_ret = server.close(close_handle);
            close_result.store((int32_t)close_ret);
            close_completed.store(true);
            state.changed.notify_all();
        });
        handle = nullptr;
    }

    if (closer.joinable()) {
        for (uint32 i = 0; (i < 500) && (1 != state.disconnect_callback_count.load()); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        valid = valid && (1 == state.disconnect_callback_count.load());

        /* The callback is deliberately held; close must still be waiting for its worker. */
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        valid = valid && (false == close_completed.load());

        /*
         * Caller + server registration are the expected Protocol references
         * after the parser invocation. Network Sessions do not own or bind the
         * shared stateless Protocol; this additional reference is the probe.
         */
        int protocol_ref_probe = protocol->addref();
        int protocol_ref_release = protocol->release();
        valid = valid && (3 == protocol_ref_probe) && (2 == protocol_ref_release);

        {
            std::lock_guard<std::mutex> guard(state.lock);
            state.release_read_callback = true;
        }
        state.changed.notify_all();
        closer.join();
    } else if (nullptr != handle) {
        /* Release a blocked callback before taking the synchronous cleanup path. */
        {
            std::lock_guard<std::mutex> guard(state.lock);
            state.release_read_callback = true;
        }
        state.changed.notify_all();
        server.close(handle);
        handle = nullptr;
    }

    network_server_shutdown_close_client(client);

    valid = valid && close_completed.load() && (0 == close_result.load());
    valid = valid && (1 == state.read_callback_count.load());
    valid = valid && (1 == state.disconnect_callback_count.load());

    /*
     * The test-held Session reference is now the only remaining reference:
     * manager ownership, the in-flight callback reference, the queued entry,
     * and any platform I/O pin must all have been released.
     */
    int session_release = retained_session ? retained_session->release() : -1;
    int protocol_release = protocol->release();
    valid = valid && (0 == session_release);
    valid = valid && (0 == protocol_release) && (1 == state.protocol_destroy_count.load());
    valid = valid && (1 == state.accepted_context_close_count.load());

    server_socket->release();

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "shutdown joins active consumers, discards pending Session work, releases queue references once, and clears protocols afterward");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_server_shutdown_rejects_late_session_admission() {
    return_t ret = errorcode_t::success;
    network_server_shutdown_test_state state;
    network_server server;
    network_server_shutdown_test_socket* server_socket = new network_server_shutdown_test_socket(&state);
    network_multiplexer_context_t* handle = nullptr;
    socket_t client = INVALID_SOCKET;
    std::atomic<int32_t> close_result((int32_t)errorcode_t::unexpected);
    bool close_invoked = false;
    bool valid = true;

    ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_server_shutdown_callback, &state);
    valid = valid && (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port.load());

    if (valid) {
        ret = server.set_accept_control_handler(handle, network_server_shutdown_accept_control);
        valid = valid && (errorcode_t::success == ret);
    }

    if (valid) {
        ret = server.event_loop_run(handle, 1);
        valid = valid && (errorcode_t::success == ret);
    }

    if (valid) {
        client = network_server_shutdown_connect(state.port.load());
        valid = valid && (INVALID_SOCKET != client);
    }

    if (valid) {
        std::unique_lock<std::mutex> guard(state.lock);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.accept_control_entered; });
    }

    std::thread closer;
    if (valid) {
        close_invoked = true;
        closer = std::thread([&]() {
            return_t close_ret = server.close(handle);
            close_result.store((int32_t)close_ret);
        });

        std::unique_lock<std::mutex> guard(state.lock);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.listener_closed; });
        guard.unlock();

        if (valid) {
            return_t late_event_loop = server.event_loop_run(handle, 1);
            return_t late_consumer_loop = server.consumer_loop_run(handle, 1);
            return_t late_tls_accept_loop = server.tls_accept_loop_run(handle, 1);
            valid = valid && (errorcode_t::invalid_context == late_event_loop) && (errorcode_t::invalid_context == late_consumer_loop) &&
                    (errorcode_t::invalid_context == late_tls_accept_loop);
        }

        {
            std::lock_guard<std::mutex> release_guard(state.lock);
            state.release_accept_control = true;
        }
        state.changed.notify_all();
    }

    if (closer.joinable()) {
        closer.join();
    }

    network_server_shutdown_close_client(client);

    if (nullptr != handle && false == close_invoked) {
        {
            std::lock_guard<std::mutex> guard(state.lock);
            state.release_accept_control = true;
        }
        state.changed.notify_all();
        server.close(handle);
    }
    server_socket->release();

    valid = valid && (true == close_invoked) && (0 == close_result.load());
    valid = valid && (1 == state.accepted_context_close_count.load());
    valid = valid && (0 == state.connect_callback_count.load());

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "shutdown admission boundary rejects a connection accepted before Session registration");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_server_shutdown_retires_managed_stream_sessions() {
    network_server_shutdown_test_state state;
    network_server server;
    network_server_shutdown_test_socket* server_socket = new network_server_shutdown_test_socket(&state);
    network_multiplexer_context_t* handle = nullptr;
    socket_t client = INVALID_SOCKET;
    bool valid = true;

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_server_shutdown_callback, &state);
    valid = valid && (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port.load());

    if (valid) {
        ret = server.event_loop_run(handle, 1);
        valid = valid && (errorcode_t::success == ret);
    }
    if (valid) {
        client = network_server_shutdown_connect(state.port.load());
        valid = valid && (INVALID_SOCKET != client);
    }
    if (valid) {
        for (uint32 i = 0; (i < 500) && (0 == state.connect_callback_count.load()); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        valid = (1 == state.connect_callback_count.load());
    }

    if (nullptr != handle) {
        return_t close_ret = server.close(handle);
        handle = nullptr;
        valid = valid && (errorcode_t::success == close_ret);
    }

    network_server_shutdown_close_client(client);
#if defined __linux__
    /* epoll has no outstanding overlapped receive; context close is immediate. */
    valid = valid && (1 == state.accepted_context_close_count.load());
#endif
    valid = valid && (1 == state.disconnect_callback_count.load());

    /*
     * On IOCP the adapter context may remain pinned until its cancellation
     * completion is consumed. TG-01-05-04 owns the full completion-drain gate;
     * detach this stack-backed observer before any deferred adapter cleanup.
     */
    server_socket->detach_state();
    server_socket->release();

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "shutdown retires each managed stream Session and dispatches one disconnect callback");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

/*
 * TLS-accept shutdown ownership:
 *
 *   accept -> pending accept_queue
 *                 |
 *          worker dequeues + registers active socket (one lock)
 *                 |
 *             tls_accept()
 *                 |
 *   close() -> close queued sockets through tls_accept_fails()
 *          -> shutdown active socket (interrupt only; do not close)
 *                 |
 *          tls_accept() returns
 *                 |
 *          worker unregisters active socket
 *                 |
 *          tls_accept_fails() closes the active raw socket
 *                 |
 *          tls_stop_accept() -> worker join -> context teardown
 *
 * A successful tls_accept() instead transfers its socket context to
 * session_accepted(), which either registers the Session or closes the
 * context when shutdown has already crossed the admission boundary.
 */
struct network_server_tls_shutdown_test_state {
    std::mutex lock;
    std::condition_variable changed;
    std::atomic<socket_t> listener_fd;
    std::atomic<uint16> port;
    std::atomic<uint32> accepted_count;
    std::atomic<uint32> tryconnect_count;
    std::atomic<uint32> tls_accept_count;
    std::atomic<uint32> tls_accept_fail_count;
    std::atomic<uint32> tls_stop_count;
    std::atomic<uint32> adapter_context_close_count;
    std::atomic<int> handshake_recv_result;
    bool tls_accept_entered;

    network_server_tls_shutdown_test_state()
        : listener_fd(INVALID_SOCKET),
          port(0),
          accepted_count(0),
          tryconnect_count(0),
          tls_accept_count(0),
          tls_accept_fail_count(0),
          tls_stop_count(0),
          adapter_context_close_count(0),
          handshake_recv_result(-2),
          tls_accept_entered(false) {}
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
            std::lock_guard<std::mutex> guard(_state->lock);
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

    return_t tls_accept_fails(socket_t socket) override {
        _state->tls_accept_fail_count.fetch_add(1);
        return close_socket(socket, true, 0);
    }

    return_t tls_stop_accept() override {
        _state->tls_stop_count.fetch_add(1);
        return errorcode_t::success;
    }

    bool support_tls() const override { return true; }

   private:
    network_server_tls_shutdown_test_state* _state;
};

static return_t network_server_tls_shutdown_callback(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* parameter) {
    (void)data_count;
    (void)data_array;
    (void)callback_control;
    network_server_tls_shutdown_test_state* state = static_cast<network_server_tls_shutdown_test_state*>(parameter);
    if ((nullptr != state) && (multiplexer_event_type_t::mux_tryconnect == type)) {
        state->tryconnect_count.fetch_add(1);
        state->changed.notify_all();
    }
    return errorcode_t::success;
}

#if defined _WIN32 || defined _WIN64
/*
 * IOCP completion drain:
 *
 *   close admission + retire every managed Session
 *                 |
 *        close accepted sockets
 *                 |
 *       cancellation completions
 *                 |
 *      IOCP producer dispatchers
 *                 |
 *    complete_io_operation() + close
 *                 |
 *       pending operation count = 0
 *                 |
 *       stop/join producer workers
 *
 * Multiple accepted Sessions ensure that stopping the sole IOCP dispatcher
 * after the first cancellation would leave later completion references alive.
 */
static return_t test_network_server_iocp_completion_drain() {
    network_server_shutdown_test_state state;
    state.block_accepted_context_close = true;
    network_server server;
    network_server_shutdown_test_socket* server_socket = new network_server_shutdown_test_socket(&state);
    network_multiplexer_context_t* handle = nullptr;
    const uint32 connection_count = 3;
    socket_t clients[connection_count] = {INVALID_SOCKET, INVALID_SOCKET, INVALID_SOCKET};
    std::atomic<int32_t> close_result((int32_t)errorcode_t::unexpected);
    std::atomic<bool> close_completed(false);
    bool valid = true;

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_server_shutdown_callback, &state);
    valid = valid && (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port.load());

    if (valid) {
        ret = server.event_loop_run(handle, 1);
        valid = valid && (errorcode_t::success == ret);
    }

    for (uint32 i = 0; valid && (i < connection_count); ++i) {
        clients[i] = network_server_shutdown_connect(state.port.load());
        valid = valid && (INVALID_SOCKET != clients[i]);
    }

    if (valid) {
        for (uint32 i = 0; (i < 500) && (connection_count != state.connect_callback_count.load()); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        valid = (connection_count == state.connect_callback_count.load());
    }

    std::thread closer;
    if (nullptr != handle) {
        closer = std::thread([&]() {
            return_t close_ret = server.close(handle);
            close_result.store((int32_t)close_ret);
            close_completed.store(true);
            state.changed.notify_all();
        });

        bool completion_entered = false;
        {
            std::unique_lock<std::mutex> guard(state.lock);
            completion_entered = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() {
                return state.accepted_context_close_entered || close_completed.load();
            }) && state.accepted_context_close_entered;
        }
        valid = valid && completion_entered;

        /*
         * Keep the first completion callback blocked until shutdown has
         * dispatched disconnect for every Session and reached the drain/stop
         * boundary. With one IOCP worker, an early stop would then strand the
         * remaining cancellation packets behind this first callback.
         */
        for (uint32 i = 0; (i < 500) && (connection_count != state.disconnect_callback_count.load()); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        valid = valid && (connection_count == state.disconnect_callback_count.load());
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        bool close_waited_for_completion = completion_entered && (false == close_completed.load());

        {
            std::lock_guard<std::mutex> guard(state.lock);
            state.release_accepted_context_close = true;
        }
        state.changed.notify_all();

        if (false == close_waited_for_completion) {
            valid = false;
        }
    }

    if (closer.joinable()) {
        closer.join();
    }

    handle = nullptr;
    for (uint32 i = 0; i < connection_count; ++i) {
        network_server_shutdown_close_client(clients[i]);
    }

    valid = valid && close_completed.load() && (0 == close_result.load());
    valid = valid && (connection_count == state.accepted_context_close_count.load());
    valid = valid && (connection_count == state.disconnect_callback_count.load());

    /* Protect the stack-backed observer even if a failing regression leaves deferred cleanup. */
    server_socket->detach_state();
    server_socket->release();

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "shutdown consumes every IOCP cancellation completion before stopping the producer and releasing adapter contexts");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}
#endif

static return_t test_network_server_tls_accept_shutdown_quiescence() {
    return_t ret = errorcode_t::success;
    network_server_tls_shutdown_test_state state;
    network_server server;
    network_server_tls_shutdown_test_socket* server_socket = new network_server_tls_shutdown_test_socket(&state);
    network_multiplexer_context_t* handle = nullptr;
    socket_t first_client = INVALID_SOCKET;
    socket_t queued_client = INVALID_SOCKET;
    std::atomic<int32_t> close_result((int32_t)errorcode_t::unexpected);
    std::atomic<bool> close_completed(false);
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
        std::unique_lock<std::mutex> guard(state.lock);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.tls_accept_entered; });
    }

    if (valid) {
        queued_client = network_server_shutdown_connect(state.port.load());
        valid = valid && (INVALID_SOCKET != queued_client);
    }

    if (valid) {
        for (uint32 i = 0; (i < 500) && (2 != state.tryconnect_count.load()); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        valid = (2 == state.tryconnect_count.load()) && (2 == state.accepted_count.load());
    }

    std::thread closer;
    if (nullptr != handle) {
        closer = std::thread([&]() {
            return_t close_ret = server.close(handle);
            close_result.store((int32_t)close_ret);
            close_completed.store(true);
            state.changed.notify_all();
        });

        for (uint32 i = 0; (i < 500) && (false == close_completed.load()); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }

        if (false == close_completed.load()) {
            /* Bound the regression even if shutdown fails to interrupt the adapter. */
            if (INVALID_SOCKET != first_client) {
#if defined _WIN32 || defined _WIN64
                ::shutdown(first_client, SD_SEND);
#else
                ::shutdown(first_client, SHUT_WR);
#endif
            }
            valid = false;
        }
    }

    if (closer.joinable()) {
        closer.join();
    }

    char received = 0;
    auto first_peer_result = (INVALID_SOCKET != first_client) ? ::recv(first_client, &received, sizeof(received), 0) : -1;
    auto queued_peer_result = (INVALID_SOCKET != queued_client) ? ::recv(queued_client, &received, sizeof(received), 0) : -1;
    bool peers_closed = (0 >= first_peer_result) && (0 >= queued_peer_result);

    network_server_shutdown_close_client(first_client);
    network_server_shutdown_close_client(queued_client);
    server_socket->release();

    valid = valid && close_completed.load() && (0 == close_result.load());
    valid = valid && (2 == state.accepted_count.load()) && (2 == state.tryconnect_count.load());
    valid = valid && (1 == state.tls_accept_count.load()) && (2 == state.tls_accept_fail_count.load());
    valid = valid && (1 == state.tls_stop_count.load()) && (0 == state.adapter_context_close_count.load());
    valid = valid && (0 >= state.handshake_recv_result.load()) && peers_closed;

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "shutdown interrupts one in-flight TLS accept, closes the queued socket, and joins the TLS worker before context teardown");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

/*
 * Final context teardown:
 *
 *   open() owns listener + multiplexer + server_socket reference
 *     -> worker groups may be started and individually stopped
 *     -> close() releases listener and joins any remaining workers
 *     -> protocol registrations and multiplexer context are cleared
 *     -> context destruction releases its member-owned resources
 *     -> caller releases its independent server_socket/protocol references
 *
 * The listener and adapter are observed separately: close() must close the
 * listener once, release only the server's server_socket reference, and leave
 * the caller's reference valid until the caller releases it.
 */
static return_t test_multiplexer_controller_pending_break() {
    multiplexer_controller controller;
    multiplexer_controller_context_t* context = nullptr;
    arch_t token = 0;
    bool valid = (errorcode_t::success == controller.open(&context)) && (nullptr != context);
    bool registered = false;

    if (valid) {
        return_t request = controller.event_loop_break_concurrent(context, 1);
        valid = valid && (errorcode_t::success == request);
    }
    if (valid) {
        return_t create = controller.event_loop_new(context, &token);
        registered = (errorcode_t::success == create);
        valid = valid && registered;
    }
    if (registered) {
        valid = valid && controller.event_loop_test_broken(context, token);
        return_t repeated = controller.event_loop_break_concurrent(context, 1);
        valid = valid && (errorcode_t::success == repeated);
        controller.event_loop_close(context, token);

        arch_t next_token = 0;
        return_t next_create = controller.event_loop_new(context, &next_token);
        valid = valid && (errorcode_t::success == next_create);
        if (errorcode_t::success == next_create) {
            valid = valid && (false == controller.event_loop_test_broken(context, next_token));
            controller.event_loop_close(context, next_token);
        }
    }

    /*
     * Keep one already-broken registration alive beside another active
     * registration. Repeating a one-loop stop must be absorbed by the broken
     * registration rather than stopping the unrelated active event loop.
     */
    arch_t active_token = 0;
    bool active_registered = false;
    if (valid) {
        return_t create = controller.event_loop_new(context, &active_token);
        active_registered = (errorcode_t::success == create);
        valid = valid && active_registered;
    }

    std::atomic<bool> worker_ready(false);
    std::atomic<bool> release_worker(false);
    std::atomic<arch_t> worker_token(0);
    std::atomic<int32_t> worker_create_result((int32_t)errorcode_t::unexpected);
    std::thread worker;

    if (valid) {
        worker = std::thread([&]() {
            arch_t local_token = 0;
            return_t create = controller.event_loop_new(context, &local_token);
            worker_token.store(local_token);
            worker_create_result.store((int32_t)create);
            worker_ready.store(true);
            while (false == release_worker.load()) {
                std::this_thread::yield();
            }
            if (errorcode_t::success == create) {
                controller.event_loop_close(context, local_token);
            }
        });

        for (uint32 i = 0; (i < 500) && (false == worker_ready.load()); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        valid = valid && worker_ready.load();
        valid = valid && (errorcode_t::success == (return_t)worker_create_result.load());
    }

    if (valid) {
        return_t break_active = controller.event_loop_break(context, &active_token);
        valid = valid && (errorcode_t::success == break_active);
        return_t repeated = controller.event_loop_break_concurrent(context, 1);
        valid = valid && (errorcode_t::success == repeated);
        valid = valid && controller.event_loop_test_broken(context, active_token);
        valid = valid && (false == controller.event_loop_test_broken(context, worker_token.load()));
    }

    release_worker.store(true);
    if (worker.joinable()) {
        worker.join();
    }
    if (active_registered) {
        controller.event_loop_close(context, active_token);
    }

    if (nullptr != context) {
        controller.close(context);
    }

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "pending breaks stop a late worker, repeated breaks do not stop another active loop, and later loops remain unbroken");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_server_final_resource_teardown() {
    network_server_shutdown_test_state state;
    network_server server;
    network_server_shutdown_test_socket* server_socket = new network_server_shutdown_test_socket(&state);
    network_server_shutdown_protocol* protocol = new network_server_shutdown_protocol(&state.protocol_destroy_count);
    network_multiplexer_context_t* handle = nullptr;
    bool valid = true;

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_server_shutdown_callback, &state);
    valid = valid && (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port.load());

    if (valid) {
        ret = server.add_protocol(handle, protocol);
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

    /*
     * Exercise a partially stopped context: the caller has already joined
     * both worker groups before close() performs final resource teardown.
     */
    if (valid) {
        ret = server.event_loop_break(handle, 1);
        valid = valid && (errorcode_t::success == ret);
    }
    if (valid) {
        ret = server.consumer_loop_break(handle, 1);
        valid = valid && (errorcode_t::success == ret);
    }

    if (nullptr != handle) {
        return_t close_ret = server.close(handle);
        handle = nullptr;
        valid = valid && (errorcode_t::success == close_ret);
    }

    /* close() has released its references, but caller references still live. */
    valid = valid && (1 == state.listener_close_count.load());
    valid = valid && (0 == state.accepted_context_close_count.load());
    valid = valid && (0 == state.protocol_destroy_count.load());
    valid = valid && (0 == state.server_socket_destroy_count.load());

    int protocol_release = protocol->release();
    int socket_release = server_socket->release();
    valid = valid && (0 == protocol_release) && (0 == socket_release);
    valid = valid && (1 == state.protocol_destroy_count.load());
    valid = valid && (1 == state.server_socket_destroy_count.load());
    valid = valid && (1 == state.listener_close_count.load());

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "final teardown closes the listener once, joins partially stopped workers, and releases context-owned references before caller references");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

void testcase_network_server_lifecycle() {
    _test_case.begin("network server lifecycle");
    hotplace::net::testcase_network_server_loopback_plain();
    test_network_server_shutdown_rejects_late_session_admission();
    test_network_server_concurrent_connection_admission();
    test_network_server_shutdown_retires_managed_stream_sessions();
    test_network_server_consumer_queue_shutdown_settlement();
    test_multiplexer_controller_pending_break();
    test_network_server_final_resource_teardown();
#if defined _WIN32 || defined _WIN64
    test_network_server_iocp_completion_drain();
#endif
    test_network_server_tls_accept_shutdown_quiescence();
}
