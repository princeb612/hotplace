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
#include <memory>
#include <mutex>
#include <string>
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

#include "../network_server_lifecycle_test_support.hpp"

#if defined _WIN32 || defined _WIN64
namespace hotplace {
namespace net {
class network_session_receive_lease_test_access {
   public:
    static bool has_receive_lease(network_session* session_object) {
        if (nullptr == session_object) {
            return false;
        }
        return session_object->_receive_operation_lease.valid();
    }
};
}  // namespace net
}  // namespace hotplace
#endif
#if defined _WIN32 || defined _WIN64
static return_t network_server_shutdown_callback(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* parameter);

struct network_server_accept_control_drain_state {
    critical_section lock;
    std::condition_variable_any changed;
    bool callback_entered;
    bool release_callback;
    std::atomic<socket_t> listener_fd;
    std::atomic<uint16> port;
    std::atomic<uint32> listener_close_count;
    std::atomic<uint32> destroyed;
    std::atomic<bool> close_completed;
    std::atomic<int32_t> close_result;
    network_server* server;
    network_multiplexer_context_t* handle;

    network_server_accept_control_drain_state()
        : callback_entered(false),
          release_callback(false),
          listener_fd(INVALID_SOCKET),
          port(0),
          listener_close_count(0),
          destroyed(0),
          close_completed(false),
          close_result((int32_t)errorcode_t::unexpected),
          server(nullptr),
          handle(nullptr) {}
};

class network_server_accept_control_drain_test_socket : public naive_tcp_server_socket {
   public:
    explicit network_server_accept_control_drain_test_socket(network_server_accept_control_drain_state* state) : _state(state) {}
    ~network_server_accept_control_drain_test_socket() override {
        if (_state) {
            _state->destroyed.fetch_add(1);
        }
    }

    void detach_state() { _state = nullptr; }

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
        const bool listener = handle && (handle->fd == _state->listener_fd.load());
        return_t ret = naive_tcp_server_socket::close(handle);
        if (listener) {
            _state->listener_close_count.fetch_add(1);
            _state->changed.notify_all();
        }
        return ret;
    }

   private:
    network_server_accept_control_drain_state* _state;
};

static return_t network_server_accept_control_drain_server_callback(uint32 type, uint32 data_count, void* data_array[],
                                                                         CALLBACK_CONTROL* callback_control, void* parameter) {
    (void)type;
    (void)data_count;
    (void)data_array;
    (void)callback_control;
    (void)parameter;
    return errorcode_t::success;
}

static return_t network_server_accept_control_drain_callback(socket_t client_socket, sockaddr_storage_t* client_addr,
                                                             CALLBACK_CONTROL* control, void* parameter) {
    (void)client_socket;
    (void)client_addr;
    network_server_accept_control_drain_state* state = static_cast<network_server_accept_control_drain_state*>(parameter);
    if ((nullptr == state) || (nullptr == control)) {
        return errorcode_t::invalid_parameter;
    }

    *control = CONTINUE_CONTROL;
    critical_section_guard lock(state->lock, false);
    std::unique_lock<critical_section_guard> guard(lock);
    state->callback_entered = true;
    state->changed.notify_all();
    state->changed.wait(guard, [&]() { return state->release_callback; });
    return errorcode_t::success;
}

static return_t network_server_accept_control_drain_close_thread(void* parameter) {
    network_server_accept_control_drain_state* state = static_cast<network_server_accept_control_drain_state*>(parameter);
    if ((nullptr == state) || (nullptr == state->server) || (nullptr == state->handle)) {
        return errorcode_t::invalid_parameter;
    }

    return_t ret = state->server->close(state->handle);
    state->close_result.store((int32_t)ret);
    state->close_completed.store(true);
    state->changed.notify_all();
    return ret;
}

static return_t test_network_server_close_waits_for_accept_control_callback() {
    network_server_accept_control_drain_state state;
    network_server_accept_control_drain_test_socket* server_socket = new network_server_accept_control_drain_test_socket(&state);
    network_server server;
    network_multiplexer_context_t* handle = nullptr;
    socket_t client = INVALID_SOCKET;
    bool valid = true;

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_server_accept_control_drain_server_callback, &state);
    valid = valid && (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port.load());
    if (valid) {
        ret = server.set_accept_control_handler(handle, network_server_accept_control_drain_callback);
        valid = valid && (errorcode_t::success == ret);
    }
    if (valid) {
        client = network_server_shutdown_connect(state.port.load());
        valid = (INVALID_SOCKET != client);
    }
    if (valid) {
        critical_section_guard lock(state.lock, false);
        std::unique_lock<critical_section_guard> guard(lock);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.callback_entered; });
    }

    hotplace::thread closer(network_server_accept_control_drain_close_thread, &state);
    bool closer_started = false;
    if (valid) {
        state.server = &server;
        state.handle = handle;
        ret = closer.start();
        closer_started = (errorcode_t::success == ret);
        valid = valid && closer_started;
        if (closer_started) {
            critical_section_guard lock(state.lock, false);
            std::unique_lock<critical_section_guard> guard(lock);
            valid = valid && state.changed.wait_for(guard, std::chrono::seconds(5), [&]() {
                return 0 != state.listener_close_count.load();
            });
            valid = valid && (1 == state.listener_close_count.load()) && (false == state.close_completed.load());
        }
    }

    {
        critical_section_guard guard(state.lock);
        state.release_callback = true;
    }
    state.changed.notify_all();

    if (closer_started) {
        return_t join_ret = closer.join();
        valid = valid && (errorcode_t::success == join_ret);
        ret = (return_t)state.close_result.load();
        if (errorcode_t::success == ret) {
            handle = nullptr;
        }
    } else {
        /*
         * If the callback-entry gate was not reached, close the loopback client
         * before retrying Server close. This lets any accidentally admitted
         * Session finish its pending Receive instead of trapping cleanup in
         * the IOCP completion drain.
         */
        network_server_shutdown_close_client(client);
        client = INVALID_SOCKET;
    }

    if (nullptr != handle) {
        ret = server.close(handle);
        if (errorcode_t::success == ret) {
            handle = nullptr;
        }
        valid = valid && (errorcode_t::success == ret);
    }

    network_server_shutdown_close_client(client);
    if (nullptr != handle) {
        server_socket->detach_state();
    }
    int release_result = server_socket->release();
    valid = valid && ((nullptr == handle) ? (0 == release_result) : (0 < release_result));
    valid = valid && ((nullptr == handle) ? (1 == state.destroyed.load()) : (0 == state.destroyed.load()));
    valid = valid && (1 == state.listener_close_count.load()) && state.close_completed.load() &&
            (errorcode_t::success == (return_t)state.close_result.load());

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "Network Server close joins the Windows Accept Worker only after its in-flight Accept Control callback returns");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

struct network_server_accept_worker_drain_state {
    critical_section lock;
    std::condition_variable_any changed;
    bool accept_entered;
    bool release_accept;
    std::atomic<uint32> listener_close_count;
    std::atomic<uint32> destroyed;
    std::atomic<bool> close_completed;
    std::atomic<int32_t> close_result;
    network_server* server;
    network_multiplexer_context_t* handle;

    network_server_accept_worker_drain_state()
        : accept_entered(false),
          release_accept(false),
          listener_close_count(0),
          destroyed(0),
          close_completed(false),
          close_result((int32_t)errorcode_t::unexpected),
          server(nullptr),
          handle(nullptr) {}
};

class network_server_accept_worker_drain_test_socket : public naive_tcp_server_socket {
   public:
    explicit network_server_accept_worker_drain_test_socket(network_server_accept_worker_drain_state* state) : _state(state) {}
    ~network_server_accept_worker_drain_test_socket() override {
        if (_state) {
            _state->destroyed.fetch_add(1);
        }
    }

    void detach_state() { _state = nullptr; }

    return_t accept(socket_t* client_socket, socket_t listen_socket, struct sockaddr* addr, socklen_t* addrlen) override {
        (void)client_socket;
        (void)listen_socket;
        (void)addr;
        (void)addrlen;
        critical_section_guard lock(_state->lock, false);
        std::unique_lock<critical_section_guard> guard(lock);
        _state->accept_entered = true;
        _state->changed.notify_all();
        _state->changed.wait(guard, [&]() { return _state->release_accept; });
        return errorcode_t::closed;
    }

    return_t close(socket_context_t* handle) override {
        return_t ret = server_socket::close(handle);
        if (handle) {
            _state->listener_close_count.fetch_add(1);
            _state->changed.notify_all();
        }
        return ret;
    }

   private:
    network_server_accept_worker_drain_state* _state;
};

static return_t network_server_accept_worker_close_thread(void* parameter) {
    network_server_accept_worker_drain_state* state = static_cast<network_server_accept_worker_drain_state*>(parameter);
    if ((nullptr == state) || (nullptr == state->server) || (nullptr == state->handle)) {
        return errorcode_t::invalid_parameter;
    }

    return_t ret = state->server->close(state->handle);
    state->close_result.store((int32_t)ret);
    state->close_completed.store(true);
    state->changed.notify_all();
    return ret;
}

static return_t test_network_server_close_waits_for_windows_accept_worker() {
    network_server_accept_worker_drain_state state;
    network_server_accept_worker_drain_test_socket* server_socket = new network_server_accept_worker_drain_test_socket(&state);
    network_server server;
    network_multiplexer_context_t* handle = nullptr;
    bool valid = true;

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_server_shutdown_callback, nullptr);
    valid = valid && (errorcode_t::success == ret) && (nullptr != handle);
    if (valid) {
        critical_section_guard lock(state.lock, false);
        std::unique_lock<critical_section_guard> guard(lock);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.accept_entered; });
    }

    hotplace::thread closer(network_server_accept_worker_close_thread, &state);
    bool closer_started = false;
    if (valid) {
        state.server = &server;
        state.handle = handle;
        ret = closer.start();
        closer_started = (errorcode_t::success == ret);
        valid = valid && closer_started;
        if (errorcode_t::success == ret) {
            critical_section_guard lock(state.lock, false);
            std::unique_lock<critical_section_guard> guard(lock);
            valid = valid && state.changed.wait_for(guard, std::chrono::seconds(5), [&]() {
                return 0 != state.listener_close_count.load();
            });
            valid = valid && (1 == state.listener_close_count.load()) && (false == state.close_completed.load());
        }
    }

    {
        critical_section_guard guard(state.lock);
        state.release_accept = true;
    }
    state.changed.notify_all();

    if (closer_started) {
        return_t join_ret = closer.join();
        valid = valid && (errorcode_t::success == join_ret);
        ret = (return_t)state.close_result.load();
        if (errorcode_t::success == ret) {
            handle = nullptr;
        }
    }

    if (nullptr != handle) {
        ret = server.close(handle);
        if (errorcode_t::success == ret) {
            handle = nullptr;
        }
        valid = valid && (errorcode_t::success == ret);
    }

    valid = valid && (nullptr == handle) && state.close_completed.load() &&
            (errorcode_t::success == (return_t)state.close_result.load()) &&
            (1 == state.listener_close_count.load());

    if (nullptr != handle) {
        server_socket->detach_state();
    }
    int release_result = server_socket->release();
    valid = valid && ((nullptr == handle) ? (0 == release_result) : (0 < release_result));
    valid = valid && ((nullptr == handle) ? (1 == state.destroyed.load()) : (0 == state.destroyed.load()));

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "Windows listener closure precedes Accept Worker join; close remains pending until the blocked accept callback exits");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

#endif

/*
 * Scenario: mux_connect is held inside the application callback while a separate
 * caller attempts Session retirement.
 * Action: the Hotplace closer signals entry, calls retire_session, and waits for
 * the callback gate to be released.
 * Expected: retirement does not complete before the callback returns, and the
 * disconnect / accepted-context retirement notifications occur exactly once.
 */
struct network_server_retirement_test_state {
    network_server_shutdown_test_server* server;
    network_multiplexer_context_t* handle;
    socket_t accepted_socket;
    semaphore started;
    semaphore completed;
    std::atomic<int32_t> result;

    network_server_retirement_test_state(network_server_shutdown_test_server* server_object, network_multiplexer_context_t* context_handle, socket_t socket)
        : server(server_object), handle(context_handle), accepted_socket(socket), result((int32_t)errorcode_t::unexpected) {}
};

static return_t network_server_retirement_test_thread(void* parameter) {
    network_server_retirement_test_state* state = static_cast<network_server_retirement_test_state*>(parameter);
    if ((nullptr == state) || (nullptr == state->server) || (nullptr == state->handle) || (INVALID_SOCKET == state->accepted_socket)) {
        return errorcode_t::invalid_parameter;
    }

    state->started.signal();
    return_t ret = state->server->retire_session(state->handle, (handle_t)state->accepted_socket);
    state->result.store((int32_t)ret);
    state->completed.signal();
    return ret;
}

static return_t test_network_server_retirement_waits_for_connect_callback() {
    network_server_shutdown_test_state state;
    state.block_connect_callback = true;
    network_server_shutdown_test_server server;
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

    socket_t accepted_socket = INVALID_SOCKET;
    if (valid) {
        critical_section_guard critical_guard_0(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_0);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.connect_callback_entered; });
        accepted_socket = state.connect_event_socket;
        valid = valid && (INVALID_SOCKET != accepted_socket);
    }

    bool closer_started = false;
    network_server_retirement_test_state close_state(&server, handle, accepted_socket);
    hotplace::thread closer(network_server_retirement_test_thread, &close_state);
    if (valid) {
        ret = closer.start();
        closer_started = (errorcode_t::success == ret);
        valid = valid && closer_started;
        if (closer_started) {
            valid = valid && (errorcode_t::success == close_state.started.wait(5000));
            return_t early_completion = close_state.completed.wait(100);
            valid = valid && (errorcode_t::timeout == early_completion);
        }
    }

    {
        critical_section_guard guard(state.lock);
        state.release_connect_callback = true;
    }
    state.changed.notify_all();

    if (closer_started) {
        return_t completed = close_state.completed.wait(5000);
        return_t join_ret = closer.join();
        return_t thread_result = errorcode_t::unexpected;
        valid = valid && (errorcode_t::success == completed) && (errorcode_t::success == join_ret) &&
                closer.get_result(&thread_result) && (errorcode_t::success == thread_result);
    }

    if (nullptr != handle) {
        return_t close_ret = server.close(handle);
        handle = nullptr;
        valid = valid && (errorcode_t::success == close_ret);
    }
    network_server_shutdown_close_client(client);
    server_socket->release();

    valid = valid && closer_started && (0 == close_state.result.load());
    valid = valid && (1 == state.connect_callback_count.load()) && (1 == state.disconnect_callback_count.load());
    valid = valid && (1 == state.accepted_context_close_count.load()) && (1 == state.listener_close_count.load());

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "Session retirement waits for mux_connect callback completion and preserves exactly-once disconnect delivery");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

/*
 * Scenario: the first accepted connection is paused inside the old accept-control
 * callback while the application replaces the registered handler.
 * Action: a separate Hotplace thread installs the replacement before the old
 * callback is released; a second connection then exercises the new handler.
 * Expected: replacement completes without corrupting the in-flight callback,
 * and only the second connection invokes the replacement handler.
 */
struct network_server_accept_handler_replacement_state {
    network_server* server;
    network_multiplexer_context_t* handle;
    semaphore completed;
    std::atomic<int32_t> result;

    network_server_accept_handler_replacement_state(network_server* server_object, network_multiplexer_context_t* context_handle)
        : server(server_object), handle(context_handle), result((int32_t)errorcode_t::unexpected) {}
};

static return_t network_server_accept_handler_replacement_thread(void* parameter) {
    network_server_accept_handler_replacement_state* state = static_cast<network_server_accept_handler_replacement_state*>(parameter);
    if ((nullptr == state) || (nullptr == state->server) || (nullptr == state->handle)) {
        return errorcode_t::invalid_parameter;
    }
    return_t ret = state->server->set_accept_control_handler(state->handle, network_server_replacement_accept_control);
    state->result.store((int32_t)ret);
    state->completed.signal();
    return ret;
}

static return_t test_network_server_accept_control_handler_replacement() {
    network_server_shutdown_test_state state;
    network_server server;
    network_server_shutdown_test_socket* server_socket = new network_server_shutdown_test_socket(&state);
    network_multiplexer_context_t* handle = nullptr;
    socket_t first_client = INVALID_SOCKET;
    socket_t second_client = INVALID_SOCKET;
    bool valid = true;

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_server_shutdown_callback, &state);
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
        first_client = network_server_shutdown_connect(state.port.load());
        valid = valid && (INVALID_SOCKET != first_client);
    }
    if (valid) {
        critical_section_guard critical_guard_2(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_2);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.accept_control_entered; });
    }

    /* Replace the handler while the first accepted connection is inside the old callback. */
    bool replacer_started = false;
    bool replacement_finished = false;
    network_server_accept_handler_replacement_state replacement_state(&server, handle);
    hotplace::thread replacer(network_server_accept_handler_replacement_thread, &replacement_state);
    if (valid) {
        ret = replacer.start();
        replacer_started = (errorcode_t::success == ret);
        valid = valid && replacer_started;
        if (replacer_started) {
            replacement_finished = (errorcode_t::success == replacement_state.completed.wait(5000));
            valid = valid && replacement_finished;
        }
    }
    {
        critical_section_guard guard(state.lock);
        state.release_accept_control = true;
    }
    state.changed.notify_all();
    if (replacer_started) {
        return_t join_ret = replacer.join();
        return_t thread_result = errorcode_t::unexpected;
        valid = valid && (errorcode_t::success == join_ret) && replacer.get_result(&thread_result) &&
                (errorcode_t::success == thread_result);
    }
    valid = valid && replacer_started && (errorcode_t::success == (return_t)replacement_state.result.load());

    if (valid) {
        critical_section_guard critical_guard_0(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_0);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return 1 == state.connect_callback_count.load(); });
    }
    if (valid) {
        second_client = network_server_shutdown_connect(state.port.load());
        valid = (INVALID_SOCKET != second_client);
    }
    if (valid) {
        critical_section_guard critical_guard_1(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_1);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() {
            return (1 == state.replacement_accept_control_count.load()) && (2 == state.connect_callback_count.load());
        });
    }

    network_server_shutdown_close_client(first_client);
    network_server_shutdown_close_client(second_client);
    if (nullptr != handle) {
        critical_section_guard critical_guard_2(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_2);
        valid = valid && state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return 2 == state.disconnect_callback_count.load(); });
        return_t close_ret = server.close(handle);
        handle = nullptr;
        valid = valid && (errorcode_t::success == close_ret);
    }
    server_socket->release();

    valid = valid && (1 == state.accept_control_call_count.load());
    valid = valid && (1 == state.replacement_accept_control_count.load());
    valid = valid && (2 == state.connect_callback_count.load());
    valid = valid && (2 == state.disconnect_callback_count.load());
    valid = valid && (2 == state.accepted_context_close_count.load());
    valid = valid && (1 == state.listener_close_count.load());

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "accept-control handler replacement is synchronized while an earlier callback remains in flight");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

/*
 * Each client caller announces readiness under the barrier lock, then waits
 * until the main testcase releases all started callers together.
 */
struct network_server_concurrent_connect_barrier {
    critical_section lock;
    std::condition_variable_any changed;
    uint32 ready_clients;
    bool start_clients;
    uint16 port;
    std::vector<socket_t>* clients;

    network_server_concurrent_connect_barrier(uint16 listen_port, std::vector<socket_t>* client_sockets)
        : ready_clients(0), start_clients(false), port(listen_port), clients(client_sockets) {}
};

struct network_server_concurrent_connect_worker_state {
    network_server_concurrent_connect_barrier* barrier;
    uint32 index;

    network_server_concurrent_connect_worker_state(network_server_concurrent_connect_barrier* shared, uint32 client_index)
        : barrier(shared), index(client_index) {}
};

static return_t network_server_concurrent_connect_worker(void* parameter) {
    network_server_concurrent_connect_worker_state* state = static_cast<network_server_concurrent_connect_worker_state*>(parameter);
    if ((nullptr == state) || (nullptr == state->barrier) || (nullptr == state->barrier->clients)) {
        return errorcode_t::invalid_parameter;
    }

    {
        critical_section_guard lock(state->barrier->lock, false);
        std::unique_lock<critical_section_guard> guard(lock);
        ++state->barrier->ready_clients;
        state->barrier->changed.notify_all();
        bool start = state->barrier->changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state->barrier->start_clients; });
        if (false == start) {
            return errorcode_t::timeout;
        }
    }

    socket_t client = network_server_shutdown_connect(state->barrier->port);
    (*state->barrier->clients)[state->index] = client;
    return (INVALID_SOCKET != client) ? static_cast<return_t>(errorcode_t::success) : static_cast<return_t>(errorcode_t::failed);
}

static return_t test_network_server_concurrent_connection_admission() {
    const uint32 concurrent_clients = 8;
    network_server_shutdown_test_state state;
    network_server server;
    network_server_shutdown_test_socket* server_socket = new network_server_shutdown_test_socket(&state);
    network_multiplexer_context_t* handle = nullptr;
    std::vector<socket_t> clients(concurrent_clients, INVALID_SOCKET);
    network_server_concurrent_connect_barrier barrier(0, &clients);
    std::vector<network_server_concurrent_connect_worker_state> worker_states;
    std::vector<std::unique_ptr<hotplace::thread>> connect_threads;
    worker_states.reserve(concurrent_clients);
    connect_threads.reserve(concurrent_clients);
    uint32 started_threads = 0;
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
        barrier.port = state.port.load();
        for (uint32 i = 0; i < concurrent_clients; ++i) {
            worker_states.emplace_back(&barrier, i);
            connect_threads.emplace_back(new hotplace::thread(network_server_concurrent_connect_worker, &worker_states.back()));
            ret = connect_threads.back()->start();
            if (errorcode_t::success != ret) {
                valid = false;
                break;
            }
            ++started_threads;
        }

        {
            critical_section_guard lock(barrier.lock, false);
            std::unique_lock<critical_section_guard> guard(lock);
            bool all_ready = barrier.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return started_threads == barrier.ready_clients; });
            valid = valid && all_ready && (concurrent_clients == started_threads);
            barrier.start_clients = true;
        }
        barrier.changed.notify_all();

        for (uint32 i = 0; i < started_threads; ++i) {
            return_t join_ret = connect_threads[i]->join();
            return_t worker_result = errorcode_t::unexpected;
            valid = valid && (errorcode_t::success == join_ret) && connect_threads[i]->get_result(&worker_result) &&
                    (errorcode_t::success == worker_result);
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
        critical_section_guard critical_guard_4(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_4);
        bool first_accept_paused = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.accept_control_entered; });
        valid = valid && first_accept_paused;
        /* All client-side connect calls must complete while the first accept callback is held. */
        valid = valid && state.connected_session_keys.empty();
        state.release_accept_control = true;
    } else {
        critical_section_guard guard(state.lock);
        state.release_accept_control = true;
    }
    state.changed.notify_all();

    if (successful_clients) {
        critical_section_guard critical_guard_5(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_5);
        bool all_accepted = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return successful_clients == state.connected_session_keys.size(); });
        valid = valid && all_accepted;
    }

    {
        critical_section_guard guard(state.lock);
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
        critical_section_guard critical_guard_6(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_6);
        bool all_disconnected = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return successful_clients == state.disconnected_session_keys.size(); });
        valid = valid && all_disconnected;
    }

    if (nullptr != handle) {
        return_t close_ret = server.close(handle);
        handle = nullptr;
        valid = valid && (errorcode_t::success == close_ret);
    }

    {
        critical_section_guard guard(state.lock);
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

struct network_server_close_test_thread_state {
    network_server* server;
    network_multiplexer_context_t* handle;
    network_server_shutdown_test_state* observer;
    std::chrono::steady_clock::time_point* close_finished;
    semaphore started;
    semaphore completed;
    std::atomic<bool> close_completed;
    std::atomic<int32_t> close_result;

    network_server_close_test_thread_state(network_server* server_object, network_multiplexer_context_t* context_handle,
                                           network_server_shutdown_test_state* state,
                                           std::chrono::steady_clock::time_point* finished = nullptr)
        : server(server_object), handle(context_handle), observer(state), close_finished(finished), close_completed(false),
          close_result((int32_t)errorcode_t::unexpected) {}
};

static return_t network_server_close_test_thread(void* parameter) {
    network_server_close_test_thread_state* state = static_cast<network_server_close_test_thread_state*>(parameter);
    if ((nullptr == state) || (nullptr == state->server) || (nullptr == state->handle)) {
        return errorcode_t::invalid_parameter;
    }

    state->started.signal();
    return_t ret = state->server->close(state->handle);
    if (state->close_finished) {
        *state->close_finished = std::chrono::steady_clock::now();
    }
    if (state->observer) {
        critical_section_guard guard(state->observer->lock);
        state->close_result.store((int32_t)ret);
        state->close_completed.store(true);
    } else {
        state->close_result.store((int32_t)ret);
        state->close_completed.store(true);
    }
    if (state->observer) {
        state->observer->changed.notify_all();
    }
    state->completed.signal();
    return ret;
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
    network_server_close_test_thread_state close_state(&server, nullptr, &state);
    hotplace::thread closer(network_server_close_test_thread, &close_state);
    bool closer_started = false;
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
        critical_section_guard critical_guard_0(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_0);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return 1 == state.connect_callback_count.load(); });
    }

    if (valid) {
        valid = (1 == ::send(client, "A", 1, 0));
    }
    if (valid) {
        critical_section_guard critical_guard_7(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_7);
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
        semaphore delay;
        for (uint32 i = 0; i < 500; ++i) {
            if (retained_session->getwire_stream()->ready()) {
                queued_input = true;
                break;
            }
            delay.wait(10);
        }
        valid = queued_input;
    }

    if (nullptr != handle) {
        close_state.handle = handle;
        ret = closer.start();
        closer_started = (errorcode_t::success == ret);
        valid = valid && closer_started;
    }

    if (closer_started) {
        valid = valid && (errorcode_t::success == close_state.started.wait(5000));
        /* The callback is deliberately held; close must still be waiting for its worker. */
        return_t early_completion = close_state.completed.wait(100);
        valid = valid && (errorcode_t::timeout == early_completion);
        valid = valid && (0 == state.disconnect_callback_count.load());

        /*
         * Caller + server registration are the expected Protocol references
         * after the parser invocation. Network Sessions do not own or bind the
         * shared stateless Protocol; this additional reference is the probe.
         */
        int protocol_ref_probe = protocol->addref();
        int protocol_ref_release = protocol->release();
        valid = valid && (3 == protocol_ref_probe) && (2 == protocol_ref_release);

        /* Retirement owns the callback gate, so disconnect follows read return. */
        {
            critical_section_guard guard(state.lock);
            state.release_read_callback = true;
        }
        state.changed.notify_all();

        {
            critical_section_guard critical_guard_8(state.lock, false);
            std::unique_lock<critical_section_guard> guard(critical_guard_8);
            bool disconnect_delivered = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() {
                return 1 == state.disconnect_callback_count.load();
            });
            valid = valid && disconnect_delivered;
        }
        return_t completed = close_state.completed.wait(5000);
        return_t join_ret = closer.join();
        return_t thread_result = errorcode_t::unexpected;
        valid = valid && (errorcode_t::success == completed) && (errorcode_t::success == join_ret) &&
                closer.get_result(&thread_result) && (errorcode_t::success == thread_result);
        if (errorcode_t::success == (return_t)close_state.close_result.load()) {
            handle = nullptr;
        }
    } else if (nullptr != handle) {
        /* Release a blocked callback before taking the synchronous cleanup path. */
        {
            critical_section_guard guard(state.lock);
            state.release_read_callback = true;
        }
        state.changed.notify_all();
        server.close(handle);
        handle = nullptr;
    }

    network_server_shutdown_close_client(client);

    valid = valid && closer_started && close_state.close_completed.load() &&
            (errorcode_t::success == (return_t)close_state.close_result.load());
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

static return_t test_network_server_shutdown_waits_for_active_consumer_callback() {
    network_server_shutdown_test_state state;
    state.block_read_callback = true;
    network_server server;
    network_server_shutdown_test_socket* server_socket = new network_server_shutdown_test_socket(&state);
    network_protocol* protocol = new network_server_shutdown_protocol(&state.protocol_destroy_count);
    network_multiplexer_context_t* handle = nullptr;
    socket_t client = INVALID_SOCKET;
    network_session* retained_session = nullptr;
    network_server_close_test_thread_state close_state(&server, nullptr, &state);
    hotplace::thread closer(network_server_close_test_thread, &close_state);
    bool closer_started = false;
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
        critical_section_guard critical_guard_0(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_0);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return 1 == state.connect_callback_count.load(); });
    }
    if (valid) {
        valid = (1 == ::send(client, "A", 1, 0));
    }
    if (valid) {
        critical_section_guard critical_guard_9(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_9);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.read_callback_entered; });
        retained_session = state.read_session;
    }
    valid = valid && (nullptr != retained_session);
#if defined _WIN32 || defined _WIN64
    /* The next overlapped Receive is already armed while the Consumer callback is blocked. */
    valid = valid && hotplace::net::network_session_receive_lease_test_access::has_receive_lease(retained_session);
#endif

    if (valid) {
        close_state.handle = handle;
        ret = closer.start();
        closer_started = (errorcode_t::success == ret);
        valid = valid && closer_started;
        if (closer_started) {
            valid = valid && (errorcode_t::success == close_state.started.wait(5000));
            return_t early_completion = close_state.completed.wait(100);
            valid = valid && (errorcode_t::timeout == early_completion) && (0 == state.disconnect_callback_count.load());
        }
    }

    /* Always release the application callback before joining or shutting down. */
    {
        critical_section_guard guard(state.lock);
        state.release_read_callback = true;
    }
    state.changed.notify_all();
    if (closer_started) {
        return_t completed = close_state.completed.wait(5000);
        return_t join_ret = closer.join();
        return_t thread_result = errorcode_t::unexpected;
        valid = valid && (errorcode_t::success == completed) && (errorcode_t::success == join_ret) &&
                closer.get_result(&thread_result) && (errorcode_t::success == thread_result);
        if (errorcode_t::success == (return_t)close_state.close_result.load()) {
            handle = nullptr;
        }
    }

    valid = valid && closer_started && close_state.close_completed.load() &&
            (errorcode_t::success == (return_t)close_state.close_result.load());
    valid = valid && (1 == state.read_callback_count.load()) && (1 == state.disconnect_callback_count.load());
#if defined _WIN32 || defined _WIN64
    /* Completion dispatch must release the Receive lease before backend close. */
    valid = valid && (false == hotplace::net::network_session_receive_lease_test_access::has_receive_lease(retained_session));
#endif

    if (nullptr != handle) {
        return_t close_ret = server.close(handle);
        handle = nullptr;
        valid = valid && (errorcode_t::success == close_ret);
    }
    network_server_shutdown_close_client(client);
    if (retained_session) {
        retained_session->release();
    }
    int protocol_release = protocol->release();
    valid = valid && (0 == protocol_release) && (1 == state.protocol_destroy_count.load());
    server_socket->release();

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "server shutdown drains the pending IOCP Receive lease and waits for the TCP Consumer callback before Adapter retirement");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_server_defers_session_retirement_until_multiplexer_quiescence() {
    network_server_shutdown_test_state state;
    state.block_read_callback = true;
    state.block_listener_close = true;
    network_server server;
    network_server_shutdown_test_socket* server_socket = new network_server_shutdown_test_socket(&state);
    network_protocol* protocol = new network_server_shutdown_protocol(&state.protocol_destroy_count);
    network_multiplexer_context_t* handle = nullptr;
    socket_t client = INVALID_SOCKET;
    network_session* retained_session = nullptr;
    network_server_close_test_thread_state close_state(&server, nullptr, &state);
    hotplace::thread closer(network_server_close_test_thread, &close_state);
    bool closer_started = false;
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
        critical_section_guard critical_guard_0(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_0);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return 1 == state.connect_callback_count.load(); });
    }
    if (valid) {
        valid = (1 == ::send(client, "A", 1, 0));
    }
    if (valid) {
        critical_section_guard critical_guard_10(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_10);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.read_callback_entered; });
        retained_session = state.read_session;
    }
    valid = valid && (nullptr != retained_session);

    if (valid) {
        close_state.handle = handle;
        ret = closer.start();
        closer_started = (errorcode_t::success == ret);
        valid = valid && closer_started;
    }
    if (closer_started) {
        valid = valid && (errorcode_t::success == close_state.started.wait(5000));
        bool listener_close_entered = false;
        {
            critical_section_guard critical_guard_11(state.lock, false);
            std::unique_lock<critical_section_guard> guard(critical_guard_11);
            listener_close_entered = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.listener_close_entered; });
        }
        valid = valid && listener_close_entered;
        valid = valid && hotplace::net::network_session_lifecycle_test_access::operation_admission_closed(retained_session);
        valid = valid && (false == hotplace::net::network_session_lifecycle_test_access::retiring(retained_session));
        valid = valid && (0 == state.disconnect_callback_count.load());

        {
            critical_section_guard guard(state.lock);
            state.release_listener_close = true;
        }
        state.changed.notify_all();

        bool retirement_started = false;
        semaphore delay;
        for (uint32 i = 0; (i < 500) && (false == retirement_started); ++i) {
            retirement_started = hotplace::net::network_session_lifecycle_test_access::retiring(retained_session);
            if (false == retirement_started) {
                delay.wait(10);
            }
        }
        valid = valid && retirement_started && (false == close_state.close_completed.load()) && (0 == state.disconnect_callback_count.load());
    }
    if (false == closer_started) {
        critical_section_guard guard(state.lock);
        state.release_listener_close = true;
        state.release_read_callback = true;
        state.changed.notify_all();
    }

    {
        critical_section_guard guard(state.lock);
        state.release_read_callback = true;
    }
    state.changed.notify_all();
    bool retire_completed = false;
    if (closer_started) {
        return_t completed = close_state.completed.wait(5000);
        return_t join_ret = closer.join();
        return_t thread_result = errorcode_t::unexpected;
        bool close_thread_joined = (errorcode_t::success == join_ret) && closer.get_result(&thread_result);
        if (close_thread_joined && (errorcode_t::success == thread_result)) {
            /* close() released the Context; do not retry it through the stale local pointer. */
            handle = nullptr;
        }
        retire_completed = (errorcode_t::success == completed) && close_thread_joined && (errorcode_t::success == thread_result);
        valid = valid && retire_completed;
    }

    valid = valid && closer_started && close_state.close_completed.load() &&
            (errorcode_t::success == (return_t)close_state.close_result.load());
    valid = valid && (1 == state.read_callback_count.load()) && (1 == state.disconnect_callback_count.load());

    if (nullptr != handle) {
        return_t close_ret = server.close(handle);
        handle = nullptr;
        valid = valid && (errorcode_t::success == close_ret);
    }
    network_server_shutdown_close_client(client);
    if (retained_session) {
        retained_session->release();
    }
    int protocol_release = protocol->release();
    valid = valid && (0 == protocol_release) && (1 == state.protocol_destroy_count.load());
    server_socket->release();

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "shutdown closes Session operation admission first and defers final retirement until after Multiplexer quiescence");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_server_disconnect_waits_for_active_consumer_callback() {
    network_server_shutdown_test_state state;
    state.block_read_callback = true;
    network_server_shutdown_test_server server;
    network_server_shutdown_test_socket* server_socket = new network_server_shutdown_test_socket(&state);
    network_protocol* protocol = new network_server_shutdown_protocol(&state.protocol_destroy_count);
    network_multiplexer_context_t* handle = nullptr;
    socket_t client = INVALID_SOCKET;
    network_session* retained_session = nullptr;
    socket_t accepted_socket = INVALID_SOCKET;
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
        critical_section_guard critical_guard_0(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_0);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return 1 == state.connect_callback_count.load(); });
    }
    if (valid) {
        valid = (1 == ::send(client, "A", 1, 0));
    }
    if (valid) {
        critical_section_guard critical_guard_12(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_12);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.read_callback_entered; });
        retained_session = state.read_session;
    }
    valid = valid && (nullptr != retained_session);
    if (valid) {
        critical_section_guard guard(state.lock);
        accepted_socket = state.connect_event_socket;
        valid = (INVALID_SOCKET != accepted_socket);
    }

    bool closer_started = false;
    network_server_retirement_test_state close_state(&server, handle, accepted_socket);
    hotplace::thread closer(network_server_retirement_test_thread, &close_state);
    if (valid) {
        ret = closer.start();
        closer_started = (errorcode_t::success == ret);
        valid = valid && closer_started;
        if (closer_started) {
            valid = valid && (errorcode_t::success == close_state.started.wait(5000));
            return_t early_completion = close_state.completed.wait(100);
            valid = valid && (errorcode_t::timeout == early_completion) && (0 == state.disconnect_callback_count.load());
        }
    }

    /* Always release the application callback before joining or shutting down. */
    {
        critical_section_guard guard(state.lock);
        state.release_read_callback = true;
    }
    state.changed.notify_all();
    bool retire_completed = false;
    if (closer_started) {
        return_t completed = close_state.completed.wait(5000);
        return_t join_ret = closer.join();
        return_t thread_result = errorcode_t::unexpected;
        retire_completed = (errorcode_t::success == completed) && (errorcode_t::success == join_ret) &&
                           closer.get_result(&thread_result) && (errorcode_t::success == thread_result);
        valid = valid && retire_completed;
    }

    valid = valid && closer_started && (errorcode_t::success == (return_t)close_state.result.load());
    valid = valid && (1 == state.read_callback_count.load()) && (1 == state.disconnect_callback_count.load());

    if (nullptr != handle) {
        return_t close_ret = server.close(handle);
        handle = nullptr;
        valid = valid && (errorcode_t::success == close_ret);
    }
    network_server_shutdown_close_client(client);
    if (retained_session) {
        retained_session->release();
    }
    int protocol_release = protocol->release();
    valid = valid && (0 == protocol_release) && (1 == state.protocol_destroy_count.load());
    server_socket->release();

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "mux_disconnect waits until an in-flight TCP Consumer callback completes before Adapter context retirement");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_server_consumer_contention_does_not_block_other_sessions() {
    network_server_shutdown_test_state state;
    state.block_read_callback = true;
    network_server server;
    network_server_shutdown_test_socket* server_socket = new network_server_shutdown_test_socket(&state);
    network_server_shutdown_protocol* protocol = new network_server_shutdown_protocol(&state.protocol_destroy_count);
    network_multiplexer_context_t* handle = nullptr;
    socket_t first_client = INVALID_SOCKET;
    socket_t second_client = INVALID_SOCKET;
    network_session* retained_session = nullptr;
    bool valid = true;

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_server_shutdown_callback, &state);
    valid = valid && (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port.load());
    if (valid) {
        ret = server.add_protocol(handle, protocol);
        valid = valid && (errorcode_t::success == ret);
    }
    if (valid) {
        ret = server.consumer_loop_run(handle, 2);
        valid = valid && (errorcode_t::success == ret);
    }
    if (valid) {
        ret = server.event_loop_run(handle, 1);
        valid = valid && (errorcode_t::success == ret);
    }
    if (valid) {
        first_client = network_server_shutdown_connect(state.port.load());
        second_client = network_server_shutdown_connect(state.port.load());
        valid = valid && (INVALID_SOCKET != first_client) && (INVALID_SOCKET != second_client);
    }

    if (valid) {
        critical_section_guard critical_guard_0(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_0);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return 2 == state.connect_callback_count.load(); });
    }

    if (valid) {
        valid = (1 == ::send(first_client, "A", 1, 0));
    }
    if (valid) {
        critical_section_guard critical_guard_13(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_13);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.read_callback_entered; });
        retained_session = state.read_session;
    }
    valid = valid && (nullptr != retained_session);

    /*
     * Queue another entry for the blocked Session before posting work for the
     * second connection. The free Consumer must rotate the contended entry
     * rather than blocking on the same-Session serialization lock.
     */
    if (valid) {
        valid = (2 == ::send(first_client, "A2", 2, 0));
    }
    if (valid) {
        bool queued_input = false;
        semaphore delay;
        for (uint32 i = 0; i < 500; ++i) {
            if (retained_session->getwire_stream()->ready()) {
                queued_input = true;
                break;
            }
            delay.wait(10);
        }
        valid = queued_input;
    }
    if (valid) {
        valid = (1 == ::send(second_client, "B", 1, 0));
    }

    if (valid) {
        critical_section_guard critical_guard_14(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_14);
        bool unrelated_session_dispatched =
            state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return 2 <= state.read_callback_count.load(); });
        valid = valid && unrelated_session_dispatched && (nullptr != state.second_read_session) &&
                (state.second_read_session != retained_session);
    }

    /*
     * Always release the first callback before shutdown, including the failure
     * path, so the test cannot strand a Consumer worker.
     */
    {
        critical_section_guard guard(state.lock);
        state.release_read_callback = true;
    }
    state.changed.notify_all();

    if (nullptr != handle) {
        return_t close_ret = server.close(handle);
        handle = nullptr;
        valid = valid && (errorcode_t::success == close_ret);
    }

    network_server_shutdown_close_client(first_client);
    network_server_shutdown_close_client(second_client);

    valid = valid && (2 <= state.read_callback_count.load());
    valid = valid && (2 == state.disconnect_callback_count.load());
    valid = valid && (2 == state.accepted_context_close_count.load());
    valid = valid && (1 == state.listener_close_count.load());

    if (nullptr == retained_session) {
        critical_section_guard guard(state.lock);
        retained_session = state.read_session;
    }
    int session_release = retained_session ? retained_session->release() : -1;
    int protocol_release = protocol->release();
    valid = valid && (0 == session_release);
    valid = valid && (0 == protocol_release) && (1 == state.protocol_destroy_count.load());
    server_socket->release();

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "a contended same-Session Consumer entry yields its worker so another Session can dispatch independently");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_server_shutdown_rejects_late_session_admission() {
    return_t ret = errorcode_t::success;
    network_server_shutdown_test_state state;
    network_server server;
    network_server_shutdown_test_socket* server_socket = new network_server_shutdown_test_socket(&state);
    network_protocol* late_protocol = new test_network_server_loopback_protocol();
    network_multiplexer_context_t* handle = nullptr;
    socket_t client = INVALID_SOCKET;
    network_server_close_test_thread_state close_state(&server, nullptr, &state);
    hotplace::thread closer(network_server_close_test_thread, &close_state);
    bool closer_started = false;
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
        critical_section_guard critical_guard_15(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_15);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.accept_control_entered; });
    }

    if (valid) {
        close_state.handle = handle;
        ret = closer.start();
        closer_started = (errorcode_t::success == ret);
        close_invoked = closer_started;
        valid = valid && closer_started;
    }
    if (closer_started) {
        valid = valid && (errorcode_t::success == close_state.started.wait(5000));
        critical_section_guard critical_guard_16(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_16);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.listener_closed; });
        guard.unlock();

        if (valid) {
            return_t late_event_loop = server.event_loop_run(handle, 1);
            return_t late_consumer_loop = server.consumer_loop_run(handle, 1);
            return_t late_tls_accept_loop = server.tls_accept_loop_run(handle, 1);
            return_t late_accept_handler = server.set_accept_control_handler(handle, nullptr);
            return_t late_add_protocol = server.add_protocol(handle, late_protocol);
            return_t late_remove_protocol = server.remove_protocol(handle, late_protocol);
            return_t late_clear_protocols = server.clear_protocols(handle);
            valid = valid && (errorcode_t::invalid_context == late_event_loop) && (errorcode_t::invalid_context == late_consumer_loop) &&
                    (errorcode_t::invalid_context == late_tls_accept_loop) && (errorcode_t::invalid_context == late_accept_handler) &&
                    (errorcode_t::invalid_context == late_add_protocol) && (errorcode_t::invalid_context == late_remove_protocol) &&
                    (errorcode_t::invalid_context == late_clear_protocols);
        }

        {
            critical_section_guard release_guard(state.lock);
            state.release_accept_control = true;
        }
        state.changed.notify_all();
    }

    if (closer_started) {
        return_t completed = close_state.completed.wait(5000);
        return_t join_ret = closer.join();
        return_t thread_result = errorcode_t::unexpected;
        valid = valid && (errorcode_t::success == completed) && (errorcode_t::success == join_ret) &&
                closer.get_result(&thread_result) && (errorcode_t::success == thread_result);
        if (errorcode_t::success == (return_t)close_state.close_result.load()) {
            handle = nullptr;
        }
    }

    network_server_shutdown_close_client(client);

    if (nullptr != handle && false == close_invoked) {
        {
            critical_section_guard guard(state.lock);
            state.release_accept_control = true;
        }
        state.changed.notify_all();
        server.close(handle);
    }
    server_socket->release();
    int late_protocol_release = late_protocol->release();

    valid = valid && close_invoked && (errorcode_t::success == (return_t)close_state.close_result.load());
    valid = valid && (0 == late_protocol_release);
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
        critical_section_guard critical_guard_0(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_0);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return 1 == state.connect_callback_count.load(); });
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

#if defined __linux__
static return_t test_network_server_close_drains_detached_session_context_pin() {
    network_server_shutdown_test_state state;
    state.block_listener_close = true;
    network_server_shutdown_test_server server;
    network_server_shutdown_test_socket* server_socket = new network_server_shutdown_test_socket(&state);
    network_protocol* protocol = new network_server_shutdown_protocol(&state.protocol_destroy_count);
    network_multiplexer_context_t* handle = nullptr;
    socket_t client = INVALID_SOCKET;
    network_session* retained_session = nullptr;
    bool context_pinned = false;
    bool session_operation_pinned = false;
    bool valid = true;
    uint64 connect_wait_ms = 0;
    uint64 read_wait_ms = 0;
    uint64 retire_ms = 0;
    uint64 listener_close_wait_ms = 0;
    uint64 close_ms = 0;
    std::chrono::steady_clock::time_point close_started;
    std::chrono::steady_clock::time_point close_finished;
    network_server_close_test_thread_state close_state(&server, nullptr, &state, &close_finished);
    hotplace::thread closer(network_server_close_test_thread, &close_state);
    bool closer_started = false;

    state.capture_read_session = true;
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
        valid = (INVALID_SOCKET != client);
    }

    socket_t accepted_socket = INVALID_SOCKET;
    if (valid) {
        std::chrono::steady_clock::time_point wait_started = std::chrono::steady_clock::now();
        critical_section_guard critical_guard_17(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_17);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return 1 == state.connect_callback_count.load(); });
        connect_wait_ms = (uint64)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - wait_started).count();
        accepted_socket = state.connect_event_socket;
        valid = valid && (INVALID_SOCKET != accepted_socket);
    }

    if (valid) {
        valid = (1 == ::send(client, "P", 1, 0));
    }
    if (valid) {
        std::chrono::steady_clock::time_point wait_started = std::chrono::steady_clock::now();
        critical_section_guard critical_guard_18(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_18);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.read_callback_entered; });
        read_wait_ms = (uint64)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - wait_started).count();
        retained_session = state.read_session;
    }
    valid = valid && (nullptr != retained_session);

    /*
     * Retain the real Session delivered to the Consumer callback and model
     * the paired Session/Server operation pins held by a Linux synchronous
     * Send. Individual retirement then removes it from the Manager and clears
     * its Server Context pointer; coordinated shutdown cannot find it in the
     * Retirement Container.
     */

    if (valid) {
        valid = (network_session_lifecycle_test_access::server_context(retained_session) == handle);
        if (valid) {
            network_session_lifecycle_test_access::pin_io_operation(retained_session);
            session_operation_pinned = true;
            network_server_test_access::pin_session_operation_context(handle);
            context_pinned = true;
        }
    }
    if (valid) {
        std::chrono::steady_clock::time_point retire_started = std::chrono::steady_clock::now();
        ret = server.retire_session(handle, (handle_t)accepted_socket);
        retire_ms = (uint64)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - retire_started).count();
        valid = (errorcode_t::success == ret);
        valid = valid && (1 == state.disconnect_callback_count.load()) && (0 == state.accepted_context_close_count.load());
        valid = valid && (nullptr == network_session_lifecycle_test_access::server_context(retained_session));
    }

    if (valid) {
        close_started = std::chrono::steady_clock::now();
        close_state.handle = handle;
        ret = closer.start();
        closer_started = (errorcode_t::success == ret);
        valid = valid && closer_started;
        if (closer_started) {
            valid = valid && (errorcode_t::success == close_state.started.wait(5000));
            bool listener_close_entered = false;
            {
                std::chrono::steady_clock::time_point wait_started = std::chrono::steady_clock::now();
                critical_section_guard critical_guard_19(state.lock, false);
                std::unique_lock<critical_section_guard> guard(critical_guard_19);
                listener_close_entered = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.listener_close_entered; });
                listener_close_wait_ms = (uint64)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - wait_started).count();
                state.release_listener_close = true;
            }
            state.changed.notify_all();
            valid = valid && listener_close_entered;

            critical_section_guard wait_lock(state.lock, false);
            std::unique_lock<critical_section_guard> wait_guard(wait_lock);
            bool completed_early = state.changed.wait_for(wait_guard, std::chrono::milliseconds(100), [&]() {
                return close_state.close_completed.load();
            });
            valid = valid && (false == completed_early);
        }
    }

    if (session_operation_pinned) {
        network_session_lifecycle_test_access::complete_io_operation(retained_session);
        session_operation_pinned = false;
        valid = valid && (1 == state.accepted_context_close_count.load());
    }
    if (closer_started) {
        if (close_state.close_completed.load() && (errorcode_t::success == (return_t)close_state.close_result.load())) {
            /*
             * A premature successful close has already freed the Context.
             * Do not touch the Context pin again; report the failed drain
             * without creating a test-side use-after-free.
             */
            context_pinned = false;
            handle = nullptr;
        } else if (context_pinned) {
            /* Session completion must not substitute for the Server Context drain. */
            critical_section_guard wait_lock(state.lock, false);
            std::unique_lock<critical_section_guard> wait_guard(wait_lock);
            bool completed_early = state.changed.wait_for(wait_guard, std::chrono::milliseconds(100), [&]() {
                return close_state.close_completed.load();
            });
            valid = valid && (false == completed_early);
            wait_guard.unlock();
            if (close_state.close_completed.load() && (errorcode_t::success == (return_t)close_state.close_result.load())) {
                context_pinned = false;
                handle = nullptr;
            } else {
                network_server_test_access::release_session_operation_context(handle);
                context_pinned = false;
            }
        }

        critical_section_guard wait_lock(state.lock, false);
        std::unique_lock<critical_section_guard> wait_guard(wait_lock);
        bool completed = state.changed.wait_for(wait_guard, std::chrono::seconds(5), [&]() {
            return close_state.close_completed.load();
        });
        valid = valid && completed;
        wait_guard.unlock();
        return_t join_ret = closer.join();
        return_t thread_result = errorcode_t::unexpected;
        valid = valid && (errorcode_t::success == join_ret) && closer.get_result(&thread_result) &&
                (errorcode_t::success == thread_result);
        if (close_started != std::chrono::steady_clock::time_point()) {
            close_ms = (uint64)std::chrono::duration_cast<std::chrono::milliseconds>(close_finished - close_started).count();
        }
        if (errorcode_t::success == (return_t)close_state.close_result.load()) {
            handle = nullptr;
        }
        valid = valid && close_state.close_completed.load() &&
                (errorcode_t::success == (return_t)close_state.close_result.load());
    } else if (context_pinned) {
        network_server_test_access::release_session_operation_context(handle);
        context_pinned = false;
    }
    if (retained_session) {
        retained_session->release();
        retained_session = nullptr;
    }

    if (nullptr != handle) {
        {
            critical_section_guard guard(state.lock);
            state.release_listener_close = true;
        }
        state.changed.notify_all();
        return_t close_ret = server.close(handle);
        handle = nullptr;
        valid = valid && (errorcode_t::success == close_ret);
    }

    network_server_shutdown_close_client(client);
    valid = valid && (1 == state.read_callback_count.load()) && (1 == state.disconnect_callback_count.load());
    valid = valid && (1 == state.accepted_context_close_count.load()) && (1 == state.listener_close_count.load());
    int protocol_release = protocol->release();
    valid = valid && (0 == protocol_release) && (1 == state.protocol_destroy_count.load());
    server_socket->release();

    std::string message = "timing c=" + std::to_string(connect_wait_ms) + " r=" + std::to_string(read_wait_ms) +
                          " ret=" + std::to_string(retire_ms) + " l=" + std::to_string(listener_close_wait_ms) +
                          " cl=" + std::to_string(close_ms) + "ms; detached Context pin drain";
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, message.c_str());
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}
#endif

/*
 * TLS-accept shutdown ownership:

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
    network_server_close_test_thread_state close_state(&server, nullptr, &state);
    hotplace::thread closer(network_server_close_test_thread, &close_state);
    bool closer_started = false;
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
        critical_section_guard critical_guard_0(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_0);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() {
            return connection_count == state.connect_callback_count.load();
        });
    }

    if (nullptr != handle) {
        close_state.handle = handle;
        ret = closer.start();
        closer_started = (errorcode_t::success == ret);
        valid = valid && closer_started;
        if (closer_started) {
            valid = valid && (errorcode_t::success == close_state.started.wait(5000));
            bool completion_entered = false;
            {
                critical_section_guard critical_guard_20(state.lock, false);
                std::unique_lock<critical_section_guard> guard(critical_guard_20);
                completion_entered = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() {
                    return state.accepted_context_close_entered || close_state.close_completed.load();
                }) && state.accepted_context_close_entered;
            }
            valid = valid && completion_entered;

            /*
             * Keep the first completion callback blocked until shutdown has
             * dispatched disconnect for every Session and reached the drain/stop
             * boundary. With one IOCP worker, an early stop would then strand the
             * remaining cancellation packets behind this first callback.
             */
            critical_section_guard disconnect_lock(state.lock, false);
            std::unique_lock<critical_section_guard> disconnect_guard(disconnect_lock);
            bool all_disconnected = state.changed.wait_for(disconnect_guard, std::chrono::seconds(5), [&]() {
                return connection_count == state.disconnect_callback_count.load();
            });
            valid = valid && all_disconnected;
            disconnect_guard.unlock();

            critical_section_guard completion_lock(state.lock, false);
            std::unique_lock<critical_section_guard> completion_guard(completion_lock);
            bool close_completed_early = state.changed.wait_for(completion_guard, std::chrono::milliseconds(50), [&]() {
                return close_state.close_completed.load();
            });
            bool close_waited_for_completion = completion_entered && (false == close_completed_early);
            if (false == close_waited_for_completion) {
                valid = false;
            }
        }

        {
            critical_section_guard guard(state.lock);
            state.release_accepted_context_close = true;
        }
        state.changed.notify_all();
    }

    if (closer_started) {
        return_t completed = close_state.completed.wait(5000);
        return_t join_ret = closer.join();
        return_t thread_result = errorcode_t::unexpected;
        valid = valid && (errorcode_t::success == completed) && (errorcode_t::success == join_ret) &&
                closer.get_result(&thread_result) && (errorcode_t::success == thread_result);
        if (errorcode_t::success == (return_t)close_state.close_result.load()) {
            handle = nullptr;
        }
    } else if (nullptr != handle) {
        return_t close_ret = server.close(handle);
        handle = nullptr;
        valid = valid && (errorcode_t::success == close_ret);
    }
    for (uint32 i = 0; i < connection_count; ++i) {
        network_server_shutdown_close_client(clients[i]);
    }

    valid = valid && closer_started && close_state.close_completed.load() &&
            (errorcode_t::success == (return_t)close_state.close_result.load());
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

void testcase_network_server_lifecycle() {
    _test_case.begin("network server lifecycle");
    hotplace::net::testcase_network_server_loopback_plain();
#if defined _WIN32 || defined _WIN64
    test_network_server_close_waits_for_windows_accept_worker();
    test_network_server_close_waits_for_accept_control_callback();
#endif
    test_network_server_shutdown_rejects_late_session_admission();
    test_network_server_retirement_waits_for_connect_callback();
    test_network_server_accept_control_handler_replacement();
    test_network_server_concurrent_connection_admission();
    test_network_server_shutdown_retires_managed_stream_sessions();
    test_network_server_consumer_queue_shutdown_settlement();
    test_network_server_shutdown_waits_for_active_consumer_callback();
    test_network_server_defers_session_retirement_until_multiplexer_quiescence();
    test_network_server_disconnect_waits_for_active_consumer_callback();
    test_network_server_consumer_contention_does_not_block_other_sessions();
#if defined __linux__
    test_network_server_close_drains_detached_session_context_pin();
#endif
#if defined _WIN32 || defined _WIN64
    test_network_server_iocp_completion_drain();
#endif
}
