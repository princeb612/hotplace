/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file testcase_network_server_close_retry.cpp
 * @desc Retryable Network Server shutdown and final resource retirement.
 *
 * Scenario progression:
 *   1. Inject a listener-close failure and retry without losing the handle.
 *   2. Verify retry does not deliver the same disconnect callback twice.
 *   3. On Linux, preserve the Session drain set across an interrupted close.
 *   4. Inject a final Multiplexer-close failure and retry final shutdown.
 *   5. Verify listener, accepted contexts, protocol, socket, and caller-owned
 *      references are released in their respective ownership phases.
 *
 * Failures are injected through test sockets and lifecycle support state; the
 * assertions focus on retry boundaries and exactly-once cleanup, not timing.
 */
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <hotplace/test/testcase/net/sample.hpp>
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

#include "../network_server_lifecycle_test_support.hpp"
#include "../network_server_loopback.hpp"
#include "../network_session_test_support.hpp"
static return_t test_network_server_listener_close_failure_is_retryable() {
    network_server_shutdown_test_state state;
    state.fail_listener_close_once.store(true);
    network_server server;
    network_server_shutdown_test_socket* server_socket = new network_server_shutdown_test_socket(&state);
    network_multiplexer_context_t* handle = nullptr;
    bool valid = true;

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_server_shutdown_callback, &state);
    valid = valid && (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port.load());

    if (valid) {
        ret = server.close(handle);
        if (errorcode_t::success == ret) {
            handle = nullptr;
        }
        valid = (errorcode_t::unexpected == ret) && (1 == state.listener_close_count.load());
    }
    if (valid) {
        /* The failed close did not consume the listener handle; retry must close it once. */
        ret = server.close(handle);
        valid = (errorcode_t::success == ret) && (2 == state.listener_close_count.load());
        handle = nullptr;
    }

    if (nullptr != handle) {
        server.close(handle);
    }
    server_socket->release();

    valid = valid && (1 == state.server_socket_destroy_count.load());
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "a failed listener close preserves its handle for retry and does not double-delete it");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

struct network_server_close_retry_test_state {
    std::atomic<uint32> calls;
    network_server_close_retry_test_state() : calls(0) {}
};

static return_t network_server_close_retry_test_hook(void* parameter) {
    network_server_close_retry_test_state* state = static_cast<network_server_close_retry_test_state*>(parameter);
    if (nullptr == state) {
        return errorcode_t::invalid_parameter;
    }
    return (0 == state->calls.fetch_add(1)) ? static_cast<return_t>(errorcode_t::unexpected) : static_cast<return_t>(errorcode_t::success);
}

static return_t test_network_server_close_retry_does_not_redeliver_disconnect() {
    network_server_shutdown_test_state state;
    network_server_close_retry_test_state retry_state;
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
        valid = (INVALID_SOCKET != client);
    }
    if (valid) {
        semaphore delay;
        for (uint32 i = 0; (i < 500) && (0 == state.connect_callback_count.load()); ++i) {
            delay.wait(10);
        }
        valid = (1 == state.connect_callback_count.load());
    }
    if (valid) {
        ret = network_server_test_access::set_close_retirement_test_hook(handle, network_server_close_retry_test_hook, &retry_state);
        valid = (errorcode_t::success == ret);
    }

    if (valid) {
        ret = server.close(handle);
        valid = (errorcode_t::unexpected == ret) && (nullptr != handle) && (1 == retry_state.calls.load()) && (1 == state.disconnect_callback_count.load());
    }
    if (valid) {
        ret = server.close(handle);
        valid =
            (errorcode_t::success == ret) && (2 == retry_state.calls.load()) && (1 == state.disconnect_callback_count.load()) && (1 == state.listener_close_count.load());
        handle = nullptr;
    }

    for (size_t retry = 0; (nullptr != handle) && (retry < 3); ++retry) {
        if (errorcode_t::success == server.close(handle)) {
            handle = nullptr;
            break;
        }
    }
    network_server_shutdown_close_client(client);
    server_socket->release();
    valid = valid && (nullptr == handle) && (1 == state.server_socket_destroy_count.load());

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "a close retry resumes Worker draining without delivering mux_disconnect twice for the retained retirement batch");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

#if defined __linux__
struct network_server_close_retry_thread_state {
    network_server* server;
    network_multiplexer_context_t** handle;
    network_server_shutdown_test_state* server_state;
    semaphore started;
    std::atomic<bool> close_completed;
    std::atomic<int32_t> close_result;

    network_server_close_retry_thread_state(network_server* server_object, network_multiplexer_context_t** context_handle, network_server_shutdown_test_state* state)
        : server(server_object), handle(context_handle), server_state(state), close_completed(false), close_result((int32_t)errorcode_t::unexpected) {}
};

static return_t network_server_close_retry_thread(void* parameter) {
    network_server_close_retry_thread_state* state = static_cast<network_server_close_retry_thread_state*>(parameter);
    if ((nullptr == state) || (nullptr == state->server) || (nullptr == state->handle) || (nullptr == *state->handle) || (nullptr == state->server_state)) {
        return errorcode_t::invalid_parameter;
    }

    state->started.signal();
    return_t close_ret = state->server->close(*state->handle);
    {
        critical_section_guard guard(state->server_state->lock);
        state->close_result.store((int32_t)close_ret);
        state->close_completed.store(true);
    }
    state->server_state->changed.notify_all();
    return close_ret;
}

static return_t test_network_server_close_retry_preserves_session_drain_set() {
    network_server_shutdown_test_state state;
    network_server_close_retry_test_state retry_state;
    state.capture_read_session = true;
    network_server server;
    network_server_shutdown_test_socket* server_socket = new network_server_shutdown_test_socket(&state);
    network_protocol* protocol = new network_server_shutdown_protocol(&state.protocol_destroy_count);
    network_multiplexer_context_t* handle = nullptr;
    socket_t client = INVALID_SOCKET;
    network_session* retained_session = nullptr;
    network_server_close_retry_thread_state close_thread_state(&server, &handle, &state);
    bool closer_started = false;
    bool session_operation_pinned = false;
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
        valid = (INVALID_SOCKET != client);
    }
    if (valid) {
        critical_section_guard critical_guard_0(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_0);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return 1 == state.connect_callback_count.load(); });
    }
    if (valid) {
        valid = (1 == ::send(client, "P", 1, 0));
    }
    if (valid) {
        critical_section_guard critical_guard_1(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard_1);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.read_callback_entered; });
        retained_session = state.read_session;
    }
    valid = valid && (nullptr != retained_session);

    /*
     * Hold only the Session operation pin. The first close transfers the
     * Manager reference into its persistent retirement batch and then fails
     * at the post-callback test boundary. A retry must keep that same batch
     * so its Linux per-Session drain cannot be skipped.
     */
    if (valid) {
        network_session_lifecycle_test_access::pin_io_operation(retained_session);
        session_operation_pinned = true;
        ret = network_server_test_access::set_close_retirement_test_hook(handle, network_server_close_retry_test_hook, &retry_state);
        valid = (errorcode_t::success == ret);
    }
    if (valid) {
        ret = server.close(handle);
        valid = (errorcode_t::unexpected == ret) && (nullptr != handle) && (1 == retry_state.calls.load()) && (1 == state.disconnect_callback_count.load()) &&
                (0 == state.accepted_context_close_count.load());
    }

    if (valid) {
        hotplace::thread closer(network_server_close_retry_thread, &close_thread_state);
        ret = closer.start();
        closer_started = (errorcode_t::success == ret);
        valid = valid && closer_started;
        if (closer_started) {
            valid = valid && (errorcode_t::success == close_thread_state.started.wait(5000));
            critical_section_guard critical_guard(state.lock, false);
            std::unique_lock<critical_section_guard> guard(critical_guard);
            bool completed_early = state.changed.wait_for(guard, std::chrono::milliseconds(100), [&]() { return close_thread_state.close_completed.load(); });
            valid = valid && (false == completed_early) && (0 == state.accepted_context_close_count.load());
            guard.unlock();
            if (session_operation_pinned) {
                network_session_lifecycle_test_access::complete_io_operation(retained_session);
                session_operation_pinned = false;
            }
            return_t join_ret = closer.join();
            return_t close_thread_result = errorcode_t::unexpected;
            valid = valid && (errorcode_t::success == join_ret) && closer.get_result(&close_thread_result) && (errorcode_t::success == close_thread_result);
        }
    }

    if (session_operation_pinned) {
        network_session_lifecycle_test_access::complete_io_operation(retained_session);
        session_operation_pinned = false;
    }
    if (closer_started) {
        if (errorcode_t::success == (return_t)close_thread_state.close_result.load()) {
            handle = nullptr;
        }
        valid = valid && close_thread_state.close_completed.load() && (errorcode_t::success == (return_t)close_thread_state.close_result.load());
    }

    if (retained_session) {
        retained_session->release();
        retained_session = nullptr;
    }
    if (nullptr != handle) {
        return_t close_ret = server.close(handle);
        handle = nullptr;
        valid = valid && (errorcode_t::success == close_ret);
    }

    network_server_shutdown_close_client(client);
    valid = valid && (2 == retry_state.calls.load()) && (1 == state.disconnect_callback_count.load()) && (1 == state.accepted_context_close_count.load()) &&
            (1 == state.listener_close_count.load());
    int protocol_release = protocol->release();
    valid = valid && (0 == protocol_release) && (1 == state.protocol_destroy_count.load());
    server_socket->release();
    valid = valid && (1 == state.server_socket_destroy_count.load());

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "a close retry retains the Session drain set until an in-flight Linux Session operation completes");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}
#endif

static return_t test_network_server_final_multiplexer_close_is_retryable() {
    network_server_shutdown_test_state state;
    network_server server;
    network_server_shutdown_test_socket* server_socket = new network_server_shutdown_test_socket(&state);
    network_multiplexer_context_t* handle = nullptr;
    io::multiplexer_operation_lease operation_lease;
    bool caller_reference = true;
    bool valid = true;

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_server_shutdown_callback, &state);
    valid = (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port.load());

    if (valid) {
        ret = network_server_test_access::acquire_close_test_operation_lease(handle, &operation_lease);
        valid = (errorcode_t::success == ret) && operation_lease.valid();
    }
    if (valid) {
        ret = server.close(handle);
        if (errorcode_t::success == ret) {
            handle = nullptr;
        }
        valid =
            (errorcode_t::invalid_context == ret) && (nullptr != handle) && (1 == state.listener_close_count.load()) && (0 == state.server_socket_destroy_count.load());
    }

    if (caller_reference) {
        int remaining = server_socket->release();
        caller_reference = false;
        valid = valid && (1 == remaining) && (0 == state.server_socket_destroy_count.load());
    }

    operation_lease.reset();
    if (nullptr != handle) {
        ret = server.close(handle);
        if (errorcode_t::success == ret) {
            handle = nullptr;
        }
        valid = valid && (errorcode_t::success == ret);
    }

    valid = valid && (nullptr == handle) && (1 == state.listener_close_count.load()) && (1 == state.server_socket_destroy_count.load());

    if (nullptr != handle) {
        operation_lease.reset();
        server.close(handle);
        handle = nullptr;
    }
    if (caller_reference) {
        server_socket->release();
    }

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "Network Server retains its Context and Adapter reference when final Multiplexer close is busy, then completes teardown on retry");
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

void testcase_network_server_close_retry() {
    _test_case.begin("network server close retry");
    test_network_server_listener_close_failure_is_retryable();
    test_network_server_close_retry_does_not_redeliver_disconnect();
#if defined __linux__
    test_network_server_close_retry_preserves_session_drain_set();
#endif
    test_network_server_final_multiplexer_close_is_retryable();
    test_network_server_final_resource_teardown();
}
