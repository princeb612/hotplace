/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file testcase_network_server_worker_lifecycle.cpp
 * @desc Worker startup, stop/join, signal failure, and Server close races.
 *
 * Scenario progression:
 *   1. Check critical-section guard try-lock and reacquisition semantics.
 *   2. Exercise signalwait_threads capacity, ready-worker reaping, and join.
 *   3. Verify failed stop/signal operations can be retried and remain idempotent.
 *   4. Verify callback errors and fail-fast policy still reap worker resources.
 *   5. Inject Producer/Consumer startup and stop failures and retry Server close.
 *   6. Race close against Producer/Consumer startup and verify admission and
 *      listener retirement wait for the startup boundary to settle.
 *
 * Native Worker startup is deliberately paused by test hooks in race cases;
 * this makes the ordering deterministic instead of relying on scheduler timing.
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

/*
 * Scenario: Producer or Consumer startup is paused inside the native-start test hook.
 * Action: a separate Hotplace thread requests close while startup admission is held.
 * Expected: listener retirement cannot pass the startup boundary; after the hook
 * returns and the Worker is created, close joins it and releases the listener once.
 */
struct network_server_close_start_race_state {
    critical_section lock;
    std::condition_variable_any changed;
    semaphore delay;
    network_server_shutdown_test_state* server_state;
    network_server* server;
    network_multiplexer_context_t** handle;
    bool start_entered;
    std::atomic<bool> close_started;
    std::atomic<bool> close_completed;
    std::atomic<bool> close_waited_for_start;
    std::atomic<int32_t> close_result;

    network_server_close_start_race_state(network_server_shutdown_test_state* state, network_server* server_object, network_multiplexer_context_t** context_handle)
        : server_state(state),
          server(server_object),
          handle(context_handle),
          start_entered(false),
          close_started(false),
          close_completed(false),
          close_waited_for_start(false),
          close_result((int32_t)errorcode_t::unexpected) {}
};

static return_t network_server_close_start_race_hook(void* parameter) {
    network_server_close_start_race_state* state = static_cast<network_server_close_start_race_state*>(parameter);
    if (nullptr == state) {
        return errorcode_t::invalid_parameter;
    }

    critical_section_guard lock(state->lock, false);
    std::unique_lock<critical_section_guard> guard(lock);
    state->start_entered = true;
    state->changed.notify_all();
    bool close_started = state->changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state->close_started.load(); });
    if (false == close_started) {
        return errorcode_t::unexpected;
    }

    guard.unlock();
    state->delay.wait(50);
    bool listener_close_entered = state->server_state && state->server_state->listener_close_entered_atomic.load();
    bool close_blocked = (false == listener_close_entered);
    state->close_waited_for_start.store(close_blocked);
    return close_blocked ? static_cast<return_t>(errorcode_t::success) : static_cast<return_t>(errorcode_t::unexpected);
}

static return_t network_server_close_start_race_thread(void* parameter) {
    network_server_close_start_race_state* state = static_cast<network_server_close_start_race_state*>(parameter);
    if ((nullptr == state) || (nullptr == state->server) || (nullptr == state->handle) || (nullptr == *state->handle)) {
        return errorcode_t::invalid_parameter;
    }

    {
        critical_section_guard lock(state->lock, false);
        std::unique_lock<critical_section_guard> guard(lock);
        bool start_entered = state->changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state->start_entered; });
        if (false == start_entered) {
            state->close_result.store((int32_t)errorcode_t::unexpected);
            state->close_completed.store(true);
            state->changed.notify_all();
            return errorcode_t::unexpected;
        }
    }

    state->close_started.store(true);
    state->changed.notify_all();
    return_t close_ret = state->server->close(*state->handle);
    state->close_result.store((int32_t)close_ret);
    state->close_completed.store(true);
    state->changed.notify_all();
    return close_ret;
}

struct network_server_producer_signal_test_state {
    std::atomic<int> calls;
    network_server_producer_signal_test_state() : calls(0) {}
};

static return_t network_server_producer_signal_fail_once(void* parameter) {
    network_server_producer_signal_test_state* state = static_cast<network_server_producer_signal_test_state*>(parameter);
    return (0 == state->calls.fetch_add(1)) ? errorcode_t::unexpected : errorcode_t::success;
}

struct network_server_consumer_signal_test_state {
    std::atomic<int> calls;
    network_server_consumer_signal_test_state() : calls(0) {}
};

static return_t network_server_consumer_signal_fail_once(void* parameter) {
    network_server_consumer_signal_test_state* state = static_cast<network_server_consumer_signal_test_state*>(parameter);
    return (0 == state->calls.fetch_add(1)) ? errorcode_t::unexpected : errorcode_t::success;
}

static return_t test_network_server_close_retries_after_producer_signal_failure() {
    network_server_shutdown_test_state state;
    network_server_producer_signal_test_state signal_state;
    network_server server;
    network_server_shutdown_test_socket* server_socket = new network_server_shutdown_test_socket(&state);
    network_multiplexer_context_t* handle = nullptr;
    socket_t client_socket = INVALID_SOCKET;
    bool caller_reference = true;
    bool valid = true;

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_server_shutdown_callback, &state);
    valid = valid && (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port.load());

    if (valid) {
        ret = network_server_test_access::set_producer_signal_test_hook(handle, network_server_producer_signal_fail_once, &signal_state);
        valid = valid && (errorcode_t::success == ret);
    }
    if (valid) {
        ret = server.event_loop_run(handle, 1);
        valid = valid && (errorcode_t::success == ret);
    }
    if (valid) {
        client_socket = hotplace::net::network_server_shutdown_connect(state.port.load());
        valid = valid && (INVALID_SOCKET != client_socket);
    }
    if (valid) {
        critical_section_guard critical_guard(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard);
        bool producer_dispatched = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return 1 == state.connect_callback_count.load(); });
        valid = valid && producer_dispatched;
    }
    if (valid) {
        ret = server.close(handle);
        if (errorcode_t::success == ret) {
            handle = nullptr;
        }
        valid = valid && (errorcode_t::unexpected == ret) && (nullptr != handle) && (1 == signal_state.calls.load()) && (1 == state.listener_close_count.load()) &&
                (0 == state.server_socket_destroy_count.load());
    }

    if (caller_reference) {
        /*
         * The loopback connection has been accepted and its Session is retained
         * by the shutdown retirement batch after the first close attempt. The
         * caller release therefore leaves both the Server Context and the
         * retiring Session references alive; only premature destruction is
         * forbidden at this boundary.
         */
        int remaining = server_socket->release();
        caller_reference = false;
        valid = valid && (remaining >= 1) && (0 == state.server_socket_destroy_count.load());
        if (0 == remaining) {
            handle = nullptr;
        }
    }

    if (nullptr != handle) {
        ret = server.close(handle);
        if (errorcode_t::success == ret) {
            handle = nullptr;
        }
        valid = valid && (errorcode_t::success == ret) && (nullptr == handle) && (2 == signal_state.calls.load());
    }

    if (nullptr != handle) {
        ret = server.close(handle);
        if (errorcode_t::success == ret) {
            handle = nullptr;
        }
    }

    valid = valid && (nullptr == handle) && (false == caller_reference) && (1 == state.listener_close_count.load()) && (1 == state.server_socket_destroy_count.load());
    hotplace::net::network_server_shutdown_close_client(client_socket);

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "a failed Producer stop request retains the event-loop Worker and Server Context; a later close retry breaks, joins, and completes teardown");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_server_close_retries_after_consumer_signal_failure() {
    network_server_shutdown_test_state state;
    network_server_consumer_signal_test_state signal_state;
    network_server server;
    network_server_shutdown_test_socket* server_socket = new network_server_shutdown_test_socket(&state);
    network_multiplexer_context_t* handle = nullptr;
    bool caller_reference = true;
    bool valid = true;

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_server_shutdown_callback, &state);
    valid = valid && (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port.load());

    if (valid) {
        ret = server.consumer_loop_run(handle, 1);
        valid = valid && (errorcode_t::success == ret);
    }
    if (valid) {
        ret = server.event_loop_run(handle, 1);
        valid = valid && (errorcode_t::success == ret);
    }
    if (valid) {
        ret = network_server_test_access::set_consumer_signal_test_hook(handle, network_server_consumer_signal_fail_once, &signal_state);
        valid = valid && (errorcode_t::success == ret);
    }

    if (valid) {
        ret = server.close(handle);
        if (errorcode_t::success == ret) {
            handle = nullptr;
        }
        valid = valid && (errorcode_t::unexpected == ret) && (nullptr != handle) && (1 == signal_state.calls.load()) && (1 == state.listener_close_count.load()) &&
                (0 == state.server_socket_destroy_count.load());
    }

    if (caller_reference) {
        int remaining = server_socket->release();
        caller_reference = false;
        valid = valid && (1 == remaining) && (0 == state.server_socket_destroy_count.load());
        if (0 == remaining) {
            handle = nullptr;
        }
    }

    if (nullptr != handle) {
        ret = server.close(handle);
        if (errorcode_t::success == ret) {
            handle = nullptr;
        }
        valid = valid && (errorcode_t::success == ret) && (nullptr == handle) && (2 == signal_state.calls.load());
    }

    if (nullptr != handle) {
        ret = server.close(handle);
        if (errorcode_t::success == ret) {
            handle = nullptr;
        }
    }

    valid = valid && (nullptr == handle) && (false == caller_reference) && (1 == state.listener_close_count.load()) && (1 == state.server_socket_destroy_count.load());

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "a Consumer stop-signal failure leaves its Worker and Server Context owned; a later close retry signals, joins, and completes teardown");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

#if defined _WIN32 || defined _WIN64
static return_t test_network_server_event_loop_partial_worker_start_is_retryable() {
    network_server_shutdown_test_state state;
    network_server server;
    network_server_shutdown_test_socket* server_socket = new network_server_shutdown_test_socket(&state);
    network_multiplexer_context_t* handle = nullptr;
    server_conf conf;
    conf.set(netserver_config_t::serverconf_concurrent_network, 2).set(netserver_config_t::serverconf_concurrent_consume, 1);
    thread_start_test_state start_state(2);

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, &conf, network_server_shutdown_callback, &state);
    bool valid = (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port.load());

    if (valid) {
        hotplace::thread_test_access::set_start_test_hook(thread_start_test_hook, &start_state);
        ret = server.event_loop_run(handle, 2);
        valid = (errorcode_t::failed == ret) && (2 == start_state.calls);
    }

    /*
     * The first Producer remains owned after the second start fails. A
     * subsequent additive start fills the remaining slot; close() must then
     * drain both Workers before releasing the Context.
     */
    if (valid) {
        ret = server.event_loop_run(handle, 1);
        hotplace::thread_test_access::set_start_test_hook(nullptr, nullptr);
        valid = (errorcode_t::success == ret) && (3 == start_state.calls);
    } else {
        hotplace::thread_test_access::set_start_test_hook(nullptr, nullptr);
    }

    if (nullptr != handle) {
        return_t close_ret = server.close(handle);
        handle = nullptr;
        valid = valid && (errorcode_t::success == close_ret);
    }
    int socket_release = server_socket->release();
    valid = valid && (0 == socket_release) && (1 == state.server_socket_destroy_count.load()) && (1 == state.listener_close_count.load());

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "a failed second Producer start preserves the first Worker; a later Event Loop start fills the remaining capacity and both Workers can be joined");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

#endif  // IOCP supports the multi-Producer partial-start scenario.

static return_t test_network_server_consumer_partial_worker_start_is_retryable() {
    network_server_shutdown_test_state state;
    network_server server;
    network_server_shutdown_test_socket* server_socket = new network_server_shutdown_test_socket(&state);
    network_multiplexer_context_t* handle = nullptr;
    server_conf conf;
    conf.set(netserver_config_t::serverconf_concurrent_network, 1).set(netserver_config_t::serverconf_concurrent_consume, 2);
    thread_start_test_state start_state(2);

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, &conf, network_server_shutdown_callback, &state);
    bool valid = (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port.load());

    if (valid) {
        hotplace::thread_test_access::set_start_test_hook(thread_start_test_hook, &start_state);
        ret = server.consumer_loop_run(handle, 2);
        valid = (errorcode_t::failed == ret) && (2 == start_state.calls);
    }

    /*
     * The first Consumer remains owned after the second start fails. A
     * subsequent additive start fills the remaining slot; close() must then
     * drain both retained Workers before releasing the Context.
     */
    if (valid) {
        ret = server.consumer_loop_run(handle, 1);
        hotplace::thread_test_access::set_start_test_hook(nullptr, nullptr);
        valid = (errorcode_t::success == ret) && (3 == start_state.calls);
    } else {
        hotplace::thread_test_access::set_start_test_hook(nullptr, nullptr);
    }

    if (nullptr != handle) {
        return_t close_ret = server.close(handle);
        handle = nullptr;
        valid = valid && (errorcode_t::success == close_ret);
    }
    int socket_release = server_socket->release();
    valid = valid && (0 == socket_release) && (1 == state.server_socket_destroy_count.load()) && (1 == state.listener_close_count.load());

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "a failed second Consumer start preserves the first Worker; a later Consumer start fills the remaining capacity and both Workers can be joined");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_server_close_races_producer_start() {
    network_server_shutdown_test_state state;
    network_server server;
    network_server_shutdown_test_socket* server_socket = new network_server_shutdown_test_socket(&state);
    network_multiplexer_context_t* handle = nullptr;
    bool valid = true;

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_server_shutdown_callback, &state);
    valid = valid && (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port.load());

    if (valid) {
        network_server_close_start_race_state race_state(&state, &server, &handle);
        hotplace::thread closer(network_server_close_start_race_thread, &race_state);
        ret = closer.start();
        valid = (errorcode_t::success == ret);
        if (valid) {
            hotplace::thread_test_access::set_start_test_hook(network_server_close_start_race_hook, &race_state);
            ret = server.event_loop_run(handle, 1);
            hotplace::thread_test_access::set_start_test_hook(nullptr, nullptr);
            valid = (errorcode_t::success == ret);
            return_t join_ret = closer.join();
            valid = valid && (errorcode_t::success == join_ret);
        }
        return_t close_thread_result = errorcode_t::unexpected;
        valid = valid && closer.get_result(&close_thread_result) && (errorcode_t::success == close_thread_result);

        if (race_state.close_completed.load() && (errorcode_t::success == (return_t)race_state.close_result.load())) {
            handle = nullptr;
        }
        valid =
            valid && race_state.close_waited_for_start.load() && race_state.close_completed.load() && (errorcode_t::success == (return_t)race_state.close_result.load());
    }

    if (nullptr != handle) {
        return_t close_ret = server.close(handle);
        handle = nullptr;
        valid = valid && (errorcode_t::success == close_ret);
    }
    valid = valid && (1 == state.listener_close_count.load());
    int socket_release = server_socket->release();
    valid = valid && (0 == socket_release) && (1 == state.server_socket_destroy_count.load());

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "close overlaps a paused Producer start, waits for startup admission to finish, then joins the created Worker");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_server_close_races_consumer_start() {
    network_server_shutdown_test_state state;
    network_server server;
    network_server_shutdown_test_socket* server_socket = new network_server_shutdown_test_socket(&state);
    network_multiplexer_context_t* handle = nullptr;
    bool valid = true;

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_server_shutdown_callback, &state);
    valid = valid && (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port.load());

    if (valid) {
        network_server_close_start_race_state race_state(&state, &server, &handle);
        hotplace::thread closer(network_server_close_start_race_thread, &race_state);
        ret = closer.start();
        valid = (errorcode_t::success == ret);
        if (valid) {
            hotplace::thread_test_access::set_start_test_hook(network_server_close_start_race_hook, &race_state);
            ret = server.consumer_loop_run(handle, 1);
            hotplace::thread_test_access::set_start_test_hook(nullptr, nullptr);
            valid = (errorcode_t::success == ret);
            return_t join_ret = closer.join();
            valid = valid && (errorcode_t::success == join_ret);
        }
        return_t close_thread_result = errorcode_t::unexpected;
        valid = valid && closer.get_result(&close_thread_result) && (errorcode_t::success == close_thread_result);

        if (race_state.close_completed.load() && (errorcode_t::success == (return_t)race_state.close_result.load())) {
            handle = nullptr;
        }
        valid =
            valid && race_state.close_waited_for_start.load() && race_state.close_completed.load() && (errorcode_t::success == (return_t)race_state.close_result.load());
    }

    if (nullptr != handle) {
        return_t close_ret = server.close(handle);
        handle = nullptr;
        valid = valid && (errorcode_t::success == close_ret);
    }
    valid = valid && (1 == state.listener_close_count.load());
    int socket_release = server_socket->release();
    valid = valid && (0 == socket_release) && (1 == state.server_socket_destroy_count.load());

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "close overlaps a paused Consumer start, waits for startup admission to finish, then joins the created Worker");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

struct signalwait_threads_gate_state {
    semaphore stop;
    semaphore completed;
    semaphore delay;
    std::atomic<int> stop_signals;
    std::atomic<int> stop_failures;
    std::atomic<bool> block_worker;
    signalwait_threads* workers;
    signalwait_threads_gate_state() : stop_signals(0), stop_failures(0), block_worker(false), workers(nullptr) {}
};

static return_t signalwait_threads_blocking_worker(void* parameter) {
    signalwait_threads_gate_state* state = static_cast<signalwait_threads_gate_state*>(parameter);
    state->stop.wait((unsigned)-1);
    state->completed.signal();
    return errorcode_t::success;
}

static return_t signalwait_threads_stop_one(void* parameter) {
    signalwait_threads_gate_state* state = static_cast<signalwait_threads_gate_state*>(parameter);
    ++state->stop_signals;
    return state->stop.signal();
}

static return_t signalwait_threads_fail_once_then_stop(void* parameter) {
    signalwait_threads_gate_state* state = static_cast<signalwait_threads_gate_state*>(parameter);
    ++state->stop_signals;
    if (0 == state->stop_failures.fetch_add(1)) {
        return errorcode_t::unexpected;
    }
    return state->stop.signal();
}

static return_t signalwait_threads_stop_then_fail(void* parameter) {
    signalwait_threads_gate_state* state = static_cast<signalwait_threads_gate_state*>(parameter);
    ++state->stop_signals;
    return_t ret = state->stop.signal();
    if (errorcode_t::success != ret) {
        return ret;
    }
    for (size_t i = 0; (i < 1000) && state->workers->active(); ++i) {
        state->delay.wait(1);
    }
    return errorcode_t::unexpected;
}

static return_t signalwait_threads_failing_worker(void* parameter) {
    signalwait_threads_gate_state* state = static_cast<signalwait_threads_gate_state*>(parameter);
    state->completed.signal();
    return errorcode_t::unexpected;
}

static return_t signalwait_threads_selective_worker(void* parameter) {
    signalwait_threads_gate_state* state = static_cast<signalwait_threads_gate_state*>(parameter);
    if (state->block_worker.load()) {
        state->stop.wait((unsigned)-1);
    }
    state->completed.signal();
    return errorcode_t::success;
}

static return_t signalwait_threads_immediate_worker(void* parameter) {
    signalwait_threads_gate_state* state = static_cast<signalwait_threads_gate_state*>(parameter);
    state->completed.signal();
    return errorcode_t::success;
}

static return_t test_signalwait_threads_start_failure_is_retryable() {
    signalwait_threads_gate_state state;
    signalwait_threads workers;
    thread_start_test_state start_state(1);
    bool valid = (errorcode_t::success == workers.set(1, signalwait_threads_immediate_worker, signalwait_threads_stop_one, &state));

    hotplace::thread_test_access::set_start_test_hook(thread_start_test_hook, &start_state);
    return_t failed_start = workers.create();
    hotplace::thread_test_access::set_start_test_hook(nullptr, nullptr);

    valid = valid && (errorcode_t::failed == failed_start) && (1 == start_state.calls) && (0 == workers.running()) && (0 == workers.active());
    return_t retry_start = workers.create();
    valid = valid && (errorcode_t::success == retry_start);
    valid = valid && (errorcode_t::success == state.completed.wait(1000));
    return_t shutdown = workers.signal_and_wait_all();
    valid = valid && (errorcode_t::success == shutdown) && (0 == workers.running());

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "a failed native thread start removes its unstarted Worker record and allows a later retry");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}
static return_t test_signalwait_threads_capacity_and_signal_join() {
    signalwait_threads_gate_state state;
    signalwait_threads workers;
    bool valid = (errorcode_t::success == workers.set(2, signalwait_threads_blocking_worker, signalwait_threads_stop_one, &state));
    valid = valid && (errorcode_t::success == workers.create());
    valid = valid && (errorcode_t::success == workers.create());
    valid = valid && (errorcode_t::max_reached == workers.create());
    return_t first_join = workers.join();
    valid = valid && (errorcode_t::success == first_join) && (1 == workers.active()) && (1 == workers.running()) && (1 == state.stop_signals.load());
    return_t shutdown = workers.signal_and_wait_all();
    valid = valid && (errorcode_t::success == shutdown) && (0 == workers.active()) && (0 == workers.running()) && (2 == state.stop_signals.load());
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "signalwait_threads enforces the configured active-worker limit and stops exactly one worker per join signal");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_signalwait_threads_reaps_completed_worker_without_extra_signal() {
    signalwait_threads_gate_state state;
    signalwait_threads workers;
    bool valid = (errorcode_t::success == workers.set(1, signalwait_threads_immediate_worker, signalwait_threads_stop_one, &state));
    valid = valid && (errorcode_t::success == workers.create());
    valid = valid && (errorcode_t::success == state.completed.wait(1000));
    for (size_t i = 0; (i < 1000) && workers.active(); ++i) {
        state.delay.wait(1);
    }
    valid = valid && (0 == workers.active()) && (1 == workers.running());
    return_t join_ret = workers.join();
    valid = valid && (errorcode_t::success == join_ret) && (0 == workers.running()) && (0 == state.stop_signals.load());
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "joining an already completed worker reaps it without sending a duplicate termination signal");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_signalwait_threads_prefers_ready_worker_before_signaling() {
    signalwait_threads_gate_state state;
    signalwait_threads workers;
    bool valid = (errorcode_t::success == workers.set(2, signalwait_threads_selective_worker, signalwait_threads_stop_one, &state));
    valid = valid && (errorcode_t::success == workers.create());
    valid = valid && (errorcode_t::success == state.completed.wait(1000));
    for (size_t i = 0; (i < 1000) && workers.active(); ++i) {
        state.delay.wait(1);
    }
    valid = valid && (0 == workers.active()) && (1 == workers.running());

    state.block_worker.store(true);
    valid = valid && (errorcode_t::success == workers.create());
    valid = valid && (1 == workers.active()) && (2 == workers.running());
    return_t reap_ret = workers.join();
    valid = valid && (errorcode_t::success == reap_ret) && (1 == workers.active()) && (1 == workers.running()) && (0 == state.stop_signals.load());

    return_t shutdown = workers.signal_and_wait_all();
    valid = valid && (errorcode_t::success == shutdown) && (0 == workers.active()) && (0 == workers.running()) && (1 == state.stop_signals.load());
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "signalwait_threads reaps ready Workers before sending a termination signal to a still-active Worker");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_signalwait_threads_retries_failed_stop_and_is_idempotent() {
    signalwait_threads_gate_state state;
    signalwait_threads workers;
    bool valid = (errorcode_t::success == workers.set(1, signalwait_threads_blocking_worker, signalwait_threads_fail_once_then_stop, &state));
    valid = valid && (errorcode_t::success == workers.create());

    return_t first_stop = workers.signal_and_wait_all();
    valid = valid && (errorcode_t::unexpected == first_stop) && (1 == workers.running()) && (1 == state.stop_signals.load());

    return_t retry_stop = workers.signal_and_wait_all();
    valid = valid && (errorcode_t::success == retry_stop) && (0 == workers.running()) && (2 == state.stop_signals.load());

    return_t repeated_stop = workers.signal_and_wait_all();
    valid = valid && (errorcode_t::success == repeated_stop) && (0 == workers.running()) && (2 == state.stop_signals.load());

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "failed stop can be retried and repeated shutdown after all Workers are reaped is idempotent");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_signalwait_threads_reaps_worker_after_stop_callback_error() {
    signalwait_threads_gate_state state;
    signalwait_threads workers;
    state.workers = &workers;
    bool valid = (errorcode_t::success == workers.set(1, signalwait_threads_blocking_worker, signalwait_threads_stop_then_fail, &state));
    valid = valid && (errorcode_t::success == workers.create());

    return_t join_ret = workers.join();
    valid = valid && (errorcode_t::success == join_ret) && (0 == workers.running()) && (1 == state.stop_signals.load());

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "a completed Worker is reaped when its stop callback reports an error after the Worker exits");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_signalwait_threads_fail_fast() {
    signalwait_threads_gate_state state;
    signalwait_threads workers;
    bool valid = (errorcode_t::success == workers.set(1, signalwait_threads_failing_worker, signalwait_threads_stop_one, &state));
    valid = valid && (errorcode_t::success == workers.create());
    valid = valid && (errorcode_t::success == state.completed.wait(1000));
    for (size_t i = 0; (i < 1000) && workers.active(); ++i) {
        state.delay.wait(1);
    }
    return_t join_ret = workers.join();
    return_t replacement_ret = workers.create();
    valid = valid && (errorcode_t::unexpected == join_ret) && (errorcode_t::invalid_context == replacement_ret) && (0 == workers.running()) &&
            (0 == state.stop_signals.load());
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "signalwait_threads reports a failed Worker and refuses automatic replacement");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_critical_section_guard_try_lock() {
    critical_section lock;
    critical_section_guard guard(lock, false);

    const bool acquired = guard.try_enter();
    const bool owns_lock = guard.owns_lock();
    const bool duplicate_rejected = (false == guard.try_enter());
    guard.unlock();
    const bool released = (false == guard.owns_lock());
    guard.lock();
    const bool reacquired = guard.owns_lock();

    const bool valid = acquired && owns_lock && duplicate_rejected && released && reacquired;
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "critical_section_guard supports deferred try-enter, explicit unlock, and subsequent blocking reacquisition");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

void testcase_network_server_worker_lifecycle() {
    _test_case.begin("network server worker lifecycle");
    test_critical_section_guard_try_lock();
    test_signalwait_threads_capacity_and_signal_join();
    test_signalwait_threads_reaps_completed_worker_without_extra_signal();
    test_signalwait_threads_prefers_ready_worker_before_signaling();
    test_signalwait_threads_retries_failed_stop_and_is_idempotent();
    test_signalwait_threads_reaps_worker_after_stop_callback_error();
    test_signalwait_threads_fail_fast();
    test_signalwait_threads_start_failure_is_retryable();
    test_network_server_close_retries_after_producer_signal_failure();
    test_network_server_close_retries_after_consumer_signal_failure();
#if defined _WIN32 || defined _WIN64
    test_network_server_event_loop_partial_worker_start_is_retryable();
#endif
    test_network_server_consumer_partial_worker_start_is_retryable();
    test_network_server_close_races_producer_start();
    test_network_server_close_races_consumer_start();
}
