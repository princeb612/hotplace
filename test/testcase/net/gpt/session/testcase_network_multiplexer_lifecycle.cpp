/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file testcase_network_multiplexer_lifecycle.cpp
 * @desc Multiplexer callback admission, operation leases, and repeated UDP start.
 *
 * Scenario progression:
 *   1. On Linux, verify epoll callback registration and concurrent interest/unbind
 *      operations are serialized without invoking callbacks under the wrong lock.
 *   2. On Windows, verify a late IOCP Event Loop entry can drain a queued
 *      completion while shutdown is in progress, but is rejected after drain.
 *   3. Verify Controller pending-break state is consumed at the intended loop
 *      boundary and does not leak into a later run.
 *   4. Verify operation leases keep the Multiplexer context alive until the
 *      final asynchronous operation releases it.
 *   5. Verify repeated UDP server start/stop does not retain stale lifecycle state.
 *
 * The platform-specific tests exercise epoll and IOCP separately; the shared
 * lease/controller cases cover the common Multiplexer lifecycle contract.
 * Each scenario owns its own Multiplexer or Server fixture.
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

#include "../network_server_loopback.hpp"
#include "../network_session_test_support.hpp"

#if defined __linux__
struct multiplexer_epoll_dispatch_test_state {
    multiplexer_epoll* mplexer;
    multiplexer_context_t* context;
    handle_t eventsource;
    semaphore callback_entered;
    semaphore callback_release;
    semaphore interest_done;
    semaphore unbind_done;
    semaphore bind_done;
    std::atomic<bool> callback_waited;
    std::atomic<bool> self_unbind;
    std::atomic<int32_t> interest_result;
    std::atomic<int32_t> unbind_result;
    std::atomic<int32_t> bind_result;
    std::atomic<int32_t> self_unbind_result;

    multiplexer_epoll_dispatch_test_state(multiplexer_epoll* multiplexer, multiplexer_context_t* multiplexer_context, handle_t socket)
        : mplexer(multiplexer),
          context(multiplexer_context),
          eventsource(socket),
          callback_waited(false),
          self_unbind(false),
          interest_result((int32_t)errorcode_t::unexpected),
          unbind_result((int32_t)errorcode_t::unexpected),
          bind_result((int32_t)errorcode_t::unexpected),
          self_unbind_result((int32_t)errorcode_t::unexpected) {}
};

static return_t multiplexer_epoll_dispatch_test_callback(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* parameter) {
    (void)callback_control;
    multiplexer_epoll_dispatch_test_state* state = static_cast<multiplexer_epoll_dispatch_test_state*>(parameter);
    if ((nullptr == state) || (nullptr == data_array) || (data_count < 2)) {
        return errorcode_t::invalid_parameter;
    }
    if ((multiplexer_event_type_t::mux_read == type) && (false == state->callback_waited.exchange(true))) {
        char value = 0;
        ::recv((int)(long)data_array[1], &value, sizeof(value), 0);
        if (state->self_unbind.load()) {
            return_t unbind_ret = state->mplexer->unbind(state->context, state->eventsource, state);
            state->self_unbind_result.store((int32_t)unbind_ret);
        }
        state->callback_entered.signal();
        return state->callback_release.wait(5000);
    }
    return errorcode_t::success;
}

static return_t multiplexer_epoll_dispatch_worker(void* parameter) {
    multiplexer_epoll_dispatch_test_state* state = static_cast<multiplexer_epoll_dispatch_test_state*>(parameter);
    if (nullptr == state) {
        return errorcode_t::invalid_parameter;
    }
    return state->mplexer->event_loop_run(state->context, multiplexer_epoll_dispatch_test_callback, state);
}

static return_t multiplexer_epoll_interest_worker(void* parameter) {
    multiplexer_epoll_dispatch_test_state* state = static_cast<multiplexer_epoll_dispatch_test_state*>(parameter);
    if (nullptr == state) {
        return errorcode_t::invalid_parameter;
    }
    return_t ret = state->mplexer->set_write_interest(state->context, state->eventsource, state, false);
    state->interest_result.store((int32_t)ret);
    state->interest_done.signal();
    return ret;
}

static return_t multiplexer_epoll_unbind_worker(void* parameter) {
    multiplexer_epoll_dispatch_test_state* state = static_cast<multiplexer_epoll_dispatch_test_state*>(parameter);
    if (nullptr == state) {
        return errorcode_t::invalid_parameter;
    }
    return_t ret = state->mplexer->unbind(state->context, state->eventsource, state);
    state->unbind_result.store((int32_t)ret);
    state->unbind_done.signal();
    return ret;
}

static return_t multiplexer_epoll_bind_worker(void* parameter) {
    multiplexer_epoll_dispatch_test_state* state = static_cast<multiplexer_epoll_dispatch_test_state*>(parameter);
    if (nullptr == state) {
        return errorcode_t::invalid_parameter;
    }
    return_t ret = state->mplexer->bind(state->context, state->eventsource, state);
    state->bind_result.store((int32_t)ret);
    state->bind_done.signal();
    return ret;
}

static return_t test_multiplexer_epoll_callback_registration_lock() {
    int sockets[2] = {-1, -1};
    multiplexer_epoll mplexer;
    multiplexer_context_t* context = nullptr;
    bool valid = (0 == ::socketpair(AF_UNIX, SOCK_STREAM, 0, sockets));
    if (valid) {
        valid = (errorcode_t::success == mplexer.open(&context, 16)) && (nullptr != context);
    }

    bool bound = false;
    bool event_started = false;
    bool interest_started = false;
    bool unbind_started = false;
    bool bind_started = false;
    bool callback_entered = false;
    bool interest_before_release = false;
    bool unbind_waited_for_callback = false;
    bool unbind_after_release = false;
    bool bind_after_unbind = false;
    multiplexer_epoll_dispatch_test_state state(&mplexer, context, (handle_t)sockets[0]);

    if (valid) {
        return_t bind_ret = mplexer.bind(context, state.eventsource, &state);
        bound = (errorcode_t::success == bind_ret);
        valid = bound;
    }
    hotplace::thread event_worker(multiplexer_epoll_dispatch_worker, &state);
    if (valid) {
        event_started = (errorcode_t::success == event_worker.start());
        valid = event_started;
    }
    if (valid) {
        const char value = 'x';
        valid = (1 == ::send(sockets[1], &value, sizeof(value), 0));
    }
    if (valid) {
        callback_entered = (errorcode_t::success == state.callback_entered.wait(5000));
        valid = callback_entered;
    }

    hotplace::thread interest_worker(multiplexer_epoll_interest_worker, &state);
    if (valid) {
        interest_started = (errorcode_t::success == interest_worker.start());
        valid = interest_started;
    }
    if (interest_started) {
        interest_before_release = (errorcode_t::success == state.interest_done.wait(1000));
    }

    hotplace::thread unbind_worker(multiplexer_epoll_unbind_worker, &state);
    if (interest_before_release) {
        unbind_started = (errorcode_t::success == unbind_worker.start());
        valid = valid && unbind_started;
    }
    if (unbind_started) {
        unbind_waited_for_callback = (errorcode_t::timeout == state.unbind_done.wait(100));
    }

    state.callback_release.signal();

    if (interest_started) {
        return_t join_ret = interest_worker.join();
        return_t worker_result = errorcode_t::unexpected;
        valid = valid && (errorcode_t::success == join_ret) && interest_worker.get_result(&worker_result) && (errorcode_t::success == worker_result) &&
                (errorcode_t::success == (return_t)state.interest_result.load());
    }
    bool unbind_succeeded = false;
    if (unbind_started) {
        unbind_after_release = (errorcode_t::success == state.unbind_done.wait(5000));
        return_t join_ret = unbind_worker.join();
        return_t worker_result = errorcode_t::unexpected;
        unbind_succeeded = (errorcode_t::success == join_ret) && unbind_worker.get_result(&worker_result) && (errorcode_t::success == worker_result) &&
                           (errorcode_t::success == (return_t)state.unbind_result.load());
        valid = valid && unbind_succeeded;
        if (unbind_succeeded) {
            bound = false;
        }
    }

    hotplace::thread bind_worker(multiplexer_epoll_bind_worker, &state);
    if (unbind_succeeded) {
        bind_started = (errorcode_t::success == bind_worker.start());
        valid = valid && bind_started;
    }
    if (bind_started) {
        bind_after_unbind = (errorcode_t::success == state.bind_done.wait(5000));
        return_t join_ret = bind_worker.join();
        return_t worker_result = errorcode_t::unexpected;
        valid = valid && (errorcode_t::success == join_ret) && bind_worker.get_result(&worker_result) && (errorcode_t::success == worker_result) &&
                (errorcode_t::success == (return_t)state.bind_result.load());
        bound = bind_after_unbind;
    }

    bool self_unbind_entered = false;
    bool self_unbind_waited_for_dispatch = false;
    bool self_unbind_bind_completed = false;
    if (bind_after_unbind) {
        state.callback_waited.store(false);
        state.self_unbind.store(true);
        const char value = 'y';
        valid = valid && (1 == ::send(sockets[1], &value, sizeof(value), 0));
        self_unbind_entered = (errorcode_t::success == state.callback_entered.wait(5000));
        if (self_unbind_entered) {
            hotplace::thread self_unbind_bind_worker(multiplexer_epoll_bind_worker, &state);
            bind_started = (errorcode_t::success == self_unbind_bind_worker.start());
            valid = valid && bind_started;
            if (bind_started) {
                self_unbind_waited_for_dispatch = (errorcode_t::timeout == state.bind_done.wait(100));
            }
            state.callback_release.signal();
            if (bind_started) {
                self_unbind_bind_completed = (errorcode_t::success == state.bind_done.wait(5000));
                return_t join_ret = self_unbind_bind_worker.join();
                return_t worker_result = errorcode_t::unexpected;
                valid = valid && (errorcode_t::success == join_ret) && self_unbind_bind_worker.get_result(&worker_result) && (errorcode_t::success == worker_result) &&
                        (errorcode_t::success == (return_t)state.bind_result.load());
                bound = self_unbind_bind_completed;
            }
            valid = valid && (errorcode_t::success == (return_t)state.self_unbind_result.load());
        }
    }
    if (event_started) {
        return_t break_ret = mplexer.event_loop_break_concurrent(context, 1);
        return_t join_ret = event_worker.join();
        return_t worker_result = errorcode_t::unexpected;
        valid = valid && (errorcode_t::success == break_ret) && (errorcode_t::success == join_ret) && event_worker.get_result(&worker_result) &&
                (errorcode_t::success == worker_result);
    }
    if (bound && context) {
        return_t unbind_ret = mplexer.unbind(context, state.eventsource, &state);
        valid = valid && (errorcode_t::success == unbind_ret);
    }
    if (context) {
        return_t close_ret = mplexer.close(context);
        valid = valid && (errorcode_t::success == close_ret);
        if (errorcode_t::success == close_ret) {
            context = nullptr;
        }
    }
    if (sockets[0] >= 0) ::close(sockets[0]);
    if (sockets[1] >= 0) ::close(sockets[1]);

    valid = valid && callback_entered && interest_before_release && unbind_waited_for_callback && unbind_after_release && bind_after_unbind && self_unbind_entered &&
            self_unbind_waited_for_dispatch && self_unbind_bind_completed;
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "epoll callbacks run outside registration_lock; external and self-unbind preserve dispatch lifetime and descriptor reuse");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}
#endif

/*
 * This helper is a separate test caller used to overlap Controller registration
 * with pending event-loop breaks. It is not a Multiplexer-owned Worker or a
 * thread abstraction added to the Multiplexer API.
 */
struct multiplexer_controller_pending_break_worker_state {
    multiplexer_controller* controller;
    multiplexer_controller_context_t* context;
    semaphore ready;
    semaphore release;
    std::atomic<arch_t> token;
    std::atomic<int32_t> create_result;

    multiplexer_controller_pending_break_worker_state(multiplexer_controller* controller_object, multiplexer_controller_context_t* controller_context)
        : controller(controller_object), context(controller_context), token(0), create_result((int32_t)errorcode_t::unexpected) {}
};

static return_t multiplexer_controller_pending_break_worker(void* parameter) {
    multiplexer_controller_pending_break_worker_state* state = static_cast<multiplexer_controller_pending_break_worker_state*>(parameter);
    if ((nullptr == state) || (nullptr == state->controller) || (nullptr == state->context)) {
        return errorcode_t::invalid_parameter;
    }

    arch_t local_token = 0;
    return_t create = state->controller->event_loop_new(state->context, &local_token);
    state->token.store(local_token);
    state->create_result.store((int32_t)create);
    state->ready.signal();
    if (errorcode_t::success == create) {
        return_t release = state->release.wait((unsigned)-1);
        return_t close = state->controller->event_loop_close(state->context, local_token);
        return (errorcode_t::success == release) ? close : release;
    }
    return create;
}

static return_t test_multiplexer_controller_pending_break() {
    multiplexer_controller controller;
    multiplexer_controller_context_t* context = nullptr;
    arch_t token = 0;
    bool valid = (errorcode_t::success == controller.open(&context)) && (nullptr != context);
    bool registered = false;

    /*
     * Controller Context cannot be destroyed while a backend event loop still
     * owns a registration token. A failed close must leave the registration
     * usable so the owner can retire it and retry close.
     */
    arch_t close_guard_token = 0;
    bool close_guard_registered = false;
    if (valid) {
        return_t create = controller.event_loop_new(context, &close_guard_token);
        close_guard_registered = (errorcode_t::success == create);
        valid = valid && close_guard_registered;
    }
    if (valid) {
        return_t close_busy = controller.close(context);
        valid = (errorcode_t::invalid_context == close_busy) && (false == controller.event_loop_test_broken(context, close_guard_token));
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "Controller close rejects a live registration and preserves its token for retirement");
    }
    if (close_guard_registered) {
        controller.event_loop_close(context, close_guard_token);
    }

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

    multiplexer_controller_pending_break_worker_state worker_state(&controller, context);
    hotplace::thread worker(multiplexer_controller_pending_break_worker, &worker_state);
    bool worker_started = false;

    if (valid) {
        return_t start = worker.start();
        worker_started = (errorcode_t::success == start);
        valid = valid && worker_started;
        if (worker_started) {
            return_t ready = worker_state.ready.wait(5000);
            valid = valid && (errorcode_t::success == ready);
            valid = valid && (errorcode_t::success == (return_t)worker_state.create_result.load());
        }
    }

    if (valid) {
        return_t break_active = controller.event_loop_break(context, &active_token);
        valid = valid && (errorcode_t::success == break_active);
        return_t repeated = controller.event_loop_break_concurrent(context, 1);
        valid = valid && (errorcode_t::success == repeated);
        valid = valid && controller.event_loop_test_broken(context, active_token);
        valid = valid && (false == controller.event_loop_test_broken(context, worker_state.token.load()));
    }

    if (worker_started) {
        worker_state.release.signal();
        return_t join_ret = worker.join();
        return_t worker_result = errorcode_t::unexpected;
        valid = valid && (errorcode_t::success == join_ret) && worker.get_result(&worker_result) && (errorcode_t::success == worker_result);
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

static return_t test_multiplexer_operation_lease_lifecycle() {
    multiplexer_context_t* context = nullptr;
    multiplexer_operation_lease lease;
#if defined __linux__
    multiplexer_epoll mplexer;
#else
    multiplexer_iocp mplexer;
#endif
    multiplexer_lifecycle_state_t lifecycle_state = multiplexer_lifecycle_closed;
    bool valid = (errorcode_t::success == mplexer.open(&context, 16)) && (nullptr != context);
    if (valid) {
        return_t state_ret = mplexer.get_lifecycle_state(context, &lifecycle_state);
        valid = (errorcode_t::success == state_ret) && (multiplexer_lifecycle_created == lifecycle_state);
    }
    if (valid) {
        return_t acquire = mplexer.acquire_operation(context, &lease);
        return_t state_ret = mplexer.get_lifecycle_state(context, &lifecycle_state);
        valid = valid && (errorcode_t::success == acquire) && lease.valid() && (errorcode_t::success == state_ret) && (multiplexer_lifecycle_running == lifecycle_state);
    }
    multiplexer_operation_lease moved(std::move(lease));
    valid = valid && (false == lease.valid()) && moved.valid();
    if (valid) {
        return_t shutdown = mplexer.request_shutdown(context);
        valid = valid && (errorcode_t::success == shutdown);
        return_t repeated_shutdown = mplexer.request_shutdown(context);
        return_t state_ret = mplexer.get_lifecycle_state(context, &lifecycle_state);
        valid = valid && (errorcode_t::success == repeated_shutdown) && (errorcode_t::success == state_ret) && (multiplexer_lifecycle_quiescing == lifecycle_state);
    }
    if (valid) {
        multiplexer_operation_lease rejected;
        return_t acquire = mplexer.acquire_operation(context, &rejected);
        valid = valid && (errorcode_t::invalid_context == acquire) && (false == rejected.valid());
        return_t bind = mplexer.bind(context, (handle_t)-1, reinterpret_cast<void*>(1));
        valid = valid && (errorcode_t::invalid_context == bind);
#if defined __linux__
        /* epoll rejects new Event Loops as soon as operation admission closes. */
        return_t start_dispatcher = mplexer.event_loop_run(context, nullptr, nullptr);
        valid = valid && (errorcode_t::invalid_context == start_dispatcher);
#else
        /*
         * IOCP permits a late Producer to enter while an operation lease remains,
         * so this lifecycle test must not synchronously enter the drain loop.
         * The queued-completion drain behavior is covered by the dedicated test.
         */
#endif
        return_t close_busy = mplexer.close(context);
        valid = valid && (errorcode_t::invalid_context == close_busy);
        return_t shutdown_after_close_gate = mplexer.request_shutdown(context);
        return_t state_ret = mplexer.get_lifecycle_state(context, &lifecycle_state);
        valid =
            valid && (errorcode_t::success == shutdown_after_close_gate) && (errorcode_t::success == state_ret) && (multiplexer_lifecycle_draining == lifecycle_state);
    }
    moved.reset();
    if (context) {
        return_t state_ret = mplexer.get_lifecycle_state(context, &lifecycle_state);
        valid = valid && (errorcode_t::success == state_ret) && (multiplexer_lifecycle_stopped == lifecycle_state);
    }
    if (context) {
        return_t close = mplexer.close(context);
        valid = valid && (errorcode_t::success == close);
        if (errorcode_t::success == close) context = nullptr;
    }
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "move-only operation lease survives shutdown admission closure; new leases and binds are rejected, and close waits for lease release");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

struct network_server_udp_start_test_state {
    critical_section lock;
    std::condition_variable_any changed;
    semaphore delay;
    std::atomic<uint16> port;
    std::atomic<uint32> datagram_count;
    std::atomic<uint32> nonempty_datagram_count;
    std::atomic<uint32> zero_length_datagram_count;
    std::atomic<uint32> session_acquire_attempts;
    std::atomic<uint32> listener_bind_attempts;
    std::atomic<uint32> receive_submit_attempts;

    network_server_udp_start_test_state()
        : port(0),
          datagram_count(0),
          nonempty_datagram_count(0),
          zero_length_datagram_count(0),
          session_acquire_attempts(0),
          listener_bind_attempts(0),
          receive_submit_attempts(0) {}
};

class network_server_udp_start_test_socket : public naive_udp_server_socket {
   public:
    explicit network_server_udp_start_test_socket(network_server_udp_start_test_state* state) : _state(state) {}

    return_t open(socket_context_t** handle, unsigned int family, uint16 port) override {
        return_t ret = naive_udp_server_socket::open(handle, family, port);
        if (errorcode_t::success == ret) {
            sockaddr_in address = {};
#if defined _WIN32 || defined _WIN64
            int address_length = sizeof(address);
#else
            socklen_t address_length = sizeof(address);
#endif
            if (0 == getsockname((*handle)->fd, (sockaddr*)&address, &address_length)) {
                _state->port.store(ntohs(address.sin_port));
            } else {
                ret = get_lasterror(-1);
            }
        }
        return ret;
    }

   private:
    network_server_udp_start_test_state* _state;
};

static return_t network_server_udp_session_acquire_test_hook(void* parameter) {
    network_server_udp_start_test_state* state = static_cast<network_server_udp_start_test_state*>(parameter);
    if (nullptr == state) {
        return errorcode_t::invalid_parameter;
    }
    uint32 attempt = state->session_acquire_attempts.fetch_add(1);
    return (0 == attempt) ? static_cast<return_t>(errorcode_t::unexpected) : static_cast<return_t>(errorcode_t::success);
}

static return_t network_server_udp_listener_bind_test_hook(void* parameter) {
    network_server_udp_start_test_state* state = static_cast<network_server_udp_start_test_state*>(parameter);
    if (nullptr == state) {
        return errorcode_t::invalid_parameter;
    }
    uint32 attempt = state->listener_bind_attempts.fetch_add(1);
    return (0 == attempt) ? static_cast<return_t>(errorcode_t::unexpected) : static_cast<return_t>(errorcode_t::success);
}

#if defined _WIN32 || defined _WIN64
static return_t network_server_udp_receive_submit_test_hook(void* parameter) {
    network_server_udp_start_test_state* state = static_cast<network_server_udp_start_test_state*>(parameter);
    if (nullptr == state) {
        return errorcode_t::invalid_parameter;
    }
    uint32 attempt = state->receive_submit_attempts.fetch_add(1);
    /* Fail the first startup submission and the first completion rearm. */
    return ((0 == attempt) || (2 == attempt)) ? static_cast<return_t>(errorcode_t::unexpected) : static_cast<return_t>(errorcode_t::success);
}
#endif

static return_t network_server_udp_start_test_callback(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* parameter) {
    (void)callback_control;
    network_server_udp_start_test_state* state = static_cast<network_server_udp_start_test_state*>(parameter);
    if (nullptr == state) {
        return errorcode_t::invalid_parameter;
    }
    if (multiplexer_event_type_t::mux_dgram == type) {
        if ((nullptr == data_array) || (data_count < 3)) {
            return errorcode_t::invalid_parameter;
        }
        size_t datagram_size = reinterpret_cast<size_t>(data_array[2]);
        {
            critical_section_guard guard(state->lock);
            if (0 == datagram_size) {
                state->zero_length_datagram_count.fetch_add(1);
            } else {
                state->nonempty_datagram_count.fetch_add(1);
            }
            state->datagram_count.fetch_add(1);
        }
        state->changed.notify_all();
    }
    return errorcode_t::success;
}

static return_t test_network_server_udp_repeated_start() {
    network_server_udp_start_test_state state;
    network_server server;
    network_server_udp_start_test_socket* server_socket = new network_server_udp_start_test_socket(&state);
    network_multiplexer_context_t* handle = nullptr;
    server_conf conf;
    uint32 producer_start_count = 1;
#if defined _WIN32 || defined _WIN64
    conf.set(netserver_config_t::serverconf_concurrent_network, 2);
    producer_start_count = 3;  // Exercise the IOCP two-Producer capacity boundary.
#else
    conf.set(netserver_config_t::serverconf_concurrent_network, 1);  // epoll uses one Producer.
#endif
    conf.set(netserver_config_t::serverconf_concurrent_consume, 1);

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, &conf, network_server_udp_start_test_callback, &state);
    bool valid = (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port.load());
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "UDP Network Server open / ephemeral port");
    if (valid) {
        ret = network_server_test_access::set_udp_session_acquire_test_hook(handle, network_server_udp_session_acquire_test_hook, &state);
        valid = (errorcode_t::success == ret);
        _test_case.test(ret, __FUNCTION__, "UDP Datagram Session acquisition failure hook installed");
    }
    if (valid) {
        ret = network_server_test_access::set_udp_listener_bind_test_hook(handle, network_server_udp_listener_bind_test_hook, &state);
        valid = (errorcode_t::success == ret);
        _test_case.test(ret, __FUNCTION__, "UDP listener bind failure hook installed");
    }
#if defined _WIN32 || defined _WIN64
    if (valid) {
        ret = network_server_test_access::set_iocp_udp_receive_submit_test_hook(handle, network_server_udp_receive_submit_test_hook, &state);
        valid = (errorcode_t::success == ret);
        _test_case.test(ret, __FUNCTION__, "IOCP UDP Receive failure hook installed before Producer startup");
    }
#endif

    if (valid) {
        ret = server.event_loop_run(handle, 0);
        valid = (errorcode_t::max_reached == ret) && (0 == state.session_acquire_attempts.load()) && (0 == state.listener_bind_attempts.load());
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "zero-Producer UDP startup returns max_reached without acquiring or binding the listener");
    }
    if (valid) {
        ret = server.consumer_loop_run(handle, 1);
        valid = (errorcode_t::success == ret);
        _test_case.test(ret, __FUNCTION__, "UDP Consumer startup");
    }
    if (valid) {
        ret = server.event_loop_run(handle, 1);
        valid = (errorcode_t::unexpected == ret) && (1 == state.session_acquire_attempts.load()) && (0 == state.listener_bind_attempts.load());
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "UDP Session acquisition failure propagates before bind and Producer creation");
    }
    if (valid) {
        ret = server.event_loop_run(handle, 0);
        valid = (errorcode_t::max_reached == ret) && (1 == state.session_acquire_attempts.load()) && (0 == state.listener_bind_attempts.load());
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "Session acquisition failure leaves no active Producer");
    }
    if (valid) {
        ret = server.event_loop_run(handle, 1);
        valid = (errorcode_t::unexpected == ret) && (2 == state.session_acquire_attempts.load()) && (1 == state.listener_bind_attempts.load());
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "UDP listener bind failure propagates before Producer creation");
    }
    if (valid) {
        ret = server.event_loop_run(handle, 0);
        valid = (errorcode_t::max_reached == ret) && (2 == state.session_acquire_attempts.load()) && (1 == state.listener_bind_attempts.load());
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "listener bind failure leaves no active Producer");
    }
    if (valid) {
        ret = server.event_loop_run(handle, producer_start_count);
#if defined _WIN32 || defined _WIN64
        valid = (errorcode_t::unexpected == ret) && (1 == state.receive_submit_attempts.load());
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "synchronous IOCP UDP Receive failure is propagated after successful bind");
#else
        valid = (errorcode_t::success == ret);
        _test_case.test(ret, __FUNCTION__, "UDP startup succeeds after Session and bind retries");
#endif
        valid = valid && (3 == state.session_acquire_attempts.load()) && (2 == state.listener_bind_attempts.load());
    }
    if (valid) {
        ret = server.event_loop_run(handle, producer_start_count);
        valid = (errorcode_t::success == ret);
#if defined _WIN32 || defined _WIN64
        valid = valid && (2 == state.receive_submit_attempts.load());
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "UDP Receive retry skips successful bind and unwinds failed submission pins");
#else
        _test_case.test(ret, __FUNCTION__, "UDP repeated Event Loop startup does not repeat bind or initial Receive");
#endif
        valid = valid && (4 == state.session_acquire_attempts.load()) && (2 == state.listener_bind_attempts.load());
    }
    if (valid) {
#if defined _WIN32 || defined _WIN64
        ret = server.event_loop_break(handle, 2);
        valid = (errorcode_t::max_reached == ret);
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "IOCP refuses to stop the final Producer while the UDP Receive completion is pending");
        if (valid) {
            ret = server.event_loop_break(handle, 1);
            valid = (errorcode_t::max_reached == ret);
            _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                            "IOCP rejects stopping the final completion dispatcher while the UDP Receive is pending");
        }
#else
        ret = server.event_loop_break(handle, 1);
        valid = (errorcode_t::success == ret);
        _test_case.test(ret, __FUNCTION__, "epoll Event Loop break joins its single Producer");
#endif
    }
    if (valid) {
        ret = server.event_loop_run(handle, 1);
        valid = (errorcode_t::success == ret);
        _test_case.test(ret, __FUNCTION__, "UDP Event Loop start reuses the existing listener and Receive");
    }
    if (valid) {
        ret = server.event_loop_run(handle, 1);
        valid = (errorcode_t::success == ret);
#if defined _WIN32 || defined _WIN64
        valid = valid && (2 == state.receive_submit_attempts.load());
#endif
        valid = valid && (6 == state.session_acquire_attempts.load()) && (2 == state.listener_bind_attempts.load());
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "UDP repeated startup does not duplicate bind or initial Receive");
    }

    socket_t client = INVALID_SOCKET;
    sockaddr_in destination = {};
    if (valid) {
        client = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        valid = (INVALID_SOCKET != client);
        destination.sin_family = AF_INET;
        destination.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        destination.sin_port = htons(state.port.load());
        static const char payload[] = "udp-start-once";
        if (valid) {
            int sent = (int)::sendto(client, payload, sizeof(payload) - 1, 0, (sockaddr*)&destination, sizeof(destination));
            valid = ((int)(sizeof(payload) - 1) == sent);
        }
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "UDP loopback datagram sent");
    }
    if (valid) {
        critical_section_guard critical_guard(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return 1 == state.datagram_count.load(); });
        if (valid) {
            guard.unlock();
            state.delay.wait(100);
        }
        valid = valid && (1 == state.datagram_count.load());
#if defined _WIN32 || defined _WIN64
        valid = valid && (3 == state.receive_submit_attempts.load());
#endif
        _test_case.test(valid ? errorcode_t::success : errorcode_t::timeout, __FUNCTION__,
                        "UDP datagram dispatch completes and failed IOCP Receive rearm leaves no pending Receive state");
    }
#if defined _WIN32 || defined _WIN64
    if (valid) {
        ret = server.event_loop_run(handle, 0);
        valid = (errorcode_t::success == ret) && (4 == state.receive_submit_attempts.load());
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "IOCP UDP Event Loop startup retries a Receive after completion rearm failure without rebinding");
    }
#endif
    if (valid) {
        static const char retry_payload[] = "udp-rearm-retry";
        int sent = (int)::sendto(client, retry_payload, sizeof(retry_payload) - 1, 0, (sockaddr*)&destination, sizeof(destination));
        valid = ((int)(sizeof(retry_payload) - 1) == sent);
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "UDP loopback datagram sent after Receive rearm retry");
    }
    if (valid) {
        critical_section_guard critical_guard(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return 2 == state.datagram_count.load(); });
        if (valid) {
            guard.unlock();
            state.delay.wait(100);
        }
        valid = valid && (2 == state.datagram_count.load());
#if defined _WIN32 || defined _WIN64
        valid = valid && (5 == state.receive_submit_attempts.load());
#endif
        _test_case.test(valid ? errorcode_t::success : errorcode_t::timeout, __FUNCTION__,
                        "UDP Receive remains active after rearm retry and dispatches the next datagram exactly once");
    }

    if (valid) {
        static const char empty_payload[] = "";
        int sent = (int)::sendto(client, empty_payload, 0, 0, (sockaddr*)&destination, sizeof(destination));
        valid = (0 == sent);
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "zero-length UDP loopback datagram sent");
    }
    if (valid) {
        critical_section_guard critical_guard(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return 3 == state.datagram_count.load(); });
        if (valid) {
            guard.unlock();
            state.delay.wait(100);
        }
        valid = valid && (3 == state.datagram_count.load()) && (2 == state.nonempty_datagram_count.load()) && (1 == state.zero_length_datagram_count.load());
        _test_case.test(valid ? errorcode_t::success : errorcode_t::timeout, __FUNCTION__,
                        "zero-length UDP loopback datagram is dispatched exactly once without being mistaken for TCP EOF");
    }

    if (INVALID_SOCKET != client) {
#if defined _WIN32 || defined _WIN64
        closesocket(client);
#else
        ::close(client);
#endif
    }
    if (handle) {
        return_t close_ret = server.close(handle);
        valid = valid && (errorcode_t::success == close_ret);
        _test_case.test(close_ret, __FUNCTION__, "UDP Network Server shutdown with Receive lifecycle intact");
    }
    server_socket->release();
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "repeated UDP start retains one listener registration and retries a failed completion Receive rearm");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

#if defined _WIN32 || defined _WIN64
/*
 * A Producer may be created before shutdown and scheduled only after
 * request_shutdown(). Keep an operation lease outstanding to prove that the
 * late Event Loop entry is still admitted to drain the queued completion.
 */
struct multiplexer_iocp_late_loop_test_state {
    multiplexer_iocp* mplexer;
    multiplexer_context_t* context;
    semaphore dispatched;

    multiplexer_iocp_late_loop_test_state(multiplexer_iocp* multiplexer, multiplexer_context_t* multiplexer_context)
        : mplexer(multiplexer), context(multiplexer_context) {}
};

static return_t multiplexer_iocp_late_loop_test_callback(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* parameter) {
    (void)type;
    (void)data_count;
    (void)data_array;
    (void)callback_control;
    multiplexer_iocp_late_loop_test_state* state = static_cast<multiplexer_iocp_late_loop_test_state*>(parameter);
    if (nullptr == state) {
        return errorcode_t::invalid_parameter;
    }
    state->dispatched.signal();
    return errorcode_t::success;
}

static return_t multiplexer_iocp_late_loop_test_worker(void* parameter) {
    multiplexer_iocp_late_loop_test_state* state = static_cast<multiplexer_iocp_late_loop_test_state*>(parameter);
    if ((nullptr == state) || (nullptr == state->mplexer) || (nullptr == state->context)) {
        return errorcode_t::invalid_parameter;
    }
    return state->mplexer->event_loop_run(state->context, multiplexer_iocp_late_loop_test_callback, state);
}

static return_t test_multiplexer_iocp_late_loop_entry_during_drain() {
    multiplexer_iocp mplexer;
    multiplexer_context_t* context = nullptr;
    multiplexer_operation_lease operation_lease;
    bool valid = (errorcode_t::success == mplexer.open(&context, 1)) && (nullptr != context);
    if (valid) {
        valid = (errorcode_t::success == mplexer.acquire_operation(context, &operation_lease));
    }
    if (valid) {
        valid = (errorcode_t::success == mplexer.request_shutdown(context));
        multiplexer_operation_lease rejected_lease;
        return_t acquire_after_shutdown = mplexer.acquire_operation(context, &rejected_lease);
        valid = valid && (errorcode_t::invalid_context == acquire_after_shutdown) && (false == rejected_lease.valid());
    }

    multiplexer_iocp_late_loop_test_state state(&mplexer, context);
    hotplace::thread worker(multiplexer_iocp_late_loop_test_worker, &state);
    bool worker_started = false;
    bool completion_dispatched = false;
    bool worker_joined = false;

    /*
     * Reproduce the debugger snapshot: one operation remains pending and one
     * completion is queued while no Producer exists. Only after that state is
     * established do we start the Producer that must drain the queue.
     */
    if (valid) {
        void* completion[4] = {nullptr, (void*)(arch_t)0, (void*)(arch_t)1, nullptr};
        return_t post_ret = mplexer.post(context, RTL_NUMBER_OF(completion), completion);
        valid = valid && (errorcode_t::success == post_ret);
    }
    if (valid) {
        worker_started = (errorcode_t::success == worker.start());
        valid = valid && worker_started;
    }
    if (worker_started) {
        completion_dispatched = (errorcode_t::success == state.dispatched.wait(5000));
        valid = valid && completion_dispatched;

        /* The 10 ms IOCP wait observes this break after the posted callback returns. */
        return_t break_ret = mplexer.event_loop_break_concurrent(context, 1);
        valid = valid && (errorcode_t::success == break_ret);

        return_t join_ret = worker.join();
        return_t worker_result = errorcode_t::unexpected;
        worker_joined = (errorcode_t::success == join_ret) && worker.get_result(&worker_result) && (errorcode_t::success == worker_result);
        valid = valid && worker_joined;
    }

    operation_lease.reset();
    if (nullptr != context) {
        /* Once the final lease is gone, drain-only Event Loop admission closes again. */
        return_t post_drain_loop = mplexer.event_loop_run(context, multiplexer_iocp_late_loop_test_callback, &state);
        valid = valid && (errorcode_t::invalid_context == post_drain_loop);
        return_t close_ret = mplexer.close(context);
        valid = valid && (errorcode_t::success == close_ret);
        if (errorcode_t::success == close_ret) {
            context = nullptr;
        }
    }

    valid = valid && worker_started && completion_dispatched && worker_joined;
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "IOCP drains a queued completion after shutdown when its Producer starts late");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}
#endif

void testcase_network_multiplexer_lifecycle() {
    _test_case.begin("network multiplexer lifecycle");
#if defined __linux__
    test_multiplexer_epoll_callback_registration_lock();
#endif
#if defined _WIN32 || defined _WIN64
    test_multiplexer_iocp_late_loop_entry_during_drain();
#endif
    test_multiplexer_controller_pending_break();
    test_multiplexer_operation_lease_lifecycle();
    test_network_server_udp_repeated_start();
}
