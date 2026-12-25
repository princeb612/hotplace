/**
 * @file   testcase_network_epoll_fd_reuse.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Linux epoll registration-lifetime regressions.
 *
 * Scenarios cover stale events after descriptor reuse and transitions into
 * and out of writable interest. The FD-reuse case uses a pipe barrier rather
 * than a timing sleep to distinguish an old queued event from a replacement
 * registration's genuine readiness event.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <hotplace/test/testcase/net/sample.hpp>
#include <mutex>

/*
 * Loopback regression sequence
 *
 *   client A ----> accepted A ----+
 *                                 |  both sockets readable before epoll_wait()
 *   client B ----> accepted B ----+  (same initial event batch)
 *
 *   first callback:
 *     1. consume A or B
 *     2. unbind + close the other accepted fd
 *     3. dup2(replacement accepted socket, retired numeric fd)
 *     4. bind replacement with a new registration identity
 *     5. signal the pipe barrier
 *
 *   later batch:
 *     pipe barrier callback
 *       -> original epoll batch is fully drained
 *       -> send 'N' on replacement client
 *       -> replacement registration receives 'N'
 *
 *   Required result:
 *     old queued event is ignored; stale identity cannot unbind replacement.
 */
static bool create_network_epoll_loopback_pair(int* client_socket, int* accepted_socket) {
    if ((nullptr == client_socket) || (nullptr == accepted_socket)) {
        return false;
    }

    *client_socket = -1;
    *accepted_socket = -1;

    int listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (0 > listener) {
        return false;
    }

    sockaddr_in local_address = {};
    local_address.sin_family = AF_INET;
    local_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    local_address.sin_port = 0;

    bool valid = (0 == bind(listener, (sockaddr*)&local_address, sizeof(local_address))) && (0 == listen(listener, 1));
    socklen_t address_length = sizeof(local_address);
    if (valid) {
        valid = (0 == getsockname(listener, (sockaddr*)&local_address, &address_length));
    }

    int client = -1;
    int accepted = -1;
    if (valid) {
        client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        valid = (0 <= client) && (0 == connect(client, (sockaddr*)&local_address, sizeof(local_address)));
    }
    if (valid) {
        accepted = accept(listener, nullptr, nullptr);
        valid = (0 <= accepted);
    }

    close(listener);
    if (false == valid) {
        if (0 <= client) {
            close(client);
        }
        if (0 <= accepted) {
            close(accepted);
        }
        return false;
    }

    *client_socket = client;
    *accepted_socket = accepted;
    return true;
}

struct network_epoll_fd_reuse_test_context {
    multiplexer_epoll* multiplexer;
    multiplexer_context_t* handle;
    int socket_a;
    int socket_b;
    int retired_fd;
    int replacement_fd;
    int replacement_client;
    int barrier_read_fd;
    int barrier_write_fd;
    char marker_a;
    char marker_b;
    char marker_replacement;
    char marker_barrier;
    std::atomic<bool> first_event_seen;
    std::atomic<bool> batch_drained;
    std::atomic<bool> replacement_event_seen;
    std::atomic<bool> failed;
    std::atomic<int> stale_dispatches;
    critical_section event_lock;
    std::condition_variable_any event_changed;

    void mark_failed() {
        {
            critical_section_guard guard(event_lock);
            failed.store(true);
        }
        event_changed.notify_all();
    }

    void mark_replacement_event_seen() {
        {
            critical_section_guard guard(event_lock);
            replacement_event_seen.store(true);
        }
        event_changed.notify_all();
    }
    return_t old_unbind_result;
    return_t replacement_bind_result;
    return_t stale_unbind_result;

    network_epoll_fd_reuse_test_context()
        : multiplexer(nullptr),
          handle(nullptr),
          socket_a(-1),
          socket_b(-1),
          retired_fd(-1),
          replacement_fd(-1),
          replacement_client(-1),
          barrier_read_fd(-1),
          barrier_write_fd(-1),
          marker_a(0),
          marker_b(0),
          marker_replacement(0),
          marker_barrier(0),
          first_event_seen(false),
          batch_drained(false),
          replacement_event_seen(false),
          failed(false),
          stale_dispatches(0),
          old_unbind_result(errorcode_t::invalid_parameter),
          replacement_bind_result(errorcode_t::invalid_parameter),
          stale_unbind_result(errorcode_t::success) {}
};

static return_t network_epoll_fd_reuse_callback(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* user_context) {
    (void)callback_control;
    network_epoll_fd_reuse_test_context* context = static_cast<network_epoll_fd_reuse_test_context*>(user_context);
    if ((nullptr == context) || (nullptr == data_array) || (data_count < 2)) {
        return errorcode_t::invalid_parameter;
    }
    if (multiplexer_event_type_t::mux_read != type) {
        context->mark_failed();
        return errorcode_t::success;
    }

    int event_socket = (int)(arch_t)data_array[1];
    if (event_socket == context->barrier_read_fd) {
        char barrier = 0;
        ssize_t received = read(event_socket, &barrier, sizeof(barrier));
        if ((1 != received) || ('B' != barrier)) {
            context->mark_failed();
        } else {
            context->batch_drained.store(true);
            const char replacement_payload = 'N';
            ssize_t sent = send(context->replacement_client, &replacement_payload, sizeof(replacement_payload), MSG_NOSIGNAL);
            if (1 != sent) {
                context->mark_failed();
            }
        }
        return errorcode_t::success;
    }

    char payload = 0;
    ssize_t received = recv(event_socket, &payload, sizeof(payload), MSG_DONTWAIT);

    bool expected_first = false;
    if (context->first_event_seen.compare_exchange_strong(expected_first, true)) {
        if ((1 != received) || (('A' != payload) && ('B' != payload))) {
            context->mark_failed();
            return errorcode_t::success;
        }

        int retired_fd = (event_socket == context->socket_a) ? context->socket_b : context->socket_a;
        void* retired_marker = (retired_fd == context->socket_a) ? (void*)&context->marker_a : (void*)&context->marker_b;

        context->old_unbind_result = context->multiplexer->unbind(context->handle, retired_fd, retired_marker);
        if (errorcode_t::success != context->old_unbind_result) {
            context->mark_failed();
            return errorcode_t::success;
        }

        if (0 != close(retired_fd)) {
            context->mark_failed();
            return errorcode_t::success;
        }
        context->retired_fd = retired_fd;

        int replacement_client = -1;
        int replacement_server = -1;
        if (false == create_network_epoll_loopback_pair(&replacement_client, &replacement_server)) {
            context->mark_failed();
            return errorcode_t::success;
        }

        if (replacement_server != retired_fd) {
            if (retired_fd != dup2(replacement_server, retired_fd)) {
                close(replacement_client);
                close(replacement_server);
                context->mark_failed();
                return errorcode_t::success;
            }
            close(replacement_server);
        }

        context->replacement_fd = retired_fd;
        context->replacement_client = replacement_client;
        context->replacement_bind_result = context->multiplexer->bind(context->handle, context->replacement_fd, &context->marker_replacement);
        if (errorcode_t::success != context->replacement_bind_result) {
            context->mark_failed();
            return errorcode_t::success;
        }

        /*
         * A pipe event is signaled after this callback. Since it was not ready
         * when the current epoll_wait() returned, its callback is a barrier
         * proving that every entry in the original batch has been processed.
         */
        context->stale_unbind_result = context->multiplexer->unbind(context->handle, context->replacement_fd, retired_marker);
        if (errorcode_t::invalid_context != context->stale_unbind_result) {
            context->mark_failed();
            return errorcode_t::success;
        }

        const char batch_barrier = 'B';
        ssize_t signaled = write(context->barrier_write_fd, &batch_barrier, sizeof(batch_barrier));
        if (1 != signaled) {
            context->mark_failed();
        }
    } else {
        if (event_socket != context->replacement_fd) {
            context->mark_failed();
        } else if ((1 == received) && ('N' == payload)) {
            context->mark_replacement_event_seen();
        } else if ((-1 == received) && ((EAGAIN == errno) || (EWOULDBLOCK == errno))) {
            /* The old batch entry was dispatched against the replacement fd. */
            context->stale_dispatches.fetch_add(1);
        } else {
            context->mark_failed();
        }
    }

    return errorcode_t::success;
}

typedef return_t (*network_epoll_test_callback_t)(uint32, uint32, void*[], CALLBACK_CONTROL*, void*);

struct network_epoll_loop_worker_state {
    multiplexer_epoll* multiplexer;
    multiplexer_context_t* handle;
    int event_socket;
    network_epoll_test_callback_t callback;
    void* context;
    return_t result;
};

static return_t network_epoll_loop_worker(void* parameter) {
    network_epoll_loop_worker_state* state = static_cast<network_epoll_loop_worker_state*>(parameter);
    if ((nullptr == state) || (nullptr == state->multiplexer) || (nullptr == state->handle) || (nullptr == state->callback)) {
        return errorcode_t::invalid_parameter;
    }
    state->result = state->multiplexer->event_loop_run(state->handle, state->event_socket, state->callback, state->context);
    return state->result;
}

static return_t test_network_epoll_fd_reuse() {
    return_t ret = errorcode_t::success;
    network_epoll_fd_reuse_test_context context;
    multiplexer_epoll multiplexer;
    multiplexer_context_t* handle = nullptr;
    int client_a = -1;
    int client_b = -1;
    int server_a = -1;
    int server_b = -1;
    int barrier_pipe[2] = {-1, -1};
    return_t loop_result = errorcode_t::invalid_parameter;
    bool valid = create_network_epoll_loopback_pair(&client_a, &server_a) && create_network_epoll_loopback_pair(&client_b, &server_b) && (0 == pipe(barrier_pipe));

    context.multiplexer = &multiplexer;
    context.barrier_read_fd = barrier_pipe[0];
    context.barrier_write_fd = barrier_pipe[1];
    context.socket_a = server_a;
    context.socket_b = server_b;

    if (valid) {
        ret = multiplexer.open(&handle, 16);
        valid = (errorcode_t::success == ret);
    }
    context.handle = handle;

    if (valid) {
        ret = multiplexer.bind(handle, server_a, &context.marker_a);
        valid = (errorcode_t::success == ret);
    }
    if (valid) {
        ret = multiplexer.bind(handle, server_b, &context.marker_b);
        valid = (errorcode_t::success == ret);
    }
    if (valid) {
        ret = multiplexer.bind(handle, context.barrier_read_fd, &context.marker_barrier);
        valid = (errorcode_t::success == ret);
    }

    if (valid) {
        const char payload_a = 'A';
        const char payload_b = 'B';
        valid = (1 == send(client_a, &payload_a, sizeof(payload_a), MSG_NOSIGNAL)) && (1 == send(client_b, &payload_b, sizeof(payload_b), MSG_NOSIGNAL));
    }

    if (valid) {
        bool socket_a_ready = false;
        bool socket_b_ready = false;
        for (int i = 0; (i < 500) && (false == (socket_a_ready && socket_b_ready)); ++i) {
            struct pollfd descriptors[2] = {};
            descriptors[0].fd = server_a;
            descriptors[0].events = POLLIN;
            descriptors[1].fd = server_b;
            descriptors[1].events = POLLIN;
            int polled = poll(descriptors, 2, 10);
            if ((0 > polled) && (EINTR == errno)) {
                continue;
            }
            if (0 > polled) {
                valid = false;
                break;
            }
            socket_a_ready = socket_a_ready || (0 != (descriptors[0].revents & POLLIN));
            socket_b_ready = socket_b_ready || (0 != (descriptors[1].revents & POLLIN));
        }
        valid = valid && socket_a_ready && socket_b_ready;
    }

    if (valid) {
        network_epoll_loop_worker_state loop_state = {&multiplexer, handle, server_a, network_epoll_fd_reuse_callback, &context, errorcode_t::invalid_parameter};
        hotplace::thread event_loop(network_epoll_loop_worker, &loop_state);
        return_t start_result = event_loop.start();
        valid = (errorcode_t::success == start_result);
        if (valid) {
            {
                critical_section_guard critical_guard(context.event_lock, false);
                std::unique_lock<critical_section_guard> guard(critical_guard);
                context.event_changed.wait_for(guard, std::chrono::seconds(5), [&]() { return context.replacement_event_seen.load() || context.failed.load(); });
            }
            multiplexer.event_loop_break_concurrent(handle, 1);
            return_t join_result = event_loop.join();
            loop_result = (errorcode_t::success == join_result) ? loop_state.result : join_result;
        }
        valid = valid && (errorcode_t::success == loop_result) && context.first_event_seen.load() && context.batch_drained.load() &&
                context.replacement_event_seen.load() && (0 == context.stale_dispatches.load()) && (false == context.failed.load()) &&
                (errorcode_t::success == context.old_unbind_result) && (errorcode_t::success == context.replacement_bind_result) &&
                (errorcode_t::invalid_context == context.stale_unbind_result);
    }

    if (handle) {
        if (0 <= context.replacement_fd) {
            multiplexer.unbind(handle, context.replacement_fd, &context.marker_replacement);
        }
        if (0 <= context.barrier_read_fd) {
            multiplexer.unbind(handle, context.barrier_read_fd, &context.marker_barrier);
        }
        multiplexer.close(handle);
    }
    if ((0 <= server_a) && (server_a != context.retired_fd)) {
        close(server_a);
    }
    if ((0 <= server_b) && (server_b != context.retired_fd)) {
        close(server_b);
    }
    if (0 <= context.replacement_fd) {
        close(context.replacement_fd);
    }
    if (0 <= client_a) {
        close(client_a);
    }
    if (0 <= client_b) {
        close(client_b);
    }
    if (0 <= context.replacement_client) {
        close(context.replacement_client);
    }
    if (0 <= context.barrier_read_fd) {
        close(context.barrier_read_fd);
    }
    if (0 <= context.barrier_write_fd) {
        close(context.barrier_write_fd);
    }

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "queued event is discarded after loopback FD reuse; replacement registration remains active");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

struct network_epoll_write_interest_test_context {
    multiplexer_epoll* multiplexer;
    multiplexer_context_t* handle;
    int event_socket;
    int identity;
    std::atomic<int> write_events;
    std::atomic<bool> failed;
    critical_section event_lock;
    std::condition_variable_any event_changed;

    void mark_failed() {
        {
            critical_section_guard guard(event_lock);
            failed.store(true);
        }
        event_changed.notify_all();
    }

    void mark_write_event() {
        {
            critical_section_guard guard(event_lock);
            write_events.fetch_add(1);
        }
        event_changed.notify_all();
    }

    network_epoll_write_interest_test_context() : multiplexer(nullptr), handle(nullptr), event_socket(-1), identity(0), write_events(0), failed(false) {}
};

static return_t network_epoll_write_interest_callback(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* user_context) {
    (void)callback_control;
    network_epoll_write_interest_test_context* context = static_cast<network_epoll_write_interest_test_context*>(user_context);
    if ((nullptr == context) || (nullptr == data_array) || (data_count < 2) || (multiplexer_event_type_t::mux_write != type) ||
        ((int)(arch_t)data_array[1] != context->event_socket)) {
        if (context) {
            context->mark_failed();
        }
        return errorcode_t::success;
    }

    context->mark_write_event();
    return_t ret = context->multiplexer->set_write_interest(context->handle, context->event_socket, &context->identity, false);
    if (errorcode_t::success != ret) {
        context->mark_failed();
    }
    return errorcode_t::success;
}

static return_t test_network_epoll_write_interest() {
    network_epoll_write_interest_test_context context;
    multiplexer_epoll multiplexer;
    multiplexer_context_t* handle = nullptr;
    int sockets[2] = {-1, -1};
    return_t loop_result = errorcode_t::invalid_parameter;
    bool valid = (0 == socketpair(AF_UNIX, SOCK_STREAM, 0, sockets));

    context.multiplexer = &multiplexer;
    context.event_socket = sockets[0];

    if (valid) {
        valid = (errorcode_t::success == multiplexer.open(&handle, 8));
    }
    context.handle = handle;

    if (valid) {
        valid = (errorcode_t::success == multiplexer.bind(handle, sockets[0], &context.identity));
    }
    if (valid) {
        return_t stale_identity = multiplexer.set_write_interest(handle, sockets[0], &context.event_socket, true);
        valid = (errorcode_t::invalid_context == stale_identity);
    }
    if (valid) {
        valid = (errorcode_t::success == multiplexer.set_write_interest(handle, sockets[0], &context.identity, true));
    }

    if (valid) {
        network_epoll_loop_worker_state loop_state = {&multiplexer, handle, sockets[0], network_epoll_write_interest_callback, &context, errorcode_t::invalid_parameter};
        hotplace::thread event_loop(network_epoll_loop_worker, &loop_state);
        return_t start_result = event_loop.start();
        valid = (errorcode_t::success == start_result);
        if (valid) {
            {
                critical_section_guard critical_guard(context.event_lock, false);
                std::unique_lock<critical_section_guard> guard(critical_guard);
                context.event_changed.wait_for(guard, std::chrono::seconds(5), [&]() { return (0 < context.write_events.load()) || context.failed.load(); });
                bool duplicate_event =
                    context.event_changed.wait_for(guard, std::chrono::milliseconds(30), [&]() { return (1 < context.write_events.load()) || context.failed.load(); });
                valid = valid && (false == duplicate_event);
            }
            multiplexer.event_loop_break_concurrent(handle, 1);
            return_t join_result = event_loop.join();
            loop_result = (errorcode_t::success == join_result) ? loop_state.result : join_result;
        }
        valid = valid && (errorcode_t::success == loop_result) && (1 == context.write_events.load()) && (false == context.failed.load());
    }

    if (handle) {
        multiplexer.unbind(handle, sockets[0], &context.identity);
        multiplexer.close(handle);
    }
    if (0 <= sockets[0]) {
        close(sockets[0]);
    }
    if (0 <= sockets[1]) {
        close(sockets[1]);
    }

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "EPOLLOUT is dispatched only while enabled and stale registration identities are rejected");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_epoll_operation_lease_drain() {
    multiplexer_epoll multiplexer;
    multiplexer_context_t* handle = nullptr;
    multiplexer_operation_lease operation_lease;
    multiplexer_operation_lease rejected_lease;
    bool valid = (errorcode_t::success == multiplexer.open(&handle, 8));

    if (valid) {
        valid = (errorcode_t::success == multiplexer.acquire_operation(handle, &operation_lease));
    }
    if (valid) {
        valid = (errorcode_t::success == multiplexer.request_shutdown(handle));
    }
    if (valid) {
        return_t rejected = multiplexer.acquire_operation(handle, &rejected_lease);
        valid = (errorcode_t::invalid_context == rejected) && (false == rejected_lease.valid());
    }
    if (valid) {
        valid = (errorcode_t::invalid_context == multiplexer.close(handle));
    }
    operation_lease.reset();
    rejected_lease.reset();
    if (handle) {
        return_t close_result = multiplexer.close(handle);
        valid = valid && (errorcode_t::success == close_result);
        if (errorcode_t::success == close_result) {
            handle = nullptr;
        }
    }

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "epoll rejects new operation leases after shutdown and retains Context until existing leases drain");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

void testcase_network_epoll_fd_reuse() {
    _test_case.begin("epoll stale event and FD reuse");
    test_network_epoll_fd_reuse();
    test_network_epoll_write_interest();
    test_network_epoll_operation_lease_drain();
}
