/**
 * @file testcase_network_iocp_lifetime.cpp
 * @desc Windows IOCP Session lifetime and completion regressions.
 *
 * Scenarios cover Receive operation pinning, retirement/re-arm exclusion,
 * asynchronous Send FIFO order, control-completion barriers, immediate Send
 * submission failure, shutdown cancellation, and abort while a Send is pending.
 * Each scenario owns its own loopback sockets, Session, and completion state.
 */
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <hotplace/test/testcase/net/sample.hpp>
#include <mutex>
#include <string>
#include <utility>

namespace hotplace {
namespace net {
/* Test seam: keep native Receive submission in Network Server while allowing
 * the isolated Session lifetime tests to exercise the same submission path. */
class network_server_iocp_test_access {
   public:
    static return_t submit(network_session* session) {
        network_server server;
        return server.submit_session_read(nullptr, session);
    }

    static return_t set_send_completion_gate(network_multiplexer_context_t* context, void (*hook)(void*), void* parameter) {
        return network_server::set_iocp_send_completion_test_hook(context, hook, parameter);
    }

    static return_t set_send_prepare_gate(network_multiplexer_context_t* context, void (*hook)(void*), void* parameter) {
        return network_server::set_iocp_send_prepare_test_hook(context, hook, parameter);
    }

    static bool send_pending(network_session* session) {
        if (nullptr == session) {
            return false;
        }
        critical_section_guard guard(session->_lock);
        socket_context_t* socket_handle = session->_session.netsock.event_handle;
        return socket_handle && (socket_handle->send_inflight || session->_send_kick_pending);
    }

    static return_t complete_control_send(void* context, network_session* session, uint32 transferred, bool succeeded, return_t* wait_result) {
        if ((nullptr == context) || (nullptr == session) || (nullptr == wait_result)) {
            return errorcode_t::invalid_parameter;
        }
        *wait_result = errorcode_t::unexpected;

        socket_context_t* socket_handle = nullptr;
        {
            critical_section_guard guard(session->_lock);
            socket_handle = session->_session.netsock.event_handle;
            if (session->_retiring || (nullptr == socket_handle) || (INVALID_SOCKET == socket_handle->fd) || socket_handle->send_inflight ||
                (session->_server_context != context)) {
                return errorcode_t::invalid_context;
            }
        }

        const byte_t control_bytes[] = {'C', 'T', 'L'};
        binary_t control_wire(control_bytes, control_bytes + RTL_NUMBER_OF(control_bytes));
        return_t ret = session->_wire_stream.enqueue_send(std::move(control_wire));
        const char* data = nullptr;
        size_t size = 0;
        if (errorcode_t::success == ret) {
            ret = session->_wire_stream.begin_async(&data, &size);
        }
        if (errorcode_t::success != ret) {
            return ret;
        }

        /* Force deferred clear to settle with the synthetic completion. */
        session->_wire_stream.clear_send();

        io::multiplexer_operation_lease operation_lease;
        ret = network_server::acquire_session_send_lease(context, &operation_lease);
        if (errorcode_t::success != ret) {
            return ret;
        }
        ret = network_server::pin_session_send(context);
        if (errorcode_t::success != ret) {
            return ret;
        }
        {
            critical_section_guard guard(session->_lock);
            session->addref();
            ++session->_io_pending_count;
            session->_send_operation_lease = std::move(operation_lease);
            ++session->_wire_send_generation;
            socket_handle->send_overlapped = OVERLAPPED{};
            socket_handle->send_wsabuf.buf = const_cast<char*>(data);
            socket_handle->send_wsabuf.len = (ULONG)size;
            socket_handle->send_source = socket_send_source_adapter_wire;
            socket_handle->send_inflight = true;
        }

        ret = network_server::complete_session_send(context, session, transferred, succeeded);
        *wait_result = session->wait_control_wire();
        return ret;
    }
};
}  // namespace net
}  // namespace hotplace

/*
 * IOCP loopback lifetime regression:
 *
 *   TCP/UDP loopback peer -> WSARecv / WSARecvFrom
 *          |                 operation reference acquired before submit
 *          v
 *   ACTIVE Session -> RETIRING Session
 *          |             stop re-arm + close native socket
 *          v
 *   IOCP completion (success / aborted)
 *          |             verify completion key + embedded OVERLAPPED
 *          v
 *   release adapter socket_context_t exactly once
 *          |
 *   release operation reference -> final Session release (when no other refs)
 *
 * On cancellation, the native socket is closed first. The operation reference
 * preserves the Session and embedded OVERLAPPED; the adapter context is freed
 * only after the cancellation completion has been consumed.
 */
class network_session_iocp_test_socket : public server_socket {
   public:
    network_session_iocp_test_socket(bool& closed, bool& destroyed, int socket_type) : _closed(closed), _destroyed(destroyed), _socket_type(socket_type) {}
    ~network_session_iocp_test_socket() override { _destroyed = true; }
    return_t close(socket_context_t* handle) override {
        _closed = true;
        if (handle) delete handle;
        return errorcode_t::success;
    }
    int socket_type() const override { return _socket_type; }

   private:
    bool& _closed;
    bool& _destroyed;
    int _socket_type;
};

static bool create_network_session_iocp_pair(SOCKET* client_socket, SOCKET* accepted_socket, sockaddr_storage_t* peer_address) {
    if (nullptr == client_socket || nullptr == accepted_socket || nullptr == peer_address) {
        return false;
    }

    *client_socket = INVALID_SOCKET;
    *accepted_socket = INVALID_SOCKET;
    SOCKET listener = WSASocket(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED);
    if (INVALID_SOCKET == listener) {
        return false;
    }

    sockaddr_in local_address = {};
    local_address.sin_family = AF_INET;
    local_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    local_address.sin_port = 0;
    bool valid = (SOCKET_ERROR != bind(listener, (sockaddr*)&local_address, sizeof(local_address))) && (SOCKET_ERROR != listen(listener, 1));

    int address_length = sizeof(local_address);
    if (valid) {
        valid = (SOCKET_ERROR != getsockname(listener, (sockaddr*)&local_address, &address_length));
    }

    SOCKET client = INVALID_SOCKET;
    if (valid) {
        client = WSASocket(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED);
        valid = (INVALID_SOCKET != client) && (SOCKET_ERROR != connect(client, (sockaddr*)&local_address, sizeof(local_address)));
    }

    sockaddr_storage_t peer = {};
    int peer_length = sizeof(peer);
    SOCKET accepted = INVALID_SOCKET;
    if (valid) {
        accepted = accept(listener, (sockaddr*)&peer, &peer_length);
        valid = (INVALID_SOCKET != accepted);
    }

    closesocket(listener);
    if (false == valid) {
        if (INVALID_SOCKET != client) {
            closesocket(client);
        }
        if (INVALID_SOCKET != accepted) {
            closesocket(accepted);
        }
        return false;
    }

    *client_socket = client;
    *accepted_socket = accepted;
    *peer_address = peer;
    return true;
}

static bool create_network_session_iocp_datagram_pair(SOCKET* client_socket, SOCKET* server_socket, sockaddr_storage_t* server_address) {
    if (nullptr == client_socket || nullptr == server_socket || nullptr == server_address) {
        return false;
    }

    *client_socket = INVALID_SOCKET;
    *server_socket = INVALID_SOCKET;
    SOCKET server = WSASocket(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED);
    if (INVALID_SOCKET == server) {
        return false;
    }

    sockaddr_in local_address = {};
    local_address.sin_family = AF_INET;
    local_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    local_address.sin_port = 0;
    bool valid = (SOCKET_ERROR != bind(server, (sockaddr*)&local_address, sizeof(local_address)));

    int address_length = sizeof(local_address);
    if (valid) {
        valid = (SOCKET_ERROR != getsockname(server, (sockaddr*)&local_address, &address_length));
    }

    SOCKET client = INVALID_SOCKET;
    if (valid) {
        client = WSASocket(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED);
        valid = (INVALID_SOCKET != client);
    }

    if (false == valid) {
        closesocket(server);
        if (INVALID_SOCKET != client) {
            closesocket(client);
        }
        return false;
    }

    sockaddr_storage_t address = {};
    memcpy(&address, &local_address, sizeof(local_address));
    *client_socket = client;
    *server_socket = server;
    *server_address = address;
    return true;
}

static return_t test_network_session_iocp_operation_completion(bool datagram, bool cancel_operation) {
    bool closed = false;
    bool destroyed = false;
    network_session_iocp_test_socket* socket = new network_session_iocp_test_socket(closed, destroyed, datagram ? SOCK_DGRAM : SOCK_STREAM);

    SOCKET client_socket = INVALID_SOCKET;
    SOCKET accepted_socket = INVALID_SOCKET;
    sockaddr_storage_t peer_address = {};
    bool valid = datagram ? create_network_session_iocp_datagram_pair(&client_socket, &accepted_socket, &peer_address)
                          : create_network_session_iocp_pair(&client_socket, &accepted_socket, &peer_address);

    network_session* session = nullptr;
    socket_context_t* socket_handle = nullptr;
    HANDLE completion_port = nullptr;
    network_session* operation_session = nullptr;
    OVERLAPPED* operation = nullptr;
    bool operation_submitted = false;

    if (valid) {
        socket_handle = new socket_context_t((socket_t)accepted_socket);
        session = new network_session(socket, &peer_address);
        return_t connected = session->connected((handle_t)accepted_socket, &peer_address, socket_handle);
        valid = (errorcode_t::success == connected);

        if (valid) {
            completion_port = CreateIoCompletionPort((HANDLE)accepted_socket, nullptr, (ULONG_PTR)session, 0);
            valid = (nullptr != completion_port);
        }

        if (valid) {
            operation_session = session;
            operation = &session->get_buffer()->overlapped;
            return_t submitted = hotplace::net::network_server_iocp_test_access::submit(session);
            valid = (errorcode_t::success == submitted);
            operation_submitted = valid;
            if (false == operation_submitted) {
                operation_session = nullptr;  // synchronous failure already rolled back the pin
            }
        }

        if (operation_submitted) {
            /* Drop the creator/manager-like reference; only the I/O pin remains. */
            session->release();
            session = nullptr;
            valid = valid && (false == closed);

            if (cancel_operation) {
                socket_handle->close_fd(true);
            } else {
                const char payload = 'x';
                int sent = 0;
                if (datagram) {
                    sent = sendto(client_socket, &payload, sizeof(payload), 0, (sockaddr*)&peer_address, sizeof(sockaddr_in));
                } else {
                    sent = send(client_socket, &payload, sizeof(payload), 0);
                }
                if (1 != sent) {
                    valid = false;
                    closesocket(client_socket);
                    client_socket = INVALID_SOCKET;
                }
            }

            DWORD transferred = 0;
            ULONG_PTR completion_key = 0;
            OVERLAPPED* completed_operation = nullptr;
            BOOL completed = GetQueuedCompletionStatus(completion_port, &transferred, &completion_key, &completed_operation, 5000);
            DWORD completion_error = completed ? ERROR_SUCCESS : GetLastError();

            if ((FALSE == completed) && (nullptr == completed_operation)) {
                /* Force cancellation and make one final bounded attempt to collect it. */
                socket_handle->close_fd(true);
                completed = GetQueuedCompletionStatus(completion_port, &transferred, &completion_key, &completed_operation, 5000);
                completion_error = completed ? ERROR_SUCCESS : GetLastError();
            }

            bool operation_completed = (nullptr != completed_operation);
            valid = valid && operation_completed && (operation == completed_operation) && ((ULONG_PTR)operation_session == completion_key);
            if (cancel_operation) {
                valid = valid && (FALSE == completed) && (ERROR_OPERATION_ABORTED == completion_error);
            } else {
                valid = valid && (TRUE == completed) && (1 == transferred);
            }

            if (operation_completed) {
                operation_session->release();  // completion releases the operation pin
                operation_session = nullptr;
                valid = valid && closed;
            }
        }
    }

    if (session) {
        session->release();
        session = nullptr;
    }
    if (operation_session) {
        /* No completion was observed: do not free storage that the kernel may still reference. */
        valid = false;
    }
    if (nullptr != completion_port) {
        CloseHandle(completion_port);
    }
    if (INVALID_SOCKET != client_socket) {
        closesocket(client_socket);
    }
    if ((INVALID_SOCKET != accepted_socket) && (nullptr == socket_handle)) {
        closesocket(accepted_socket);
    }

    socket->release();
    valid = valid && destroyed;
    const char* description =
        datagram
            ? (cancel_operation ? "IOCP WSARecvFrom cancellation releases the Session operation pin" : "IOCP WSARecvFrom completion releases the Session operation pin")
            : (cancel_operation ? "IOCP WSARecv cancellation releases the Session operation pin" : "IOCP WSARecv completion releases the Session operation pin");
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, description);
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_session_iocp_retirement_blocks_rearm() {
    bool closed = false;
    bool destroyed = false;
    network_session_iocp_test_socket* socket = new network_session_iocp_test_socket(closed, destroyed, SOCK_STREAM);

    SOCKET client_socket = INVALID_SOCKET;
    SOCKET accepted_socket = INVALID_SOCKET;
    sockaddr_storage_t peer_address = {};
    bool valid = create_network_session_iocp_pair(&client_socket, &accepted_socket, &peer_address);

    socket_context_t* socket_handle = nullptr;
    HANDLE completion_port = nullptr;
    network_session* session = nullptr;
    network_session* manager_reference = nullptr;
    OVERLAPPED* operation = nullptr;
    bool operation_submitted = false;

    if (valid) {
        socket_handle = new socket_context_t((socket_t)accepted_socket);
        network_session_manager manager;
        return_t connected = manager.connected((handle_t)accepted_socket, &peer_address, socket, socket_handle, &session);
        valid = (errorcode_t::success == connected) && (nullptr != session);
        if (errorcode_t::success != connected) {
            delete socket_handle;
            socket_handle = nullptr;
            accepted_socket = INVALID_SOCKET;
        }

        if (valid) {
            completion_port = CreateIoCompletionPort((HANDLE)accepted_socket, nullptr, (ULONG_PTR)session, 0);
            valid = (nullptr != completion_port);
        }
        if (valid) {
            operation = &session->get_buffer()->overlapped;
            return_t submitted = hotplace::net::network_server_iocp_test_access::submit(session);
            operation_submitted = (errorcode_t::success == submitted);
            valid = valid && operation_submitted;
        }
        if (operation_submitted) {
            return_t retired = manager.ready_to_close((handle_t)accepted_socket, &manager_reference);
            valid = valid && (errorcode_t::success == retired) && (session == manager_reference);

            return_t rearm = hotplace::net::network_server_iocp_test_access::submit(session);
            valid = valid && (errorcode_t::invalid_context == rearm);

            socket_handle->close_fd(true);
            if (manager_reference) {
                manager_reference->release();
                manager_reference = nullptr;
            }

            DWORD transferred = 0;
            ULONG_PTR completion_key = 0;
            OVERLAPPED* completed_operation = nullptr;
            BOOL completed = GetQueuedCompletionStatus(completion_port, &transferred, &completion_key, &completed_operation, 5000);
            DWORD completion_error = completed ? ERROR_SUCCESS : GetLastError();
            valid = valid && (FALSE == completed) && (ERROR_OPERATION_ABORTED == completion_error) && (operation == completed_operation) &&
                    ((ULONG_PTR)session == completion_key);

            if (completed_operation) {
                session->release();  // the canceled receive releases its operation pin
                session = nullptr;
                valid = valid && closed;
            }
        }
        if (manager_reference) {
            manager_reference->release();
            manager_reference = nullptr;
        }
        if (session) {
            /* Preserve pending OVERLAPPED storage if completion was not observed. */
            valid = false;
            session = nullptr;
        }
    }

    if (completion_port) {
        CloseHandle(completion_port);
    }
    if (INVALID_SOCKET != client_socket) {
        closesocket(client_socket);
    }
    if ((INVALID_SOCKET != accepted_socket) && (nullptr == socket_handle)) {
        closesocket(accepted_socket);
    }
    socket->release();
    valid = valid && destroyed;
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "IOCP retirement blocks receive re-arm and preserves the pending cancellation reference");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

struct network_session_iocp_send_test_state {
    critical_section lock;
    std::condition_variable_any changed;
    uint16 port;
    SOCKET listen_socket;
    size_t accepted_close_count;
    bool connected;
    bool send_called;
    bool zero_byte_control_probe;
    bool failed_send_completion_probe;
    bool immediate_submission_failure_probe;
    void* server_context;
    size_t disconnect_count;
    bool large_output;
    bool abort_while_send_pending;
    bool completion_gate_release;
    bool completion_gate_entered;
    bool completion_gate_timeout;
    bool prepare_gate_release;
    bool prepare_gate_entered;
    bool prepare_gate_timeout;
    bool external_send_mode;
    bool session_captured;
    network_session* retained_session;
    bool send_pending;
    return_t abort_send;
    std::string payload;
    network_protocol_send_kind_t disposition;
    return_t first_send;
    return_t second_send;

    explicit network_session_iocp_send_test_state(network_protocol_send_kind_t output_disposition = protocol_send_data)
        : port(0),
          listen_socket(INVALID_SOCKET),
          accepted_close_count(0),
          connected(false),
          send_called(false),
          zero_byte_control_probe(false),
          failed_send_completion_probe(false),
          immediate_submission_failure_probe(false),
          server_context(nullptr),
          disconnect_count(0),
          large_output(false),
          abort_while_send_pending(false),
          completion_gate_release(false),
          completion_gate_entered(false),
          completion_gate_timeout(false),
          prepare_gate_release(false),
          prepare_gate_entered(false),
          prepare_gate_timeout(false),
          external_send_mode(false),
          session_captured(false),
          retained_session(nullptr),
          send_pending(false),
          abort_send(errorcode_t::unexpected),
          disposition(output_disposition),
          first_send(errorcode_t::unexpected),
          second_send(errorcode_t::unexpected) {}
};

struct network_session_iocp_lifetime_worker_state {
    enum operation_t { send_application_data, close_server } operation;
    network_session* session{nullptr};
    network_server* server{nullptr};
    network_multiplexer_context_t* handle{nullptr};
    network_session_iocp_send_test_state* test_state{nullptr};
    std::atomic<int32_t>* close_result{nullptr};
    std::atomic<bool>* close_started{nullptr};
    std::atomic<bool>* close_completed{nullptr};
};

static return_t network_session_iocp_lifetime_worker(void* parameter) {
    network_session_iocp_lifetime_worker_state* state = static_cast<network_session_iocp_lifetime_worker_state*>(parameter);
    if ((nullptr == state) || (nullptr == state->test_state)) {
        return errorcode_t::invalid_parameter;
    }

    if (network_session_iocp_lifetime_worker_state::send_application_data == state->operation) {
        if (nullptr == state->session) {
            return errorcode_t::invalid_parameter;
        }
        return_t ret = state->session->send("R", 1);
        {
            critical_section_guard guard(state->test_state->lock);
            state->test_state->first_send = ret;
            state->test_state->send_called = true;
        }
        state->test_state->changed.notify_all();
        return ret;
    }

    if ((nullptr == state->server) || (nullptr == state->handle) || (nullptr == state->close_result) || (nullptr == state->close_started) ||
        (nullptr == state->close_completed)) {
        return errorcode_t::invalid_parameter;
    }
    {
        critical_section_guard guard(state->test_state->lock);
        state->close_started->store(true);
    }
    state->test_state->changed.notify_all();
    return_t ret = state->server->close(state->handle);
    state->close_result->store((int32_t)ret);
    {
        critical_section_guard guard(state->test_state->lock);
        state->close_completed->store(true);
    }
    state->test_state->changed.notify_all();
    return ret;
}

class network_session_iocp_send_test_socket : public naive_tcp_server_socket {
   public:
    explicit network_session_iocp_send_test_socket(network_session_iocp_send_test_state* state) : _state(state) {}

    return_t open(socket_context_t** handle, unsigned int family, uint16 port) override {
        return_t ret = naive_tcp_server_socket::open(handle, family, port);
        if (errorcode_t::success == ret && handle && *handle) {
            sockaddr_in address = {};
            int address_length = sizeof(address);
            if (0 == getsockname((*handle)->fd, (sockaddr*)&address, &address_length)) {
                _state->port = ntohs(address.sin_port);
                _state->listen_socket = (*handle)->fd;
            } else {
                ret = get_lasterror(-1);
            }
        }
        return ret;
    }

    return_t close(socket_context_t* handle) override {
        if (handle && (handle->fd != _state->listen_socket)) {
            critical_section_guard guard(_state->lock);
            ++_state->accepted_close_count;
            _state->changed.notify_all();
        }
        return naive_tcp_server_socket::close(handle);
    }

   private:
    network_session_iocp_send_test_state* _state;
};

class network_session_iocp_send_test_protocol : public network_protocol {
   public:
    using network_protocol::read_stream;

    return_t is_kind_of(void* stream, size_t stream_size) const override {
        return (nullptr != stream && 0 != stream_size) ? errorcode_t::success : errorcode_t::more_data;
    }

    return_t read_stream(basic_stream* stream, size_t* consumed_size, protocol_state_t* state, int* priority = nullptr) override {
        if (nullptr == stream || nullptr == consumed_size || nullptr == state) {
            return errorcode_t::invalid_parameter;
        }
        *consumed_size = stream->size() ? 1 : 0;
        *state = (0 != *consumed_size) ? protocol_state_t::complete : protocol_state_t::data;
        if (priority) {
            *priority = 0;
        }
        return (0 != *consumed_size) ? errorcode_t::success : errorcode_t::more_data;
    }

    const char* protocol_id() const override { return "iocp-send-fifo-probe"; }
};

static return_t network_session_iocp_send_test_callback(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* parameter) {
    (void)data_count;
    (void)callback_control;
    network_session_iocp_send_test_state* state = static_cast<network_session_iocp_send_test_state*>(parameter);
    if (nullptr == state) {
        return errorcode_t::invalid_parameter;
    }

    if (multiplexer_event_type_t::mux_connect == type) {
        critical_section_guard guard(state->lock);
        state->connected = true;
        state->changed.notify_all();
    } else if (multiplexer_event_type_t::mux_disconnect == type) {
        critical_section_guard guard(state->lock);
        ++state->disconnect_count;
        state->changed.notify_all();
    } else if (multiplexer_event_type_t::mux_read == type) {
        network_session* session_object = data_array ? static_cast<network_session*>(data_array[3]) : nullptr;
        if (session_object && state->external_send_mode) {
            critical_section_guard guard(state->lock);
            if (nullptr == state->retained_session) {
                session_object->addref();
                state->retained_session = session_object;
                state->session_captured = true;
                state->changed.notify_all();
            }
            return errorcode_t::success;
        }
        if (session_object) {
            return_t first = errorcode_t::success;
            return_t second = errorcode_t::success;
            bool send_pending = false;
            return_t abort_send = errorcode_t::success;
            if (state->zero_byte_control_probe || state->failed_send_completion_probe) {
                first = network_server_iocp_test_access::complete_control_send(state->server_context, session_object, state->zero_byte_control_probe ? 0 : 1,
                                                                               state->zero_byte_control_probe, &second);
            } else if (state->immediate_submission_failure_probe) {
                netsocket_t* socket_info = session_object->socket_info();
                socket_context_t* socket_handle = socket_info ? socket_info->event_handle : nullptr;
                if ((nullptr == socket_handle) || (INVALID_SOCKET == socket_handle->fd)) {
                    first = errorcode_t::invalid_context;
                } else if (SOCKET_ERROR == shutdown(socket_handle->fd, SD_SEND)) {
                    first = get_lasterror(-1);
                } else {
                    /* Keep the receive half alive; WSASend must fail synchronously with WSAESHUTDOWN. */
                    first = session_object->send("FAIL", 4);
                }
            } else if (state->large_output) {
                netsocket_t* socket_info = session_object->socket_info();
                socket_context_t* socket_handle = socket_info ? socket_info->event_handle : nullptr;
                int send_buffer = state->abort_while_send_pending ? 1 : 4096;
                if (nullptr == socket_handle) {
                    first = errorcode_t::invalid_context;
                } else if (SOCKET_ERROR == setsockopt(socket_handle->fd, SOL_SOCKET, SO_SNDBUF, (const char*)&send_buffer, sizeof(send_buffer))) {
                    first = get_lasterror(-1);
                } else {
                    first = session_object->send(state->payload.data(), state->payload.size());
                    if ((errorcode_t::success == first) && state->abort_while_send_pending) {
                        /*
                         * Atomically enqueue TAIL and the abort marker while
                         * capturing whether the original payload Send is pending.
                         * No second Send may be submitted between these actions.
                         */
                        second = session_object->queue_abort("TAIL", 4, &send_pending);
                        abort_send = second;
                    } else if (errorcode_t::success == first) {
                        send_pending = network_server_iocp_test_access::send_pending(session_object);
                    }
                }
            } else if (protocol_send_data == state->disposition) {
                first = session_object->send("R", 1);
                second = session_object->send("S", 1);
            } else {
                const byte_t first_byte = 'R';
                const byte_t second_byte = 'S';
                first = session_object->queue_send(&first_byte, 1);
                if (errorcode_t::success == first) {
                    first = session_object->queue_send(&second_byte, 1);
                }
                if (errorcode_t::success == first) {
                    first = (protocol_send_close_after_flush == state->disposition) ? session_object->queue_close_after_flush() : session_object->queue_abort();
                }
                if (errorcode_t::success == first) {
                    second = session_object->send("", 0);
                }
            }
            critical_section_guard guard(state->lock);
            state->first_send = first;
            state->second_send = second;
            state->send_pending = send_pending;
            state->abort_send = abort_send;
            if (state->abort_while_send_pending) {
                state->completion_gate_release = true;
            }
            state->send_called = true;
            state->changed.notify_all();
        }
    }
    return errorcode_t::success;
}

static void network_session_iocp_send_prepare_gate(void* parameter) {
    network_session_iocp_send_test_state* state = static_cast<network_session_iocp_send_test_state*>(parameter);
    if (nullptr == state) {
        return;
    }

    critical_section_guard critical_guard(state->lock, false);
    std::unique_lock<critical_section_guard> guard(critical_guard);
    state->prepare_gate_entered = true;
    state->changed.notify_all();
    bool released = state->changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state->prepare_gate_release; });
    state->prepare_gate_timeout = (false == released);
    state->changed.notify_all();
}

static void network_session_iocp_send_completion_gate(void* parameter) {
    network_session_iocp_send_test_state* state = static_cast<network_session_iocp_send_test_state*>(parameter);
    if (nullptr == state) {
        return;
    }

    critical_section_guard critical_guard(state->lock, false);
    std::unique_lock<critical_section_guard> guard(critical_guard);
    state->completion_gate_entered = true;
    state->changed.notify_all();
    bool released = state->changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state->completion_gate_release; });
    state->completion_gate_timeout = (false == released);
    state->changed.notify_all();
}

static return_t test_network_session_iocp_async_send_fifo(network_protocol_send_kind_t disposition = protocol_send_data, const char* expected = "RS",
                                                          bool expect_close = false) {
    network_session_iocp_send_test_state state(disposition);
    network_server server;
    network_session_iocp_send_test_socket* server_socket = new network_session_iocp_send_test_socket(&state);
    network_session_iocp_send_test_protocol* protocol = new network_session_iocp_send_test_protocol();
    network_multiplexer_context_t* handle = nullptr;
    SOCKET client = INVALID_SOCKET;
    bool server_open = false;
    bool valid = true;
    const char* failure_stage = "server.open";
    int peer_close_result = -2;
    int peer_close_error = 0;

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_session_iocp_send_test_callback, &state);
    server_open = (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port);
    valid = valid && server_open;

    if (valid) {
        failure_stage = "server.add_protocol";
        ret = server.add_protocol(handle, protocol);
        valid = valid && (errorcode_t::success == ret);
    }
    if (valid) {
        failure_stage = "server.consumer_loop_run";
        ret = server.consumer_loop_run(handle, 1);
        valid = valid && (errorcode_t::success == ret);
    }
    if (valid) {
        failure_stage = "server.event_loop_run";
        ret = server.event_loop_run(handle, 1);
        valid = valid && (errorcode_t::success == ret);
    }
    if (valid) {
        failure_stage = "client.socket";
        client = WSASocket(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED);
        valid = (INVALID_SOCKET != client);
    }
    if (valid) {
        failure_stage = "client.connect";
        sockaddr_in address = {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = htons(state.port);
        valid = (SOCKET_ERROR != connect(client, (sockaddr*)&address, sizeof(address)));
    }

    if (valid) {
        failure_stage = "server.accept";
        critical_section_guard critical_guard(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.connected; });
    }
    if (valid) {
        failure_stage = "client.send-trigger";
        valid = (1 == send(client, "x", 1, 0));
    }
    if (valid) {
        failure_stage = "callback.output-submit";
        critical_section_guard critical_guard(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard);
        bool callback_completed = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.send_called; });
        valid = callback_completed && (errorcode_t::success == state.first_send) && (errorcode_t::success == state.second_send);
        if (false == valid) {
            failure_stage = callback_completed ? "callback.output-submit-result" : "callback.output-submit-timeout";
            peer_close_result = (int)state.first_send;
            peer_close_error = (int)state.second_send;
        }
    }

    std::string received;
    if (valid) {
        failure_stage = "client.receive-payload";
        DWORD timeout = 5000;
        setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));
        char buffer[2] = {};
        size_t expected_size = std::strlen(expected);
        while (received.size() < expected_size) {
            int count = recv(client, buffer, (int)(sizeof(buffer) < expected_size - received.size() ? sizeof(buffer) : expected_size - received.size()), 0);
            if (count <= 0) {
                valid = false;
                break;
            }
            received.append(buffer, buffer + count);
        }
        valid = valid && (expected == received);
        if (valid && expect_close) {
            failure_stage = "client.receive-close";
            char extra = 0;
            peer_close_result = recv(client, &extra, 1, 0);
            peer_close_error = (SOCKET_ERROR == peer_close_result) ? WSAGetLastError() : 0;
            valid = (0 == peer_close_result);
        }
    }

    if (nullptr != handle) {
        if (valid) {
            failure_stage = "server.close";
        }
        return_t close_ret = server.close(handle);
        valid = valid && (errorcode_t::success == close_ret);
        handle = nullptr;
    }
    if (INVALID_SOCKET != client) {
        closesocket(client);
    }
    protocol->release();
    server_socket->release();

    std::string description = (expect_close ? ((protocol_send_abort == disposition) ? "IOCP abort retires the Session without sending staged plaintext"
                                                                                    : "IOCP close-after-flush drains ordered output before Session retirement")
                                            : "IOCP Send submits one stable FIFO head and advances to the next queued application write in order");
    if (false == valid) {
        description += " [failed at ";
        description += failure_stage;
        if (("client.receive-close" == std::string(failure_stage)) || ("callback.output-submit-result" == std::string(failure_stage))) {
            description += ", first=";
            description += std::to_string(peer_close_result);
            description += ", second=";
            description += std::to_string(peer_close_error);
            if ("client.receive-close" == std::string(failure_stage)) {
                description += ", WSA=";
                description += std::to_string(peer_close_error);
            }
        }
        description += "]";
    }
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, description.c_str());
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_session_iocp_control_completion_fails_barrier(bool zero_byte) {
    network_session_iocp_send_test_state state;
    state.zero_byte_control_probe = zero_byte;
    state.failed_send_completion_probe = (false == zero_byte);

    network_server server;
    network_session_iocp_send_test_socket* server_socket = new network_session_iocp_send_test_socket(&state);
    network_session_iocp_send_test_protocol* protocol = new network_session_iocp_send_test_protocol();
    network_multiplexer_context_t* handle = nullptr;
    SOCKET client = INVALID_SOCKET;
    bool valid = true;
    const char* failure_stage = "server.open";

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_session_iocp_send_test_callback, &state);
    valid = (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port);
    state.server_context = handle;

    if (valid) {
        failure_stage = "server.add_protocol";
        ret = server.add_protocol(handle, protocol);
        valid = (errorcode_t::success == ret);
    }
    if (valid) {
        failure_stage = "server.consumer_loop_run";
        ret = server.consumer_loop_run(handle, 1);
        valid = (errorcode_t::success == ret);
    }
    if (valid) {
        failure_stage = "server.event_loop_run";
        ret = server.event_loop_run(handle, 1);
        valid = (errorcode_t::success == ret);
    }
    if (valid) {
        failure_stage = "client.socket";
        client = WSASocket(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED);
        valid = (INVALID_SOCKET != client);
    }
    if (valid) {
        failure_stage = "client.connect";
        sockaddr_in address = {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = htons(state.port);
        valid = (SOCKET_ERROR != connect(client, (sockaddr*)&address, sizeof(address)));
    }
    if (valid) {
        failure_stage = "server.accept";
        critical_section_guard critical_guard(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.connected; });
    }
    if (valid) {
        failure_stage = "client.send-trigger";
        valid = (1 == send(client, "x", 1, 0));
    }
    if (valid) {
        failure_stage = "callback.zero-byte-completion";
        critical_section_guard critical_guard(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.send_called; }) && (errorcode_t::disconnect == state.first_send) &&
                (errorcode_t::disconnect == state.second_send) && (1 == state.disconnect_count);
    }

    if (nullptr != handle) {
        ret = server.close(handle);
        valid = valid && (errorcode_t::success == ret);
        handle = nullptr;
    }

    size_t accepted_close_count = 0;
    {
        critical_section_guard guard(state.lock);
        accepted_close_count = state.accepted_close_count;
    }
    valid = valid && (1 == accepted_close_count);

    if (INVALID_SOCKET != client) {
        closesocket(client);
    }
    protocol->release();
    server_socket->release();

    std::string description = zero_byte ? "IOCP zero-byte Send completion with deferred Wire clear fails the TLS control-output barrier and retires the Session"
                                        : "IOCP failed Send completion with deferred Wire clear fails the TLS control-output barrier and retires the Session";
    if (false == valid) {
        description += " [failed at ";
        description += failure_stage;
        description += ", completion=";
        description += std::to_string((int)state.first_send);
        description += ", barrier=";
        description += std::to_string((int)state.second_send);
        description += ", disconnects=";
        description += std::to_string(state.disconnect_count);
        description += ", accepted closes=";
        description += std::to_string(accepted_close_count);
        description += "]";
    }
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter,
                    zero_byte ? "test_network_session_iocp_zero_byte_control_completion_fails_barrier" : "test_network_session_iocp_failed_send_completion_fails_barrier",
                    description.c_str());
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_session_iocp_immediate_send_submission_failure() {
    network_session_iocp_send_test_state state;
    state.immediate_submission_failure_probe = true;

    network_server server;
    network_session_iocp_send_test_socket* server_socket = new network_session_iocp_send_test_socket(&state);
    network_session_iocp_send_test_protocol* protocol = new network_session_iocp_send_test_protocol();
    network_multiplexer_context_t* handle = nullptr;
    SOCKET client = INVALID_SOCKET;
    bool valid = true;
    const char* failure_stage = "server.open";

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_session_iocp_send_test_callback, &state);
    valid = (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port);
    state.server_context = handle;

    if (valid) {
        failure_stage = "server.add_protocol";
        ret = server.add_protocol(handle, protocol);
        valid = (errorcode_t::success == ret);
    }
    if (valid) {
        failure_stage = "server.consumer_loop_run";
        ret = server.consumer_loop_run(handle, 1);
        valid = (errorcode_t::success == ret);
    }
    if (valid) {
        failure_stage = "server.event_loop_run";
        ret = server.event_loop_run(handle, 1);
        valid = (errorcode_t::success == ret);
    }
    if (valid) {
        failure_stage = "client.socket";
        client = WSASocket(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED);
        valid = (INVALID_SOCKET != client);
    }
    if (valid) {
        failure_stage = "client.connect";
        sockaddr_in address = {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = htons(state.port);
        valid = (SOCKET_ERROR != connect(client, (sockaddr*)&address, sizeof(address)));
    }
    if (valid) {
        failure_stage = "server.accept";
        critical_section_guard critical_guard(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.connected; });
    }
    if (valid) {
        failure_stage = "client.send-trigger";
        valid = (1 == send(client, "x", 1, 0));
    }
    if (valid) {
        failure_stage = "callback.immediate-submit-failure";
        critical_section_guard critical_guard(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.send_called && (1 == state.disconnect_count); }) &&
                (WSAESHUTDOWN == state.first_send.code);
    }

    if (nullptr != handle) {
        ret = server.close(handle);
        valid = valid && (errorcode_t::success == ret);
        handle = nullptr;
    }

    size_t accepted_close_count = 0;
    {
        critical_section_guard guard(state.lock);
        accepted_close_count = state.accepted_close_count;
    }
    valid = valid && (1 == accepted_close_count);

    if (INVALID_SOCKET != client) {
        closesocket(client);
    }
    protocol->release();
    server_socket->release();

    std::string description = "IOCP immediate WSASend submission failure rolls back the Wire lease and retires the Session exactly once";
    if (false == valid) {
        description += " [failed at ";
        description += failure_stage;
        description += ", send=";
        description += std::to_string((int)state.first_send);
        description += ", disconnects=";
        description += std::to_string(state.disconnect_count);
        description += ", accepted closes=";
        description += std::to_string(accepted_close_count);
        description += "]";
    }
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, description.c_str());
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_session_iocp_send_shutdown_during_preparation() {
    network_session_iocp_send_test_state state;
    state.external_send_mode = true;
    network_server server;
    network_session_iocp_send_test_socket* server_socket = new network_session_iocp_send_test_socket(&state);
    network_session_iocp_send_test_protocol* protocol = new network_session_iocp_send_test_protocol();
    network_multiplexer_context_t* handle = nullptr;
    SOCKET client = INVALID_SOCKET;
    std::atomic<int32_t> close_result((int32_t)errorcode_t::unexpected);
    std::atomic<bool> close_started(false);
    std::atomic<bool> close_completed(false);
    network_session_iocp_lifetime_worker_state sender_state = {};
    sender_state.operation = network_session_iocp_lifetime_worker_state::send_application_data;
    sender_state.test_state = &state;
    network_session_iocp_lifetime_worker_state closer_state = {};
    closer_state.operation = network_session_iocp_lifetime_worker_state::close_server;
    closer_state.server = &server;
    closer_state.test_state = &state;
    closer_state.close_result = &close_result;
    closer_state.close_started = &close_started;
    closer_state.close_completed = &close_completed;
    hotplace::thread sender(network_session_iocp_lifetime_worker, &sender_state);
    bool sender_started = false;
    bool closer_started = false;
    bool valid = true;
    const char* failure_stage = "server.open";

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_session_iocp_send_test_callback, &state);
    valid = (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port);
    if (valid) {
        failure_stage = "server.add_protocol";
        ret = server.add_protocol(handle, protocol);
        valid = (errorcode_t::success == ret);
    }
    if (valid) {
        failure_stage = "server.consumer_loop_run";
        ret = server.consumer_loop_run(handle, 1);
        valid = (errorcode_t::success == ret);
    }
    if (valid) {
        failure_stage = "server.install-send-prepare-gate";
        ret = network_server_iocp_test_access::set_send_prepare_gate(handle, network_session_iocp_send_prepare_gate, &state);
        valid = (errorcode_t::success == ret);
    }
    if (valid) {
        failure_stage = "server.event_loop_run";
        ret = server.event_loop_run(handle, 1);
        valid = (errorcode_t::success == ret);
    }
    if (valid) {
        failure_stage = "client.socket";
        client = WSASocket(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED);
        valid = (INVALID_SOCKET != client);
    }
    if (valid) {
        failure_stage = "client.connect";
        sockaddr_in address = {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = htons(state.port);
        valid = (SOCKET_ERROR != connect(client, (sockaddr*)&address, sizeof(address)));
    }
    if (valid) {
        failure_stage = "server.accept";
        critical_section_guard critical_guard(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.connected; });
    }
    if (valid) {
        failure_stage = "client.send-trigger";
        valid = (1 == send(client, "x", 1, 0));
    }

    network_session* session = nullptr;
    if (valid) {
        failure_stage = "session.capture";
        critical_section_guard critical_guard(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.session_captured; });
        session = state.retained_session;
    }
    if (valid && session) {
        sender_state.session = session;
        return_t sender_start = sender.start();
        sender_started = (errorcode_t::success == sender_start);
        valid = valid && sender_started;
        if (false == sender_started) {
            failure_stage = "sender.start";
        }
    } else {
        valid = false;
        failure_stage = "session.capture";
    }

    bool preparation_entered = false;
    if (valid) {
        failure_stage = "send.prepare-gate";
        critical_section_guard critical_guard(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard);
        preparation_entered = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.prepare_gate_entered; });
        valid = preparation_entered;
    }

    if (nullptr != handle) {
        closer_state.handle = handle;
        hotplace::thread closer(network_session_iocp_lifetime_worker, &closer_state);
        return_t closer_start = closer.start();
        closer_started = (errorcode_t::success == closer_start);
        valid = valid && closer_started;

        bool close_start_observed = false;
        {
            critical_section_guard critical_guard(state.lock, false);
            std::unique_lock<critical_section_guard> guard(critical_guard);
            close_start_observed = state.changed.wait_for(guard, std::chrono::milliseconds(500), [&]() { return close_started.load(); });
        }
        valid = valid && close_start_observed;
        bool close_completed_early = false;
        {
            critical_section_guard critical_guard(state.lock, false);
            std::unique_lock<critical_section_guard> guard(critical_guard);
            close_completed_early = state.changed.wait_for(guard, std::chrono::milliseconds(50), [&]() { return close_completed.load(); });
        }
        bool close_waited_for_preparation = preparation_entered && (false == close_completed_early);
        if (false == close_waited_for_preparation) {
            failure_stage = "shutdown-did-not-wait-for-preparation-lease";
        }

        {
            critical_section_guard guard(state.lock);
            state.prepare_gate_release = true;
        }
        state.changed.notify_all();
        if (sender_started) {
            return_t sender_join = sender.join();
            valid = valid && (errorcode_t::success == sender_join);
        }
        if (closer_started) {
            return_t closer_join = closer.join();
            valid = valid && (errorcode_t::success == closer_join);
        } else {
            return_t close_ret = server.close(handle);
            close_result.store((int32_t)close_ret);
            close_completed.store(true);
            valid = valid && (errorcode_t::success == close_ret);
        }
        handle = nullptr;
        valid = valid && close_waited_for_preparation && close_completed.load() && (0 == close_result.load());
    }

    size_t accepted_close_count = 0;
    size_t disconnect_count = 0;
    {
        critical_section_guard guard(state.lock);
        accepted_close_count = state.accepted_close_count;
        disconnect_count = state.disconnect_count;
    }
    valid = valid && preparation_entered && (false == state.prepare_gate_timeout);
    valid = valid && state.send_called && (errorcode_t::success == state.first_send);
    valid = valid && (1 == accepted_close_count) && (1 == disconnect_count);

    if (session) {
        session->release();
    }
    if (INVALID_SOCKET != client) {
        closesocket(client);
    }
    protocol->release();
    server_socket->release();

    std::string description = "IOCP shutdown preserves a pre-gate Send Lease through Adapter preparation and native submission";
    if (false == valid) {
        description += " [failed at ";
        description += failure_stage;
        description += ", send=";
        description += std::to_string((int)state.first_send);
        description += ", preparation-entered=";
        description += preparation_entered ? "true" : "false";
        description += ", close-completed=";
        description += close_completed.load() ? "true" : "false";
        description += ", accepted closes=";
        description += std::to_string(accepted_close_count);
        description += ", disconnects=";
        description += std::to_string(disconnect_count);
        description += "]";
    }
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, description.c_str());
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}
static return_t test_network_session_iocp_send_shutdown_cancellation() {
    network_session_iocp_send_test_state state;
    state.large_output = true;
    state.payload.assign(16 * 1024 * 1024, 'P');

    network_server server;
    network_session_iocp_send_test_socket* server_socket = new network_session_iocp_send_test_socket(&state);
    network_session_iocp_send_test_protocol* protocol = new network_session_iocp_send_test_protocol();
    network_multiplexer_context_t* handle = nullptr;
    SOCKET client = INVALID_SOCKET;
    std::atomic<int32_t> close_result((int32_t)errorcode_t::unexpected);
    std::atomic<bool> close_started(false);
    std::atomic<bool> close_completed(false);
    network_session_iocp_lifetime_worker_state closer_state = {};
    closer_state.operation = network_session_iocp_lifetime_worker_state::close_server;
    closer_state.server = &server;
    closer_state.test_state = &state;
    closer_state.close_result = &close_result;
    closer_state.close_started = &close_started;
    closer_state.close_completed = &close_completed;
    bool closer_started = false;
    bool valid = true;
    const char* failure_stage = "server.open";

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_session_iocp_send_test_callback, &state);
    valid = (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port);

    if (valid) {
        failure_stage = "server.add_protocol";
        ret = server.add_protocol(handle, protocol);
        valid = (errorcode_t::success == ret);
    }
    if (valid) {
        failure_stage = "server.consumer_loop_run";
        ret = server.consumer_loop_run(handle, 1);
        valid = (errorcode_t::success == ret);
    }
    if (valid) {
        failure_stage = "server.install-send-completion-gate";
        ret = network_server_iocp_test_access::set_send_completion_gate(handle, network_session_iocp_send_completion_gate, &state);
        valid = (errorcode_t::success == ret);
    }
    if (valid) {
        failure_stage = "server.event_loop_run";
        ret = server.event_loop_run(handle, 1);
        valid = (errorcode_t::success == ret);
    }
    if (valid) {
        failure_stage = "client.socket";
        client = WSASocket(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED);
        valid = (INVALID_SOCKET != client);
    }
    if (valid) {
        int receive_buffer = 1024;
        valid = (SOCKET_ERROR != setsockopt(client, SOL_SOCKET, SO_RCVBUF, (const char*)&receive_buffer, sizeof(receive_buffer)));
    }
    if (valid) {
        failure_stage = "client.connect";
        sockaddr_in address = {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = htons(state.port);
        valid = (SOCKET_ERROR != connect(client, (sockaddr*)&address, sizeof(address)));
    }
    if (valid) {
        failure_stage = "server.accept";
        critical_section_guard critical_guard(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.connected; });
    }
    if (valid) {
        failure_stage = "client.send-trigger";
        valid = (1 == send(client, "x", 1, 0));
    }
    if (valid) {
        failure_stage = "callback.output-submit";
        critical_section_guard critical_guard(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.send_called; }) && (errorcode_t::success == state.first_send) &&
                state.send_pending;
        if (false == valid) {
            failure_stage = "callback.output-not-pending";
        }
    }

    if (nullptr != handle) {
        closer_state.handle = handle;
        hotplace::thread closer(network_session_iocp_lifetime_worker, &closer_state);
        return_t closer_start = closer.start();
        closer_started = (errorcode_t::success == closer_start);
        valid = valid && closer_started;

        bool completion_entered = false;
        {
            critical_section_guard critical_guard(state.lock, false);
            std::unique_lock<critical_section_guard> guard(critical_guard);
            completion_entered = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.completion_gate_entered || close_completed.load(); }) &&
                                 state.completion_gate_entered;
        }
        valid = valid && completion_entered;
        if (false == completion_entered) {
            failure_stage = "send-completion-gate";
        }

        bool close_start_observed = false;
        {
            critical_section_guard critical_guard(state.lock, false);
            std::unique_lock<critical_section_guard> guard(critical_guard);
            close_start_observed = state.changed.wait_for(guard, std::chrono::milliseconds(500), [&]() { return close_started.load(); });
        }
        valid = valid && close_start_observed;
        bool close_completed_early = false;
        {
            critical_section_guard critical_guard(state.lock, false);
            std::unique_lock<critical_section_guard> guard(critical_guard);
            close_completed_early = state.changed.wait_for(guard, std::chrono::milliseconds(50), [&]() { return close_completed.load(); });
        }
        bool close_waited_for_completion = completion_entered && (false == close_completed_early);
        if (false == close_waited_for_completion) {
            failure_stage = "shutdown-did-not-wait-for-send-completion";
        }

        {
            critical_section_guard guard(state.lock);
            state.completion_gate_release = true;
        }
        state.changed.notify_all();
        if (closer_started) {
            return_t closer_join = closer.join();
            valid = valid && (errorcode_t::success == closer_join);
        } else {
            return_t close_ret = server.close(handle);
            close_result.store((int32_t)close_ret);
            close_completed.store(true);
            valid = valid && (errorcode_t::success == close_ret);
        }
        handle = nullptr;

        valid = valid && close_waited_for_completion && close_completed.load() && (0 == close_result.load());
    }

    size_t accepted_close_count = 0;
    size_t disconnect_count = 0;
    {
        critical_section_guard guard(state.lock);
        accepted_close_count = state.accepted_close_count;
        disconnect_count = state.disconnect_count;
    }
    valid = valid && state.completion_gate_entered && (false == state.completion_gate_timeout);
    valid = valid && (1 == accepted_close_count) && (1 == disconnect_count);

    if (INVALID_SOCKET != client) {
        closesocket(client);
    }
    protocol->release();
    server_socket->release();

    std::string description = "IOCP shutdown waits for an outstanding Send completion before releasing the accepted socket context";
    if (false == valid) {
        description += " [failed at ";
        description += failure_stage;
        description += ", send-pending=";
        description += state.send_pending ? "true" : "false";
        description += ", completion-entered=";
        description += state.completion_gate_entered ? "true" : "false";
        description += ", close-completed=";
        description += close_completed.load() ? "true" : "false";
        description += ", accepted closes=";
        description += std::to_string(accepted_close_count);
        description += ", disconnects=";
        description += std::to_string(disconnect_count);
        description += "]";
    }
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, description.c_str());
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_session_iocp_abort_while_send_pending() {
    network_session_iocp_send_test_state state;
    state.large_output = true;
    state.abort_while_send_pending = true;
    /* A small receive window forces the initial Send to remain outstanding; the test verifies that precondition below. */
    state.payload.assign(4 * 1024 * 1024, 'A');

    network_server server;
    network_session_iocp_send_test_socket* server_socket = new network_session_iocp_send_test_socket(&state);
    network_session_iocp_send_test_protocol* protocol = new network_session_iocp_send_test_protocol();
    network_multiplexer_context_t* handle = nullptr;
    SOCKET client = INVALID_SOCKET;
    bool valid = true;
    const char* failure_stage = "server.open";
    bool peer_closed = false;
    std::string received;

    return_t ret = server.open(&handle, AF_INET, 0, server_socket, nullptr, network_session_iocp_send_test_callback, &state);
    valid = (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port);

    if (valid) {
        failure_stage = "server.add_protocol";
        ret = server.add_protocol(handle, protocol);
        valid = (errorcode_t::success == ret);
    }
    if (valid) {
        failure_stage = "server.consumer_loop_run";
        ret = server.consumer_loop_run(handle, 1);
        valid = (errorcode_t::success == ret);
    }
    if (valid) {
        failure_stage = "server.install-send-completion-gate";
        ret = network_server_iocp_test_access::set_send_completion_gate(handle, network_session_iocp_send_completion_gate, &state);
        valid = (errorcode_t::success == ret);
    }
    if (valid) {
        failure_stage = "server.event_loop_run";
        ret = server.event_loop_run(handle, 1);
        valid = (errorcode_t::success == ret);
    }
    if (valid) {
        failure_stage = "client.socket";
        client = WSASocket(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED);
        valid = (INVALID_SOCKET != client);
    }
    if (valid) {
        failure_stage = "client.receive-buffer";
        /* Keep the receive window bounded without throttling the full-payload drain to a timeout. */
        int receive_buffer = 64 * 1024;
        valid = (SOCKET_ERROR != setsockopt(client, SOL_SOCKET, SO_RCVBUF, (const char*)&receive_buffer, sizeof(receive_buffer)));
    }
    if (valid) {
        failure_stage = "client.connect";
        sockaddr_in address = {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = htons(state.port);
        valid = (SOCKET_ERROR != connect(client, (sockaddr*)&address, sizeof(address)));
    }
    if (valid) {
        failure_stage = "server.accept";
        critical_section_guard critical_guard(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard);
        valid = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.connected; });
    }
    if (valid) {
        failure_stage = "client.send-trigger";
        valid = (1 == send(client, "x", 1, 0));
    }
    if (valid) {
        failure_stage = "callback.output-timeout";
        critical_section_guard critical_guard(state.lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard);
        bool callback_ready = state.changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state.send_called; });
        if (callback_ready) {
            if (errorcode_t::success != state.first_send) {
                failure_stage = "callback.first-send";
            } else if (errorcode_t::success != state.second_send) {
                failure_stage = "callback.trailing-send";
            } else if (errorcode_t::success != state.abort_send) {
                failure_stage = "callback.abort";
            } else if (false == state.send_pending) {
                failure_stage = "callback.send-not-pending";
            } else if (state.completion_gate_timeout) {
                failure_stage = "callback.completion-gate-timeout";
            }
        }
        valid = callback_ready && (errorcode_t::success == state.first_send) && (errorcode_t::success == state.second_send) &&
                (errorcode_t::success == state.abort_send) && state.send_pending && (false == state.completion_gate_timeout);
    }
    int receive_error = 0;
    if (valid) {
        failure_stage = "client.receive-until-abort";
        DWORD timeout = 1000;
        valid = (SOCKET_ERROR != setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout)));
        const auto receive_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        char buffer[8192] = {};
        while (valid) {
            if (std::chrono::steady_clock::now() >= receive_deadline) {
                receive_error = WSAETIMEDOUT;
                valid = false;
                break;
            }
            int count = recv(client, buffer, (int)sizeof(buffer), 0);
            if (0 == count) {
                peer_closed = true;
                break;
            }
            if (SOCKET_ERROR == count) {
                receive_error = WSAGetLastError();
                if ((WSAETIMEDOUT == receive_error) && (std::chrono::steady_clock::now() < receive_deadline)) {
                    continue;
                }
                valid = false;
                break;
            }
            received.append(buffer, buffer + count);
            if (received.size() > state.payload.size()) {
                valid = false;
                break;
            }
        }
        valid = valid && peer_closed && (false == received.empty()) && (received.size() <= state.payload.size()) && (std::string::npos == received.find("TAIL"));
    }

    if (nullptr != handle) {
        if (valid) {
            failure_stage = "server.close";
        }
        return_t close_ret = server.close(handle);
        valid = valid && (errorcode_t::success == close_ret);
        handle = nullptr;
    }

    size_t accepted_close_count = 0;
    {
        critical_section_guard guard(state.lock);
        accepted_close_count = state.accepted_close_count;
    }
    valid = valid && (1 == accepted_close_count);

    if (INVALID_SOCKET != client) {
        closesocket(client);
    }
    protocol->release();
    server_socket->release();

    std::string description = "IOCP abort drops later cleartext after a pending wire Send";
    if (false == valid) {
        description += " [";
        description += failure_stage;
        if ("client.receive-until-abort" == std::string(failure_stage)) {
            description += " bytes=";
            description += std::to_string(received.size());
            description += " err=";
            description += std::to_string(receive_error);
        }
        description += "]";
    }
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, description.c_str());
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_iocp_operation_lease_drain() {
    io::multiplexer_iocp multiplexer;
    multiplexer_context_t* handle = nullptr;
    io::multiplexer_operation_lease operation_lease;
    io::multiplexer_operation_lease rejected_lease;
    bool valid = (errorcode_t::success == multiplexer.open(&handle, 1));

    if (valid) {
        valid = (nullptr != handle) && (errorcode_t::success == multiplexer.acquire_operation(handle, &operation_lease));
    }
    if (valid) {
        valid = (errorcode_t::success == multiplexer.request_shutdown(handle));
    }
    if (valid) {
        return_t rejected = multiplexer.acquire_operation(handle, &rejected_lease);
        valid = (errorcode_t::invalid_context == rejected) && (false == rejected_lease.valid());
    }
    if (valid) {
        /* The outstanding lease must keep the IOCP Context alive for retry. */
        valid = (errorcode_t::invalid_context == multiplexer.close(handle)) && (nullptr != handle);
    }

    operation_lease.reset();
    rejected_lease.reset();
    if (nullptr != handle) {
        return_t close_result = multiplexer.close(handle);
        valid = valid && (errorcode_t::success == close_result);
        if (errorcode_t::success == close_result) {
            handle = nullptr;
        }
    }

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "IOCP rejects new operation leases after shutdown and retains Context until existing leases drain");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

void testcase_network_session_iocp_lifetime() {
    _test_case.begin("network session IOCP operation lifetime");
    test_network_iocp_operation_lease_drain();
    test_network_session_iocp_operation_completion(false, false);
    test_network_session_iocp_operation_completion(false, true);
    test_network_session_iocp_operation_completion(true, false);
    test_network_session_iocp_operation_completion(true, true);
    test_network_session_iocp_retirement_blocks_rearm();
    test_network_session_iocp_async_send_fifo();
    test_network_session_iocp_async_send_fifo(protocol_send_close_after_flush, "RS", true);
    test_network_session_iocp_async_send_fifo(protocol_send_abort, "", true);
    test_network_session_iocp_control_completion_fails_barrier(true);
    test_network_session_iocp_control_completion_fails_barrier(false);
    test_network_session_iocp_immediate_send_submission_failure();
    test_network_session_iocp_send_shutdown_during_preparation();
    test_network_session_iocp_send_shutdown_cancellation();
    test_network_session_iocp_abort_while_send_pending();
}
