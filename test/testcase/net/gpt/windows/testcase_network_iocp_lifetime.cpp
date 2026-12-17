/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/** @file testcase_network_iocp_lifetime.cpp Windows IOCP loopback lifetime regressions. */
#include <hotplace/test/testcase/net/sample.hpp>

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
            return_t submitted = session->ready_to_read();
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
            return_t submitted = session->ready_to_read();
            operation_submitted = (errorcode_t::success == submitted);
            valid = valid && operation_submitted;
        }
        if (operation_submitted) {
            return_t retired = manager.ready_to_close((handle_t)accepted_socket, &manager_reference);
            valid = valid && (errorcode_t::success == retired) && (session == manager_reference);

            return_t rearm = session->ready_to_read();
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

void testcase_network_session_iocp_lifetime() {
    _test_case.begin("network session IOCP operation lifetime");
    test_network_session_iocp_operation_completion(false, false);
    test_network_session_iocp_operation_completion(false, true);
    test_network_session_iocp_operation_completion(true, false);
    test_network_session_iocp_operation_completion(true, true);
    test_network_session_iocp_retirement_blocks_rearm();
}
