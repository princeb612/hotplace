/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   network_server.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *      TCP/TLS/UDP/DTLS ... support
 *
 *      bind socket and multiplexr.handle
 *                 TCP/TLS   DTLS
 *          epoll     O       O
 *          IOCP      -       O
 *      bind client socket and multiplexr.handle
 *                 TCP/TLS   DTLS
 *          epoll     O       -
 *          IOCP      O       -
 *
 * Revision History
 * Date         Name                Description
 */

#include <cerrno>
#include <hotplace/sdk/base/basic/valist.hpp>
#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/base/system/signalwait_threads.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/net/basic/openssl/openssl_tls.hpp>
#include <hotplace/sdk/net/basic/server_socket.hpp>
#include <hotplace/sdk/net/server/network_protocol.hpp>
#include <hotplace/sdk/net/server/network_protocol_group.hpp>
#include <hotplace/sdk/net/server/network_server.hpp>
#include <hotplace/sdk/net/server/network_session.hpp>
#include <hotplace/sdk/net/server/network_session_manager.hpp>
#include <hotplace/sdk/net/server/network_stream.hpp>
#include <hotplace/sdk/net/server/network_wire_stream.hpp>
#include <queue>
#include <set>

namespace hotplace {
namespace net {

#define NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE 0x20151127

namespace {
void trace_session_close_caller(const char* caller, handle_t event_socket, return_t result) {
#if defined DEBUG
    if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
        trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_consume, [&](basic_stream& dbs) -> void {
            dbs << "[ns] session_closed caller=" << caller << " fd=" << (socket_t)event_socket << " result=" << (int)result << "\n";
        });
    }
#else
    (void)caller;
    (void)event_socket;
    (void)result;
#endif
}
}  // namespace

struct accept_context_t {
    network_multiplexer_context_t* mplexer_context;
    socket_t cli_socket;
    sockaddr_storage_t client_addr;
    socklen_t client_addr_len;

    accept_context_t() : mplexer_context(nullptr), cli_socket(INVALID_SOCKET) { client_addr_len = sizeof(client_addr); }
};

typedef std::queue<accept_context_t> accept_queue_t;
typedef std::queue<socket_t> tls_accept_failure_queue_t;

struct _network_multiplexer_context_t {
    uint32 signature;

    multiplexer_context_t* mplexer_handle;
    uint32 concurrent;
    TYPE_CALLBACK_HANDLEREXV callback_routine;
    void* callback_param;

    // socket_t listen_sock;
    socket_context_t* listen_handle;
    socket_t listen_socket;
    server_socket* svr_socket;

    semaphore tls_accept_mutex;
    semaphore consumer_mutex;
    critical_section io_completion_lock;
    semaphore io_completion_mutex;
    size_t io_pending_count;
#if defined _WIN32 || defined _WIN64
    void (*iocp_send_completion_test_hook)(void*);
    void* iocp_send_completion_test_parameter;
    void (*iocp_send_prepare_test_hook)(void*);
    void* iocp_send_prepare_test_parameter;
    return_t (*iocp_udp_receive_submit_test_hook)(void*);
    void* iocp_udp_receive_submit_test_parameter;
    bool producer_threads_started;
#endif
    signalwait_threads producer_threads;
#if defined _WIN32 || defined _WIN64
    signalwait_threads accept_threads;
#endif
    signalwait_threads tls_accept_threads;
    signalwait_threads consumer_threads;

    network_session_manager session_manager;
    network_session_manager::retirement_batch_t retirement_container;
    t_mlfq<network_session> event_queue;

    network_protocol_group protocol_group;

    accept_queue_t accept_queue;
    tls_accept_failure_queue_t tls_accept_failure_queue;
    std::set<socket_t> active_tls_accept_sockets;
    critical_section accept_queue_lock;
    critical_section admission_lock;
    bool shutdown_started;
    bool datagram_listener_bound;
    bool datagram_receive_submitted;
    return_t (*udp_session_acquire_test_hook)(void*);
    void* udp_session_acquire_test_parameter;
    return_t (*udp_listener_bind_test_hook)(void*);
    void* udp_listener_bind_test_parameter;
    bool retirement_batch_processed;
    return_t (*close_retirement_test_hook)(void*);
    void* close_retirement_test_parameter;
    return_t (*producer_signal_test_hook)(void*);
    void* producer_signal_test_parameter;
    return_t (*consumer_signal_test_hook)(void*);
    void* consumer_signal_test_parameter;
    return_t (*tls_accept_signal_test_hook)(void*);
    void* tls_accept_signal_test_parameter;

    ACCEPT_CONTROL_CALLBACK_ROUTINE accept_control_handler;

    _network_multiplexer_context_t()
        : signature(0),
          mplexer_handle(nullptr),
          concurrent(0),
          callback_routine(nullptr),
          callback_param(nullptr),
          // listen_sock(INVALID_SOCKET),
          listen_handle(nullptr),
          listen_socket(INVALID_SOCKET),
          svr_socket(nullptr),
          io_pending_count(0),
#if defined _WIN32 || defined _WIN64
          iocp_send_completion_test_hook(nullptr),
          iocp_send_completion_test_parameter(nullptr),
          iocp_send_prepare_test_hook(nullptr),
          iocp_send_prepare_test_parameter(nullptr),
          iocp_udp_receive_submit_test_hook(nullptr),
          iocp_udp_receive_submit_test_parameter(nullptr),
          producer_threads_started(false),
#endif
          shutdown_started(false),
          datagram_listener_bound(false),
          datagram_receive_submitted(false),
          udp_session_acquire_test_hook(nullptr),
          udp_session_acquire_test_parameter(nullptr),
          udp_listener_bind_test_hook(nullptr),
          udp_listener_bind_test_parameter(nullptr),
          retirement_batch_processed(false),
          close_retirement_test_hook(nullptr),
          close_retirement_test_parameter(nullptr),
          producer_signal_test_hook(nullptr),
          producer_signal_test_parameter(nullptr),
          consumer_signal_test_hook(nullptr),
          consumer_signal_test_parameter(nullptr),
          tls_accept_signal_test_hook(nullptr),
          tls_accept_signal_test_parameter(nullptr),
          accept_control_handler(nullptr) {
    }
};

#if defined _WIN32 || defined _WIN64
/*
 * Count every submitted overlapped Receive or Send until its completion
 * has been dispatched and its Session operation reference/context released.
 * Register before WSARecv/WSASend so completion cannot race the count.
 */
static void io_completion_finished(network_multiplexer_context_t* context) {
    bool notify = false;
    {
        critical_section_guard guard(context->io_completion_lock);
        if (context->io_pending_count) {
            --context->io_pending_count;
            notify = true;
        }
    }
    if (notify) {
        context->io_completion_mutex.signal();
    }
}

return_t network_server::set_iocp_send_completion_test_hook(void* opaque_context, void (*hook)(void*), void* parameter) {
    network_multiplexer_context_t* context = static_cast<network_multiplexer_context_t*>(opaque_context);
    if (nullptr == context) {
        return errorcode_t::invalid_parameter;
    }
    if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != context->signature) {
        return errorcode_t::invalid_context;
    }

    critical_section_guard guard(context->admission_lock);
    if (context->shutdown_started || context->producer_threads_started) {
        return errorcode_t::invalid_context;
    }
    /* The test seam is installed before event_loop_run starts producer workers. */
    context->iocp_send_completion_test_hook = hook;
    context->iocp_send_completion_test_parameter = parameter;
    return errorcode_t::success;
}

return_t network_server::set_iocp_send_prepare_test_hook(void* opaque_context, void (*hook)(void*), void* parameter) {
    network_multiplexer_context_t* context = static_cast<network_multiplexer_context_t*>(opaque_context);
    if (nullptr == context) {
        return errorcode_t::invalid_parameter;
    }
    if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != context->signature) {
        return errorcode_t::invalid_context;
    }
    critical_section_guard guard(context->admission_lock);
    if (context->shutdown_started || context->producer_threads_started) {
        return errorcode_t::invalid_context;
    }
    context->iocp_send_prepare_test_hook = hook;
    context->iocp_send_prepare_test_parameter = parameter;
    return errorcode_t::success;
}

return_t network_server::set_iocp_udp_receive_submit_test_hook(void* opaque_context, return_t (*hook)(void*), void* parameter) {
    network_multiplexer_context_t* context = static_cast<network_multiplexer_context_t*>(opaque_context);
    if (nullptr == context) {
        return errorcode_t::invalid_parameter;
    }
    if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != context->signature) {
        return errorcode_t::invalid_context;
    }

    critical_section_guard guard(context->admission_lock);
    if (context->shutdown_started || context->producer_threads_started) {
        return errorcode_t::invalid_context;
    }
    context->iocp_udp_receive_submit_test_hook = hook;
    context->iocp_udp_receive_submit_test_parameter = parameter;
    return errorcode_t::success;
}

return_t network_server::submit_session_read(network_multiplexer_context_t* context, network_session* session_object) {
    if (nullptr == session_object) {
        return errorcode_t::invalid_parameter;
    }

    /*
     * Production submissions always carry a Network Server context and must
     * hold a backend lease. A null context is reserved for the isolated
     * Session-lifetime fixture, which deliberately has no Multiplexer or
     * Network Server completion accounting.
     *
     * Acquire before taking the Session lock. A production completion rearm
     * acquires its replacement lease while the completed lease is still held.
     */
    io::multiplexer_operation_lease operation_lease;
    return_t ret = errorcode_t::success;
    if (context) {
        ret = mplexer.acquire_operation(context->mplexer_handle, &operation_lease);
        if (errorcode_t::success != ret) {
            return ret;
        }

        critical_section_guard pending_guard(context->io_completion_lock);
        ++context->io_pending_count;
    }

    bool release_operation = false;

    {
        /* network_server owns native Receive submission; Session owns buffers, lease, and lifetime pin. */
        critical_section_guard session_guard(session_object->_lock);
        socket_context_t* socket_handle = session_object->_session.netsock.event_handle;
        if (session_object->_retiring || (nullptr == socket_handle) || (INVALID_SOCKET == socket_handle->fd) || session_object->_receive_operation_lease.valid()) {
            ret = errorcode_t::invalid_context;
        } else {
            session_object->addref();
            ++session_object->_io_pending_count;
            session_object->_receive_operation_lease = std::move(operation_lease);

            int type = session_object->get_server_socket()->socket_type();
            socket_t sock = socket_handle->fd;
            WSABUF& wsabuf = session_object->_session.buf.wsabuf;
            OVERLAPPED& ov = session_object->_session.buf.overlapped;
            DWORD& flags = session_object->_session.buf.flags;
            int& addrlen = session_object->_session.buf.addrlen;

            memset(&ov, 0, sizeof(OVERLAPPED));
            flags = 0;
            addrlen = sizeof(sockaddr_storage_t);
            if (SOCK_STREAM == type) {
                if (SOCKET_ERROR == WSARecv(sock, &wsabuf, 1, nullptr, &flags, &ov, nullptr)) {
                    int error = WSAGetLastError();
                    if (WSA_IO_PENDING != error) {
                        ret = error;
                        --session_object->_io_pending_count;
                        operation_lease = std::move(session_object->_receive_operation_lease);
                        release_operation = true;
                    }
                }
            } else if (SOCK_DGRAM == type) {
                if (context && context->iocp_udp_receive_submit_test_hook) {
                    ret = context->iocp_udp_receive_submit_test_hook(context->iocp_udp_receive_submit_test_parameter);
                }
                if (errorcode_t::success == ret) {
                    if (session_object->get_server_socket()->support_tls()) {
                        flags = MSG_PEEK;
                    }
                    if (SOCKET_ERROR == WSARecvFrom(sock, &wsabuf, 1, nullptr, &flags, (sockaddr*)&session_object->_session.netsock.cli_addr, &addrlen, &ov, nullptr)) {
                        int error = WSAGetLastError();
                        if (WSA_IO_PENDING != error) {
                            ret = error;
                            --session_object->_io_pending_count;
                            operation_lease = std::move(session_object->_receive_operation_lease);
                            release_operation = true;
                        }
                    }
                } else {
                    --session_object->_io_pending_count;
                    operation_lease = std::move(session_object->_receive_operation_lease);
                    release_operation = true;
                }
            } else {
                ret = errorcode_t::not_supported;
                --session_object->_io_pending_count;
                operation_lease = std::move(session_object->_receive_operation_lease);
                release_operation = true;
            }
        }
    }

    if (release_operation) {
        session_object->release();
    }
    if (errorcode_t::success != ret) {
        /* A synchronous submission failure has no completion packet. */
        if (context) {
            io_completion_finished(context);
        }
    }
    return ret;
}

static return_t wait_for_io_completions(network_multiplexer_context_t* context) {
    for (;;) {
        size_t pending_count = 0;
        {
            critical_section_guard guard(context->io_completion_lock);
            pending_count = context->io_pending_count;
        }
        if (0 == pending_count) {
            return errorcode_t::success;
        }

        /*
         * A submitted IOCP operation cannot drain without at least one live
         * Producer. Do not wait forever if every Producer has exited early:
         * return while retaining the Server/Multiplexer context so the caller
         * cannot mistake an undrained shutdown for a completed close.
         */
        if (0 == context->producer_threads.active()) {
            return errorcode_t::unexpected;
        }

        /*
         * The semaphore is counting, so a completion between the count check
         * and wait is retained. Timeout is only a defensive recheck interval.
         */
        context->io_completion_mutex.wait(100);
    }
}

return_t network_server::pin_session_send(void* opaque_context) {
    network_multiplexer_context_t* context = static_cast<network_multiplexer_context_t*>(opaque_context);
    if (nullptr == context) {
        return errorcode_t::invalid_context;
    }
    critical_section_guard guard(context->io_completion_lock);
    ++context->io_pending_count;
    return errorcode_t::success;
}

return_t network_server::acquire_session_send_lease(void* opaque_context, io::multiplexer_operation_lease* lease) {
    network_multiplexer_context_t* context = static_cast<network_multiplexer_context_t*>(opaque_context);
    if ((nullptr == context) || (nullptr == lease)) {
        return errorcode_t::invalid_parameter;
    }
    critical_section_guard admission_guard(context->admission_lock);
    if (context->shutdown_started) {
        return errorcode_t::invalid_context;
    }
    io::multiplexer_iocp multiplexer;
    return multiplexer.acquire_operation(context->mplexer_handle, lease);
}

return_t network_server::submit_session_send(void* opaque_context, network_session* session_object, uint64 reservation_generation) {
    network_multiplexer_context_t* context = static_cast<network_multiplexer_context_t*>(opaque_context);
    if ((nullptr == context) || (nullptr == session_object)) {
        if (session_object) {
            session_object->complete_io_operation();
        }
        if (context) {
            io_completion_finished(context);
        }
        return errorcode_t::invalid_parameter;
    }

    return_t ret = errorcode_t::success;
    bool release_pin = false;
    bool close_session = false;
    bool preparation_reserved = false;
    uint64 control_generation_before = 0;
    socket_context_t* socket_handle = nullptr;
    io::multiplexer_operation_lease acquired_operation_lease;
    io::multiplexer_operation_lease released_operation_lease;

    /*
     * The reservation and Session/server lifetime pins already exist. Acquire
     * the backend lease under Server admission, but never while holding the
     * Session lock. Publishing it under the Session lock makes retirement
     * observe the in-progress preparation.
     */
    {
        critical_section_guard admission_guard(context->admission_lock);
        if (context->shutdown_started) {
            ret = errorcode_t::invalid_context;
        } else {
            io::multiplexer_iocp multiplexer;
            ret = multiplexer.acquire_operation(context->mplexer_handle, &acquired_operation_lease);
        }

        critical_section_guard session_guard(session_object->_lock);
        if (reservation_generation != session_object->_send_reservation_generation || (false == session_object->_send_kick_pending)) {
            ret = errorcode_t::invalid_context;
        } else if (errorcode_t::success == ret) {
            socket_handle = session_object->_session.netsock.event_handle;
            if ((nullptr == socket_handle) || (INVALID_SOCKET == socket_handle->fd) || socket_handle->send_inflight || session_object->_send_operation_lease.valid()) {
                ret = errorcode_t::invalid_context;
            } else {
                session_object->_send_operation_lease = std::move(acquired_operation_lease);
                control_generation_before = session_object->_wire_send_generation;
                preparation_reserved = true;
            }
        }

        if ((false == preparation_reserved) && (reservation_generation == session_object->_send_reservation_generation)) {
            session_object->_send_kick_pending = false;
            session_object->_send_kick_again = false;
            released_operation_lease = std::move(session_object->_send_operation_lease);
            release_pin = true;
        }
    }

    if (false == preparation_reserved) {
        released_operation_lease.reset();
        acquired_operation_lease.reset();
        if (release_pin) {
            session_object->complete_io_operation();
            io_completion_finished(context);
        }
        return (errorcode_t::success == ret) ? static_cast<return_t>(errorcode_t::invalid_context) : ret;
    }

    if (context->iocp_send_prepare_test_hook) {
        context->iocp_send_prepare_test_hook(context->iocp_send_prepare_test_parameter);
    }

    while (preparation_reserved) {
        const char* data = nullptr;
        size_t size = 0;
        bool close_after_send = false;

        /* May call OpenSSL/Trial Adapter code and re-enter Session APIs. */
        ret = session_object->begin_async_send(socket_handle, &data, &size, &close_after_send);
        bool wire_lease = (errorcode_t::success == ret) && (false == close_after_send);
        bool rollback_wire_lease = false;
        bool retry_send = false;

        {
            /*
             * This reservation already owns a pre-gate Operation Lease.
             * shutdown_started/Quiescing therefore does not revoke its right
             * to finish Adapter preparation and submit the native operation.
             */
            critical_section_guard admission_guard(context->admission_lock);
            critical_section_guard session_guard(session_object->_lock);
            if ((reservation_generation != session_object->_send_reservation_generation) || (false == session_object->_send_kick_pending) ||
                (false == session_object->_send_operation_lease.valid()) || (session_object->_session.netsock.event_handle != socket_handle) ||
                (INVALID_SOCKET == socket_handle->fd) || socket_handle->send_inflight) {
                ret = errorcode_t::invalid_context;
                if (reservation_generation == session_object->_send_reservation_generation) {
                    session_object->_send_kick_pending = false;
                    session_object->_send_kick_again = false;
                    released_operation_lease = std::move(session_object->_send_operation_lease);
                    release_pin = true;
                }
                rollback_wire_lease = wire_lease;
            } else {
                network_protocol_send_kind_t disposition = protocol_send_data;
                bool abort_pending = (errorcode_t::success == session_object->_network_stream.peek_disposition(&disposition)) && (protocol_send_abort == disposition);
                bool control_send_pending = false;
                {
                    critical_section_guard wait_guard(session_object->_wire_send_wait_lock);
                    control_send_pending =
                        (session_object->_wire_send_completed < session_object->_wire_send_generation) && (errorcode_t::success == session_object->_wire_send_error);
                }
                if (control_send_pending) {
                    /* A queued TLS alert/handshake flight takes precedence over a staged abort marker. */
                    abort_pending = false;
                }

                if ((errorcode_t::success != ret || (close_after_send && (false == abort_pending))) && (false == wire_lease) &&
                    (session_object->_wire_send_generation > control_generation_before)) {
                    /*
                     * A TLS control flight arrived while Adapter preparation
                     * was blocked on the TLS I/O lock. Retry the reservation:
                     * the newly queued Wire head must bypass the failed
                     * plaintext preparation (notably after a fatal alert).
                     */
                    ret = errorcode_t::success;
                    session_object->_send_kick_again = false;
                    retry_send = true;
                } else if (abort_pending) {
                    if (wire_lease) {
                        bool ignored_drained = false;
                        ret = session_object->_wire_stream.complete_async(0, false, &ignored_drained);
                        if (errorcode_t::success == ret) {
                            wire_lease = false;
                        } else {
                            rollback_wire_lease = true;
                        }
                    } else {
                        ret = errorcode_t::success;
                    }
                    if (errorcode_t::success == ret) {
                        session_object->_wire_stream.clear_send();
                        ret = session_object->_network_stream.take_disposition(&disposition);
                    }
                    if (errorcode_t::success == ret) {
                        close_session = true;
                        ret = errorcode_t::success;
                    }
                    session_object->_send_kick_pending = false;
                    session_object->_send_kick_again = false;
                    released_operation_lease = std::move(session_object->_send_operation_lease);
                    release_pin = true;
                } else if (close_after_send) {
                    close_session = true;
                    session_object->_send_kick_pending = false;
                    session_object->_send_kick_again = false;
                    released_operation_lease = std::move(session_object->_send_operation_lease);
                    release_pin = true;
                    ret = errorcode_t::success;
                } else if (errorcode_t::empty == ret) {
                    ret = errorcode_t::success;
                    if (session_object->_send_kick_again) {
                        /*
                         * A producer appended while Adapter preparation was
                         * in flight. Keep the reservation, pins, and lease.
                         */
                        session_object->_send_kick_again = false;
                        retry_send = true;
                    } else {
                        session_object->_send_kick_pending = false;
                        released_operation_lease = std::move(session_object->_send_operation_lease);
                        release_pin = true;
                    }
                } else if (errorcode_t::success == ret) {
                    if ((nullptr == data) || (0 == size)) {
                        ret = errorcode_t::unexpected;
                        rollback_wire_lease = wire_lease;
                        session_object->_send_kick_pending = false;
                        session_object->_send_kick_again = false;
                        released_operation_lease = std::move(session_object->_send_operation_lease);
                        release_pin = true;
                    } else {
                        memset(&socket_handle->send_overlapped, 0, sizeof(socket_handle->send_overlapped));
                        socket_handle->send_wsabuf.buf = const_cast<char*>(data);
                        socket_handle->send_wsabuf.len = (ULONG)((size > 0xffffffffUL) ? 0xffffffffUL : size);
                        socket_handle->send_source = socket_send_source_adapter_wire;
                        socket_handle->send_inflight = true;
                        session_object->_send_kick_pending = false;
                        session_object->_send_kick_again = false;

                        int submitted = WSASend(socket_handle->fd, &socket_handle->send_wsabuf, 1, nullptr, 0, &socket_handle->send_overlapped, nullptr);
                        if (SOCKET_ERROR == submitted) {
                            int wsa_error = WSAGetLastError();
                            if (WSA_IO_PENDING != wsa_error) {
                                bool ignored_drained = false;
                                session_object->complete_async_send(0, false, &ignored_drained);
                                ret = wsa_error;
                                released_operation_lease = std::move(session_object->_send_operation_lease);
                                release_pin = true;
                                close_session = true;
                            } else if (session_object->_retiring) {
                                /* A pre-gate reservation may submit after retirement began; cancel it immediately afterwards. */
                                socket_handle->close_fd(true);
                            }
                        } else if (session_object->_retiring) {
                            /* A pre-gate reservation may submit after retirement began; cancel it immediately afterwards. */
                            socket_handle->close_fd(true);
                        }
                    }
                } else {
                    session_object->_send_kick_pending = false;
                    session_object->_send_kick_again = false;
                    released_operation_lease = std::move(session_object->_send_operation_lease);
                    release_pin = true;
                }
            }
        }

        if (rollback_wire_lease) {
            bool ignored_drained = false;
            return_t rollback = session_object->_wire_stream.complete_async(0, false, &ignored_drained);
            if ((errorcode_t::success == ret) && (errorcode_t::success != rollback)) {
                ret = rollback;
            }
        }

        if (retry_send) {
            continue;
        }
        break;
    }

    if (close_session) {
        network_server server;
        trace_session_close_caller("iocp-send-submit-failed", session_object->get_event_socket(), ret);
        server.session_closed(context, session_object->get_event_socket());
    }
    if (release_pin) {
        released_operation_lease.reset();
        session_object->complete_io_operation();
        io_completion_finished(context);
    }
    return ret;
}

return_t network_server::complete_session_send(void* opaque_context, network_session* session_object, uint32 transferred, bool succeeded) {
    network_multiplexer_context_t* context = static_cast<network_multiplexer_context_t*>(opaque_context);
    if ((nullptr == context) || (nullptr == session_object)) {
        return errorcode_t::invalid_parameter;
    }

    return_t ret = errorcode_t::success;
    bool retire_session = false;
    bool schedule_next = false;
    uint64 completed_wire_generation = 0;
    uint64 next_reservation_generation = 0;
    io::multiplexer_operation_lease completed_operation_lease;
    {
        critical_section_guard admission_guard(context->admission_lock);
        critical_section_guard session_guard(session_object->_lock);
        socket_context_t* socket_handle = session_object->_session.netsock.event_handle;
        if ((nullptr == socket_handle) || (false == socket_handle->send_inflight)) {
            ret = errorcode_t::invalid_context;
        } else {
            bool drained = false;
            bool discarded = false;
            ret = session_object->complete_async_send(transferred, succeeded && (0 != transferred), &drained, &discarded);
            if (succeeded && (0 != transferred) && (errorcode_t::success == ret) && drained && (false == discarded)) {
                completed_wire_generation = session_object->_wire_send_generation;
            }

            if (discarded || (false == succeeded) || (0 == transferred) || (errorcode_t::success != ret)) {
                retire_session = true;
                if (errorcode_t::success == ret) {
                    ret = errorcode_t::disconnect;
                }
            } else if ((false == context->shutdown_started) && (false == session_object->_retiring)) {
                /*
                 * Publish a new reservation while the completed operation is
                 * still pinned. submit_session_send acquires the replacement
                 * Lease outside the Session lock before this completion Lease
                 * is released.
                 */
                return_t pin_ret = pin_session_send(context);
                if (errorcode_t::success == pin_ret) {
                    session_object->addref();
                    ++session_object->_io_pending_count;
                    session_object->_send_kick_pending = true;
                    session_object->_send_kick_again = false;
                    ++session_object->_send_reservation_generation;
                    if (0 == session_object->_send_reservation_generation) {
                        ++session_object->_send_reservation_generation;
                    }
                    next_reservation_generation = session_object->_send_reservation_generation;
                    schedule_next = true;
                } else {
                    ret = pin_ret;
                    retire_session = true;
                }
            }
        }
        completed_operation_lease = std::move(session_object->_send_operation_lease);
    }

    if (completed_wire_generation) {
        session_object->notify_wire_send_drained(completed_wire_generation);
    }
    if (retire_session) {
        session_object->notify_wire_send_failed((errorcode_t::success == ret) ? static_cast<return_t>(errorcode_t::disconnect) : ret);
        network_server server;
        trace_session_close_caller("iocp-send-completion-failed", session_object->get_event_socket(), ret);
        server.session_closed(context, session_object->get_event_socket());
    }

    /* Keep the completed Lease and Session pin until the replacement reservation has acquired its Lease. */
    if (schedule_next) {
        return_t next_ret = submit_session_send(context, session_object, next_reservation_generation);
        if (errorcode_t::success != next_ret) {
            bool session_retiring = false;
            {
                critical_section_guard session_guard(session_object->_lock);
                session_retiring = session_object->_retiring;
            }
            /*
             * A later FIFO item can fail during Adapter preparation after the
             * previous partial Send completed. No application callback remains
             * on that stack to handle the error, so retire the Session here.
             * submit_session_send already retires native WSASend submission
             * failures; the retiring check prevents a duplicate close.
             */
            if (false == session_retiring) {
                session_object->notify_wire_send_failed(next_ret);
                network_server server;
                trace_session_close_caller("iocp-send-next-prepare-failed", session_object->get_event_socket(), next_ret);
                server.session_closed(context, session_object->get_event_socket());
            }
            if (errorcode_t::success == ret) {
                ret = next_ret;
            }
        }
    }

    completed_operation_lease.reset();
    session_object->complete_io_operation();
    io_completion_finished(context);
    return ret;
}
#else
static return_t submit_session_read(network_multiplexer_context_t* context, network_session* session_object) {
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(session_object);
    /* epoll readiness is armed by the multiplexer; no async Receive is submitted. */
    return errorcode_t::success;
}
#endif

#if defined __linux__
void network_server::pin_session_operation_context(void* opaque_context) {
    network_multiplexer_context_t* context = static_cast<network_multiplexer_context_t*>(opaque_context);
    if (nullptr == context) {
        return;
    }
    critical_section_guard operation_guard(context->io_completion_lock);
    ++context->io_pending_count;
}

void network_server::release_session_operation_context(void* opaque_context) {
    network_multiplexer_context_t* context = static_cast<network_multiplexer_context_t*>(opaque_context);
    if (nullptr == context) {
        return;
    }
    bool notify = false;
    {
        critical_section_guard operation_guard(context->io_completion_lock);
        if (context->io_pending_count) {
            --context->io_pending_count;
            notify = true;
        }
    }
    if (notify) {
        context->io_completion_mutex.signal();
    }
}

static void wait_for_session_operation_context_pins(network_multiplexer_context_t* context) {
    for (;;) {
        {
            critical_section_guard operation_guard(context->io_completion_lock);
            if (0 == context->io_pending_count) {
                break;
            }
        }
        /* Counting semaphore closes the check-to-wait lost-wakeup window. */
        context->io_completion_mutex.wait(100);
    }
}

return_t network_server::acquire_session_operation_lease(void* opaque_context, io::multiplexer_operation_lease* lease) {
    network_multiplexer_context_t* context = static_cast<network_multiplexer_context_t*>(opaque_context);
    if ((nullptr == context) || (nullptr == lease)) {
        return errorcode_t::invalid_parameter;
    }
    critical_section_guard admission_guard(context->admission_lock);
    if (context->shutdown_started) {
        return errorcode_t::invalid_context;
    }
    io::multiplexer_epoll multiplexer;
    return multiplexer.acquire_operation(context->mplexer_handle, lease);
}
#endif

return_t network_server::flush_session_wire(network_session* session_object, bool* drained) {
    if ((nullptr == session_object) || (nullptr == drained)) {
        return errorcode_t::invalid_parameter;
    }
    *drained = false;

    socket_context_t* socket_handle = session_object->_session.netsock.event_handle;
    if ((nullptr == socket_handle) || (INVALID_SOCKET == socket_handle->fd)) {
        return errorcode_t::invalid_context;
    }

    network_wire_stream* wire_stream = session_object->getwire_stream();
    if (nullptr == wire_stream) {
        *drained = true;
        return errorcode_t::success;
    }

    return wire_stream->flush_send(
        [socket_handle](const char* data, size_t size, size_t* sent) -> return_t {
            if (nullptr == sent) {
                return errorcode_t::invalid_parameter;
            }
            int flags = 0;
#if defined __linux__
            flags = MSG_NOSIGNAL;
#endif
            int result = ::send(socket_handle->fd, data, t_narrow_cast(size), flags);
            if (-1 == result) {
                return get_lasterror(result);
            }
            *sent = (size_t)result;
            return errorcode_t::success;
        },
        drained);
}

network_server::network_server() {}

network_server::~network_server() {}

return_t network_server::open(network_multiplexer_context_t** handle, unsigned int family, uint16 port, server_socket* svr_socket, server_conf* conf,
                              TYPE_CALLBACK_HANDLEREXV callback_routine, void* callback_param) {
    return_t ret = errorcode_t::success;

    network_multiplexer_context_t* context = nullptr;
    socket_context_t* listen_handle = nullptr;
    multiplexer_context_t* mplexer_handle = nullptr;

    __try2 {
        if (nullptr == handle || nullptr == callback_routine || nullptr == svr_socket) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        *handle = nullptr;

        // TCP/TLS socket.stream-bind-listen
        // DTLS    socket.dgram-bind
        ret = svr_socket->open(&listen_handle, family, port);
        if (errorcode_t::success != ret) {
            __leave2;
        }
        auto sock = listen_handle->fd;

        uint16 concurrent = conf ? conf->get(netserver_config_t::serverconf_concurrent_event) : 1024;
        uint16 concurrent_tls_accept = conf ? conf->get(netserver_config_t::serverconf_concurrent_tls_accept) : 1;

        uint16 concurrent_produce = 1;
#if defined _WIN32 || defined _WIN64
        concurrent_produce = conf ? conf->get(netserver_config_t::serverconf_concurrent_network) : 1;
#elif defined __linux__
        // [epoll] Producer workers share the event buffer; keep a single Producer.
#endif
        uint16 concurrent_consume = conf ? conf->get(netserver_config_t::serverconf_concurrent_consume) : 2;

        ret = mplexer.open(&mplexer_handle, concurrent);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        context = new network_multiplexer_context_t;
        context->listen_socket = sock;

        int socktype = 0;
        typeof_socket(sock, socktype);
        if (SOCK_STREAM == socktype) {
#if defined __linux__
            // (epoll) bind tcp.socket
            ret = mplexer.bind(mplexer_handle, sock, nullptr);
            if (errorcode_t::success != ret) {
                __leave2;
            }
#elif defined _WIN32 || defined _WIN64
            // use dummy signal handler ... just call CloseListener first, and signal_and_wait_all
            context->accept_threads.set(1, accept_thread, signalwait_threads::dummy_signal, context);
#endif
        }

#if defined _WIN32 || defined _WIN64
        context->accept_threads.set_tag("accept_thread");
#endif
        context->tls_accept_threads.set_tag("tls_accept_threads");
        context->consumer_threads.set_tag("consumer_threads");

        context->tls_accept_threads.set(concurrent_tls_accept, tls_accept_thread, tls_accept_signal, context);
        context->producer_threads.set_tag("producer_threads");
        ret = context->producer_threads.set(concurrent_produce, producer_thread, producer_signal, context);
        if (errorcode_t::success != ret) {
            __leave2;
        }
        context->consumer_threads.set(concurrent_consume, consumer_thread, consumer_signal, context);

        context->mplexer_handle = mplexer_handle;
        context->concurrent = concurrent;
        context->callback_routine = callback_routine;
        context->callback_param = callback_param;

        // context->listen_sock = sock;
        context->listen_handle = listen_handle;
        context->svr_socket = svr_socket;

        context->accept_control_handler = nullptr;

        context->session_manager.set_server_conf(conf);  // serverconf_tcp_bufsize, server_udp_bufsize

        /*
         * Acquire the Server Socket reference before starting any Worker.
         * If a later Worker start fails, open() rolls the initialized Context
         * back through close(), which owns the matching release.
         */
        svr_socket->addref();
        context->signature = NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE;

        if (SOCK_STREAM == socktype) {
            /*
             * Start TLS Accept workers before enabling the Windows Accept
             * worker. If either startup fails, no accepted socket can be
             * published into a context that open() is about to roll back.
             */
            if (svr_socket->support_tls()) {
                // (tls) tls_accept
                ret = context->tls_accept_threads.create();
                if (errorcode_t::success != ret) {
                    __leave2;
                }
            }
#if defined _WIN32 || defined _WIN64
            ret = context->accept_threads.create();
            if (errorcode_t::success != ret) {
                __leave2;
            }
            // (iocp) and then bind client socket after accept
#endif
        }

        *handle = context;
    }
    __finally2 {
        if (errorcode_t::success != ret) {
            if ((nullptr != context) && (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE == context->signature)) {
                /*
                 * A Worker may already have started before a later Worker
                 * creation fails. Reuse the coordinated shutdown path so the
                 * Context is not destroyed until every owned Worker is joined.
                 * If rollback cannot complete, return the live handle so the
                 * caller can retry close() rather than losing its ownership.
                 */
                network_server server;
                return_t close_ret = server.close(context);
                if (errorcode_t::success != close_ret) {
                    *handle = context;
                    ret = close_ret;
                }
                context = nullptr;
                mplexer_handle = nullptr;
                listen_handle = nullptr;
            } else {
                if (nullptr != mplexer_handle) {
                    mplexer.close(mplexer_handle);
                }
                if (listen_handle && svr_socket) {
                    svr_socket->close(listen_handle);
                }
                if (nullptr != context) {
                    delete context;
                }
            }
        }
    }

    return ret;
}

return_t network_server::set_accept_control_handler(network_multiplexer_context_t* handle, ACCEPT_CONTROL_CALLBACK_ROUTINE accept_control_handler) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != handle->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        critical_section_guard admission_guard(handle->admission_lock);
        if (true == handle->shutdown_started) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }
        handle->accept_control_handler = accept_control_handler;
    }
    __finally2 {}

    return ret;
}

return_t network_server::add_protocol(network_multiplexer_context_t* handle, network_protocol* protocol_ptr) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != handle->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        critical_section_guard admission_guard(handle->admission_lock);
        if (true == handle->shutdown_started) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }
        ret = handle->protocol_group.add(protocol_ptr);
    }
    __finally2 {}

    return ret;
}

return_t network_server::remove_protocol(network_multiplexer_context_t* handle, network_protocol* protocol_ptr) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != handle->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        critical_section_guard admission_guard(handle->admission_lock);
        if (true == handle->shutdown_started) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }
        ret = handle->protocol_group.remove(protocol_ptr);
    }
    __finally2 {}

    return ret;
}

return_t network_server::clear_protocols(network_multiplexer_context_t* handle) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != handle->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        critical_section_guard admission_guard(handle->admission_lock);
        if (true == handle->shutdown_started) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }
        ret = handle->protocol_group.clear();
    }
    __finally2 {}

    return ret;
}

return_t network_server::tls_accept_loop_run(network_multiplexer_context_t* handle, uint32 concurrent_loop) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != handle->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        critical_section_guard admission_guard(handle->admission_lock);
        if (true == handle->shutdown_started) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        server_socket* svr_socket = handle->svr_socket;
        if (svr_socket->support_tls()) {
            for (uint32 i = 0; i < concurrent_loop; i++) {
                ret = handle->tls_accept_threads.create();
                if (errorcode_t::success != ret) {
                    if ((errorcode_t::max_reached == ret) && handle->tls_accept_threads.active()) {
                        ret = errorcode_t::success;
                    }
                    break;
                }
            }
        }
    }
    __finally2 {}

    return ret;
}

return_t network_server::tls_accept_loop_break(network_multiplexer_context_t* handle, uint32 concurrent_loop) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != handle->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        for (uint32 i = 0; i < concurrent_loop; i++) {
            ret = handle->tls_accept_threads.join();
            if (errorcode_t::success != ret) {
                break;
            }
        }
    }
    __finally2 {}

    return ret;
}

return_t network_server::set_udp_session_acquire_test_hook(void* opaque_context, return_t (*hook)(void*), void* parameter) {
    network_multiplexer_context_t* context = static_cast<network_multiplexer_context_t*>(opaque_context);
    if (nullptr == context) {
        return errorcode_t::invalid_parameter;
    }
    if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != context->signature) {
        return errorcode_t::invalid_context;
    }

    critical_section_guard guard(context->admission_lock);
    size_t active_producers = context->producer_threads.active();
    if (context->shutdown_started || context->datagram_listener_bound || active_producers) {
        return errorcode_t::invalid_context;
    }
    context->udp_session_acquire_test_hook = hook;
    context->udp_session_acquire_test_parameter = parameter;
    return errorcode_t::success;
}

return_t network_server::set_close_retirement_test_hook(void* opaque_context, return_t (*hook)(void*), void* parameter) {
    network_multiplexer_context_t* context = static_cast<network_multiplexer_context_t*>(opaque_context);
    if (nullptr == context) {
        return errorcode_t::invalid_parameter;
    }
    if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != context->signature) {
        return errorcode_t::invalid_context;
    }

    critical_section_guard guard(context->admission_lock);
    if (context->shutdown_started) {
        return errorcode_t::invalid_context;
    }
    context->close_retirement_test_hook = hook;
    context->close_retirement_test_parameter = parameter;
    return errorcode_t::success;
}

return_t network_server::set_producer_signal_test_hook(void* opaque_context, return_t (*hook)(void*), void* parameter) {
    network_multiplexer_context_t* context = static_cast<network_multiplexer_context_t*>(opaque_context);
    if (nullptr == context) {
        return errorcode_t::invalid_parameter;
    }
    if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != context->signature) {
        return errorcode_t::invalid_context;
    }

    critical_section_guard guard(context->admission_lock);
    if (context->shutdown_started) {
        return errorcode_t::invalid_context;
    }
    context->producer_signal_test_hook = hook;
    context->producer_signal_test_parameter = parameter;
    return errorcode_t::success;
}

return_t network_server::set_consumer_signal_test_hook(void* opaque_context, return_t (*hook)(void*), void* parameter) {
    network_multiplexer_context_t* context = static_cast<network_multiplexer_context_t*>(opaque_context);
    if (nullptr == context) {
        return errorcode_t::invalid_parameter;
    }
    if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != context->signature) {
        return errorcode_t::invalid_context;
    }

    critical_section_guard guard(context->admission_lock);
    if (context->shutdown_started) {
        return errorcode_t::invalid_context;
    }
    context->consumer_signal_test_hook = hook;
    context->consumer_signal_test_parameter = parameter;
    return errorcode_t::success;
}

return_t network_server::set_tls_accept_signal_test_hook(void* opaque_context, return_t (*hook)(void*), void* parameter) {
    network_multiplexer_context_t* context = static_cast<network_multiplexer_context_t*>(opaque_context);
    if (nullptr == context) {
        return errorcode_t::invalid_parameter;
    }
    if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != context->signature) {
        return errorcode_t::invalid_context;
    }

    critical_section_guard guard(context->admission_lock);
    if (context->shutdown_started) {
        return errorcode_t::invalid_context;
    }
    context->tls_accept_signal_test_hook = hook;
    context->tls_accept_signal_test_parameter = parameter;
    return errorcode_t::success;
}

return_t network_server::acquire_close_test_operation_lease(void* opaque_context, io::multiplexer_operation_lease* lease) {
    network_multiplexer_context_t* context = static_cast<network_multiplexer_context_t*>(opaque_context);
    if ((nullptr == context) || (nullptr == lease)) {
        return errorcode_t::invalid_parameter;
    }
    if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != context->signature) {
        return errorcode_t::invalid_context;
    }

    critical_section_guard guard(context->admission_lock);
    if (context->shutdown_started) {
        return errorcode_t::invalid_context;
    }
#if defined _WIN32 || defined _WIN64
    io::multiplexer_iocp multiplexer;
#else
    io::multiplexer_epoll multiplexer;
#endif
    return multiplexer.acquire_operation(context->mplexer_handle, lease);
}

return_t network_server::set_udp_listener_bind_test_hook(void* opaque_context, return_t (*hook)(void*), void* parameter) {
    network_multiplexer_context_t* context = static_cast<network_multiplexer_context_t*>(opaque_context);
    if (nullptr == context) {
        return errorcode_t::invalid_parameter;
    }
    if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != context->signature) {
        return errorcode_t::invalid_context;
    }

    critical_section_guard guard(context->admission_lock);
    size_t active_producers = context->producer_threads.active();
    if (context->shutdown_started || context->datagram_listener_bound || active_producers) {
        return errorcode_t::invalid_context;
    }
    context->udp_listener_bind_test_hook = hook;
    context->udp_listener_bind_test_parameter = parameter;
    return errorcode_t::success;
}

return_t network_server::event_loop_run(network_multiplexer_context_t* handle, uint32 concurrent_loop) {
    return_t ret = errorcode_t::success;
    network_session* dgram_session = nullptr;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != handle->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        critical_section_guard admission_guard(handle->admission_lock);
        if (true == handle->shutdown_started) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }
        size_t active_producer_count = handle->producer_threads.active();
        if ((SOCK_DGRAM == handle->svr_socket->socket_type()) && (0 == concurrent_loop) && (0 == active_producer_count)) {
            ret = errorcode_t::max_reached;
            __leave2;
        }

        /*
         * Associate the UDP listener before starting Producers, but do not
         * submit its first Receive until a live Producer is available.
         * This leaves a retryable bound listener when worker creation fails.
         */
        if (SOCK_DGRAM == handle->svr_socket->socket_type()) {
            socket_t listen_sock = handle->listen_socket;
            if (handle->udp_session_acquire_test_hook) {
                ret = handle->udp_session_acquire_test_hook(handle->udp_session_acquire_test_parameter);
                if (errorcode_t::success != ret) {
                    __leave2;
                }
            }
            ret = handle->session_manager.get_dgram_session(&dgram_session, (handle_t)listen_sock, handle->svr_socket, nullptr);
            if (errorcode_t::success != ret) {
                __leave2;
            }
            if (nullptr == dgram_session) {
                ret = errorcode_t::unexpected;
                __leave2;
            }

            if (false == handle->datagram_listener_bound) {
                if (handle->udp_listener_bind_test_hook) {
                    ret = handle->udp_listener_bind_test_hook(handle->udp_listener_bind_test_parameter);
                    if (errorcode_t::success != ret) {
                        __leave2;
                    }
                }
                ret = mplexer.bind(handle->mplexer_handle, (handle_t)listen_sock, dgram_session);
                if (errorcode_t::success != ret) {
                    __leave2;
                }
                handle->datagram_listener_bound = true;
            }
        }

        /*
         * create() starts a Worker but does not wait for producer_thread() to
         * register its backend Event Loop. close() can therefore cross the
         * shutdown boundary before a newly-created Producer is scheduled.
         * The IOCP backend keeps late Event Loop entry available only while
         * already-submitted operation leases still need a dispatcher.
         */
        return_t worker_error = errorcode_t::success;
        for (uint32 i = 0; i < concurrent_loop; i++) {
            return_t create_ret = handle->producer_threads.create();
            if (errorcode_t::success == create_ret) {
                continue;
            }
            if ((errorcode_t::max_reached == create_ret) && handle->producer_threads.active()) {
                worker_error = errorcode_t::success;
                break;
            }
            worker_error = create_ret;
            break;
        }
        active_producer_count = handle->producer_threads.active();

        bool active_producer = (0 != active_producer_count);
        if ((false == active_producer) && (concurrent_loop > 0) && (errorcode_t::success == worker_error)) {
            worker_error = errorcode_t::unexpected;
        }
        if ((false == active_producer) && (errorcode_t::success != worker_error)) {
            ret = worker_error;
            __leave2;
        }
        if ((false == active_producer) && (SOCK_DGRAM == handle->svr_socket->socket_type())) {
            ret = errorcode_t::max_reached;
            __leave2;
        }

#if defined _WIN32 || defined _WIN64
        if (active_producer) {
            handle->producer_threads_started = true;
        }
#endif
        ret = worker_error;

        /*
         * A successful pending IOCP Receive must always have a Producer
         * available to dispatch its completion. Bind and Receive state are
         * independent so a failed submission can be retried without rebinding.
         */
        if ((SOCK_DGRAM == handle->svr_socket->socket_type()) && handle->datagram_listener_bound && (false == handle->datagram_receive_submitted)) {
            return_t dgram_ret = submit_session_read(handle, dgram_session);
            if (errorcode_t::success == dgram_ret) {
                handle->datagram_receive_submitted = true;
            } else if (errorcode_t::success == ret) {
                ret = dgram_ret;
            }
        }
    }
    __finally2 {
        if (dgram_session) {
            dgram_session->release();
        }
    }

    return ret;
}

return_t network_server::event_loop_break(network_multiplexer_context_t* handle, uint32 concurrent_loop) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != handle->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        for (uint32 i = 0; i < concurrent_loop; i++) {
            return_t join_ret = handle->producer_threads.join();
            if (errorcode_t::success != join_ret) {
                ret = join_ret;
                break;
            }
        }
    }
    __finally2 {}

    return ret;
}

return_t network_server::consumer_loop_run(network_multiplexer_context_t* handle, uint32 concurrent_loop) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != handle->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        critical_section_guard admission_guard(handle->admission_lock);
        if (true == handle->shutdown_started) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        /* Preserve additive workers; capacity is satisfied only while a live Consumer exists. */
        for (uint32 i = 0; i < concurrent_loop; i++) {
            ret = handle->consumer_threads.create();
            if (errorcode_t::success == ret) {
                continue;
            }
            if ((errorcode_t::max_reached == ret) && handle->consumer_threads.active()) {
                ret = errorcode_t::success;
            }
            break;
        }
    }
    __finally2 {}

    return ret;
}

return_t network_server::consumer_loop_break(network_multiplexer_context_t* handle, uint32 concurrent_loop) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != handle->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        /* Stop the requested number of Consumers through their configured signal callback. */
        for (uint32 i = 0; i < concurrent_loop; i++) {
            ret = handle->consumer_threads.join();
            if (errorcode_t::success != ret) {
                break;
            }
        }
    }
    __finally2 {}

    return ret;
}

return_t network_server::close(network_multiplexer_context_t* handle) {
    return_t ret = errorcode_t::success;

    /*
     * signal_and_wait_all() also reports a Worker callback's exit result.
     * During shutdown, a callback may return an expected non-success result
     * after it has been joined. Only a Worker that remains owned by the group
     * prevents safe Context teardown.
     */
    auto drain_worker_group = [](signalwait_threads& workers) -> return_t {
        return_t result = workers.signal_and_wait_all();
        if (0 == workers.running()) {
            return errorcode_t::success;
        }
        if (errorcode_t::success != result) {
            return result;
        }
        return errorcode_t::unexpected;
    };

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != handle->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

#if defined __linux__
        std::vector<network_session*> stream_sessions;
#endif
        {
            critical_section_guard guard(handle->admission_lock);
            handle->shutdown_started = true;
        }

        /*
         * Do not hold admission_lock while closing Session operation admission.
         * On epoll, a final synchronous Send holds _send_transfer_lock while
         * updating write interest through registration_lock. A callback may
         * hold registration_lock while waiting for admission_lock; waiting for
         * _send_transfer_lock under admission_lock would complete that cycle.
         *
         * shutdown_started is already visible to every admission path guarded
         * by admission_lock, so the per-Session gate can now be closed outside
         * that lock without reopening server admission.
         */
        handle->session_manager.close_operation_admission();

#if defined __linux__
        ret = handle->session_manager.snapshot_stream_sessions(stream_sessions);
        if (errorcode_t::success != ret) {
            __leave2;
        }
        /*
         * Do not hold admission_lock while unbinding: epoll serializes callback
         * dispatch with registration_lock, and a callback may be waiting for
         * admission_lock to observe shutdown_started and return.
         */
        for (network_session* session_object : stream_sessions) {
            mplexer.unbind(handle->mplexer_handle, session_object->get_event_socket(), session_object);
            session_object->release();
        }
#endif

        server_socket* svr_socket = handle->svr_socket;
        bool stream_socket = (SOCK_STREAM == svr_socket->socket_type());
        if (handle->listen_handle) {
            ret = svr_socket->close(handle->listen_handle);
            if (errorcode_t::success != ret) {
                __leave2;
            }
            handle->listen_handle = nullptr;
        }

        /* Stop Accept and TLS-Accept workers through their configured signal callbacks. */
#if defined _WIN32 || defined _WIN64
        ret = drain_worker_group(handle->accept_threads);
        if (errorcode_t::success != ret) {
            __leave2;
        }
#endif
        /*
         * The Listener and Accept Worker are now quiescent. Retire the admitted
         * Sessions before waiting for TLS-Accept Workers, so established
         * Sessions cannot admit new work while a TLS handshake is being stopped.
         * Keep the batch as the independent owner across close retries; callback
         * delivery and Adapter/socket-context teardown remain deferred until
         * TLS-Accept quiescence.
         */
        handle->session_manager.take_all_for_retirement(handle->retirement_container);
        handle->session_manager.begin_retirement(handle->retirement_container);

        ret = cleanup_tls_accept(handle);
        if (errorcode_t::success != ret) {
            __leave2;
        }
        ret = drain_worker_group(handle->tls_accept_threads);
        if (errorcode_t::success != ret) {
            __leave2;
        }
        /*
         * A TLS worker may have completed a failed handshake after the first
         * cleanup pass and transferred its raw socket into the retry queue.
         * Drain that queue only after the Worker has joined.
         */
        ret = cleanup_tls_accept(handle);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        /*
         * Shutdown has two independent boundaries:
         *  1. shutdown_started + Session admission closure stop new ingress and
         *     new application I/O submissions.
         *  2. Existing IOCP operation leases are drained before Producers stop.
         *
         * Producer threads are created asynchronously, so one may not yet have
         * entered event_loop_run(). request_shutdown() must therefore keep
         * Event Loop entry available while outstanding operations still exist;
         * the IOCP backend enforces that drain-only admission rule.
         */
#if defined __linux__ || defined _WIN32 || defined _WIN64
        ret = mplexer.request_shutdown(handle->mplexer_handle);
        if (errorcode_t::success != ret) {
            __leave2;
        }
#endif

        /*
         * Accept and TLS-Accept are now quiescent. Deliver disconnect callbacks
         * and retire Adapter/socket contexts only after that boundary, while the
         * retirement batch continues to own every Session. The shared UDP
         * listener and peer-keyed DTLS Sessions have no per-peer disconnect event.
         */
        if (false == handle->retirement_batch_processed) {
            for (auto& item : handle->retirement_container.sessions) {
                network_session* session_object = item.second;
                if (stream_socket) {
                    /*
                     * Shutdown retirement follows the same callback boundary as an
                     * individual disconnect: an active TCP Consumer must finish before
                     * mux_disconnect observes socket_info or Adapter teardown begins.
                     */
                    critical_section_guard callback_dispatch_guard(session_object->_callback_dispatch_lock);
#if !defined __linux__
                    mplexer.unbind(handle->mplexer_handle, session_object->get_event_socket(), session_object);
#endif
                    void* dispatch_data[4] = {
                        nullptr,
                    };
                    dispatch_data[0] = (void*)session_object->socket_info();
                    handle->callback_routine(multiplexer_event_type_t::mux_disconnect, RTL_NUMBER_OF(dispatch_data), dispatch_data, nullptr, handle->callback_param);
                    session_object->retire_socket_context(true);
                } else {
                    session_object->retire_socket_context(false);
                }
            }

            for (auto& item : handle->retirement_container.datagram_sessions) {
                network_session* session_object = item.second;
                session_object->retire_socket_context(false);
            }
            handle->retirement_batch_processed = true;
        }

        /*
         * Test-only failure boundary after the one-time retirement callback batch.
         * A retry must resume draining without redelivering mux_disconnect.
         */
        if (handle->close_retirement_test_hook) {
            ret = handle->close_retirement_test_hook(handle->close_retirement_test_parameter);
            if (errorcode_t::success != ret) {
                __leave2;
            }
        }

        /*
         * Keep IOCP Producers alive until every submitted Receive/Send
         * completion has been consumed and its Session operation reference/context released.
         * shutdown_started and Session operation-admission closure prevent new submissions.
         */
#if defined _WIN32 || defined _WIN64
        ret = wait_for_io_completions(handle);
        if (errorcode_t::success != ret) {
            __leave2;
        }
#endif
        ret = drain_worker_group(handle->producer_threads);
        if (errorcode_t::success != ret) {
            __leave2;
        }
        ret = drain_worker_group(handle->consumer_threads);
        if (errorcode_t::success != ret) {
            __leave2;
        }

#if defined __linux__
        /*
         * Individual session_closed() retirement can remove a Session from the
         * Manager before coordinated shutdown. Its Send may still hold a
         * Server Context pin, so drain the Context-wide count as well as the
         * pins visible in the shutdown Retirement Container.
         */
        wait_for_session_operation_context_pins(handle);
        /*
         * Application-thread synchronous Sends are not Producer/Consumer work.
         * Their Session pins keep both the socket context and this Server Context
         * alive until the backend Operation Lease has been released.
         */
        for (auto& item : handle->retirement_container.sessions) {
            item.second->wait_for_io_operations();
        }
        for (auto& item : handle->retirement_container.datagram_sessions) {
            item.second->wait_for_io_operations();
        }
#endif

        /*
         * Keep the Retirement Container references until all operation
         * completions and callback workers have quiesced. complete_io_operation()
         * may retire the socket context during the drain; the container remains
         * the independent owner of each Session until that work is terminal.
         */
        for (auto& item : handle->retirement_container.sessions) {
            item.second->release();
        }
        handle->retirement_container.sessions.clear();
        for (auto& item : handle->retirement_container.datagram_sessions) {
            item.second->release();
        }
        handle->retirement_container.datagram_sessions.clear();

        /*
         * No producer can enqueue new work and every consumer has returned.
         * Discard any entries that were still pending at the shutdown boundary;
         * clear() releases each queue-owned Session reference exactly once.
         * Do this before releasing protocol registrations.
         */
        handle->event_queue.clear(nullptr);
        handle->protocol_group.clear();

        /*
         * Multiplexer close is the final backend lifetime gate. If it refuses
         * closure because backend work is not terminal, retain both the
         * Multiplexer handle and the Server Socket/Adapter reference.
         */
        ret = mplexer.close(handle->mplexer_handle);
        if (errorcode_t::success != ret) {
            __leave2;
        }
        handle->mplexer_handle = nullptr;

        svr_socket->release();

        handle->signature = 0;
        delete handle;
    }
    __finally2 {}

    return ret;
}

return_t network_server::accept_thread(void* user_context) {
    return_t ret = errorcode_t::success;
    network_multiplexer_context_t* handle = reinterpret_cast<network_multiplexer_context_t*>(user_context);

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != handle->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        network_server svr;
        do {
            ret = svr.accept_routine(handle);
        } while (errorcode_t::success == ret);
    }
    __finally2 {}

    return ret;
}

return_t network_server::accept_routine(network_multiplexer_context_t* handle) {
    // iocp tcp only
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        socket_t listen_sock = INVALID_SOCKET;
        server_socket* svr_socket = nullptr;
        {
            critical_section_guard guard(handle->admission_lock);
            if (true == handle->shutdown_started) {
                ret = errorcode_t::invalid_context;
                __leave2;
            }
            listen_sock = handle->listen_socket;
            svr_socket = handle->svr_socket;
        }
        if ((INVALID_SOCKET == listen_sock) || (nullptr == svr_socket)) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        accept_context_t accpt_ctx;
        accpt_ctx.mplexer_context = handle;

        ret = svr_socket->accept(&accpt_ctx.cli_socket, listen_sock, (struct sockaddr*)&accpt_ctx.client_addr, &accpt_ctx.client_addr_len);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        ACCEPT_CONTROL_CALLBACK_ROUTINE accept_control_handler = nullptr;
        {
            critical_section_guard guard(handle->admission_lock);
            if (true == handle->shutdown_started) {
                close_socket(accpt_ctx.cli_socket, true, 0);
                ret = errorcode_t::invalid_context;
                __leave2;
            }
            /* Snapshot the configured callback under the same lock used by its setter. */
            accept_control_handler = handle->accept_control_handler;
        }

        /* allow/deny based on a network address */
        /* if protocol upgrade needed, use accept_control_handler callback */
        if (nullptr != accept_control_handler) {
            CALLBACK_CONTROL control = CONTINUE_CONTROL;
            accept_control_handler(accpt_ctx.cli_socket, &accpt_ctx.client_addr, &control, handle->callback_param);
            if (STOP_CONTROL == control) {
                close_socket(accpt_ctx.cli_socket, true, 0);
                __leave2;
            }
        }

        /*
         * it can be accomplished by using follows...
         *
         * svr_socket->tls_accept(cli_socket, &socket_handle);
         * ret = session_accepted(handle, socket_handle, (handle_t)cli_socket, &client_addr);
         *
         * sometimes it takes long time by calling ssl_accept
         * so, separate thread to improve accept performance
         */

        if (svr_socket->support_tls()) {
            /* prepare for ssl_accept delay */
            critical_section_guard admission_guard(handle->admission_lock);
            if (true == handle->shutdown_started) {
                close_socket(accpt_ctx.cli_socket, true, 0);
                ret = errorcode_t::invalid_context;
                __leave2;
            }

            {
                critical_section_guard queue_guard(handle->accept_queue_lock);
                handle->accept_queue.push(accpt_ctx);
            }

            /*
             * Keep the admission boundary through mux_tryconnect notification.
             * Otherwise close() could drain/close the queued socket between
             * insertion and the callback, exposing a retired descriptor.
             */
            try_connected(handle, accpt_ctx.cli_socket, &accpt_ctx.client_addr);
        } else {
            auto socket_handle = new socket_context_t(accpt_ctx.cli_socket, closesocket_ondestroy);
            ret = session_accepted(handle, socket_handle, (handle_t)accpt_ctx.cli_socket, &accpt_ctx.client_addr);
        }
    }
    __finally2 {}

    return ret;
}

return_t network_server::try_connected(network_multiplexer_context_t* handle, socket_t event_socket, sockaddr_storage_t* client_addr) {
    // see accept_routine
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != handle->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        void* dispatch_data[7] = {
            nullptr,
        };
        dispatch_data[5] = client_addr;
        dispatch_data[6] = (void*)(arch_t)event_socket;
        handle->callback_routine(multiplexer_event_type_t::mux_tryconnect, RTL_NUMBER_OF(dispatch_data), dispatch_data, nullptr, handle->callback_param);
    }
    __finally2 {}
    return ret;
}

return_t network_server::tls_accept_ready(network_multiplexer_context_t* handle, bool* ready) {
    // see tls_accept_thread
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == handle || nullptr == ready) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        critical_section_guard guard(handle->accept_queue_lock);
        *ready = handle->accept_queue.empty() ? false : true;
    }
    __finally2 {}
    return ret;
}

return_t network_server::tls_accept_thread(void* user_context) {
    // tls, dtls
    return_t ret = errorcode_t::success;
    network_multiplexer_context_t* handle = reinterpret_cast<network_multiplexer_context_t*>(user_context);

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        network_server svr;
        return_t ret_wait = errorcode_t::success;
        uint32 interval = 1;
        bool ready = false;

        while (true) {
            ready = false;
            svr.tls_accept_ready(handle, &ready);

            interval = (true == ready) ? 1 : 100; /* control cpu usage */
            ret_wait = handle->tls_accept_mutex.wait(interval);
            if (errorcode_t::success == ret_wait) {
                break;
            }
            if ((errorcode_t::timeout != ret_wait)
#if defined __linux__
                && (errorcode_t::eintr != ret_wait)
#endif
            ) {
                ret = ret_wait;
                break;
            }

            if (true == ready) {
                svr.tls_accept_routine(handle);
            }
        }

        handle->svr_socket->tls_stop_accept();
    }
    __finally2 {}

    return ret;
}

return_t network_server::tls_accept_routine(network_multiplexer_context_t* handle) {
    // see tls_accept_thread
    return_t ret = errorcode_t::success;
    accept_context_t accpt_ctx;
    bool active_tls_accept = false;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        /*
         * Queue removal and active-handshake registration are one transition.
         * Shutdown uses the same lock, so every accepted socket is owned by
         * exactly one of: the pending queue, this worker, or the Session.
         */
        {
            critical_section_guard guard(handle->accept_queue_lock);
            if (false == handle->accept_queue.empty()) {
                accpt_ctx = handle->accept_queue.front();
                handle->accept_queue.pop();
                handle->active_tls_accept_sockets.emplace(accpt_ctx.cli_socket);
                active_tls_accept = true;
            } else {
                ret = errorcode_t::empty;
                __leave2;
            }
        }

        server_socket* svr_socket = handle->svr_socket;
        socket_context_t* socket_handle = nullptr;
        return_t test = svr_socket->tls_accept(&socket_handle, accpt_ctx.cli_socket);
        {
            critical_section_guard guard(handle->accept_queue_lock);
            handle->active_tls_accept_sockets.erase(accpt_ctx.cli_socket);
            active_tls_accept = false;
        }

        if (errorcode_t::success == test) {
            session_accepted(handle, socket_handle, (handle_t)accpt_ctx.cli_socket, &accpt_ctx.client_addr);
            /* session_accepted owns or closes socket_handle on every successful TLS setup path. */
        } else {
            /*
             * Adapter contract: release any partial TLS context without
             * closing the raw accepted descriptor. If raw-socket closure
             * fails, transfer ownership to the Context cleanup queue so close()
             * can retry after this Worker has exited.
             */
            return_t close_ret = svr_socket->tls_accept_fails(accpt_ctx.cli_socket);
            if (errorcode_t::success != close_ret) {
                critical_section_guard guard(handle->accept_queue_lock);
                handle->tls_accept_failure_queue.push(accpt_ctx.cli_socket);
            }
        }
    }
    __finally2 {
        if (active_tls_accept) {
            critical_section_guard guard(handle->accept_queue_lock);
            handle->active_tls_accept_sockets.erase(accpt_ctx.cli_socket);
        }
    }

    return ret;
}

return_t network_server::tls_accept_signal(void* user_context) {
    // tls, dtls
    return_t ret = errorcode_t::success;
    network_multiplexer_context_t* handle = reinterpret_cast<network_multiplexer_context_t*>(user_context);

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        if (handle->tls_accept_signal_test_hook) {
            ret = handle->tls_accept_signal_test_hook(handle->tls_accept_signal_test_parameter);
            if (errorcode_t::success != ret) {
                __leave2;
            }
        }
        ret = handle->tls_accept_mutex.signal();
    }
    __finally2 {}

    return ret;
}

return_t network_server::cleanup_tls_accept(network_multiplexer_context_t* handle) {
    // see close
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != handle->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        accept_context_t accpt_ctx;
        critical_section_guard guard(handle->accept_queue_lock);
        while (false == handle->accept_queue.empty()) {
            accpt_ctx = handle->accept_queue.front();
            /*
             * Keep the queued socket owned by the Context until the Adapter
             * confirms that its raw descriptor was closed. close() can then
             * be retried without losing a socket whose close operation failed.
             */
            ret = handle->svr_socket->tls_accept_fails(accpt_ctx.cli_socket);
            if (errorcode_t::success != ret) {
                __leave2;
            }
            handle->accept_queue.pop();
        }
        while (false == handle->tls_accept_failure_queue.empty()) {
            socket_t socket = handle->tls_accept_failure_queue.front();
            ret = handle->svr_socket->tls_accept_fails(socket);
            if (errorcode_t::success != ret) {
                __leave2;
            }
            handle->tls_accept_failure_queue.pop();
        }

        /*
         * Do not close active handshake sockets here. shutdown() interrupts
         * the adapter's in-flight TLS I/O; the TLS worker remains the sole
         * owner responsible for adapter cleanup and final close.
         */
        for (auto socket : handle->active_tls_accept_sockets) {
            if (INVALID_SOCKET != socket) {
#if defined __linux__
                ::shutdown(socket, SHUT_RDWR);
#elif defined _WIN32 || defined _WIN64
                ::shutdown(socket, SD_BOTH);
#endif
            }
        }
    }
    __finally2 {}
    return ret;
}

return_t network_server::producer_thread(void* user_context) {
    return_t ret = errorcode_t::success;
    network_multiplexer_context_t* handle = reinterpret_cast<network_multiplexer_context_t*>(user_context);

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != handle->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        network_server svr;
        ret = svr.mplexer.event_loop_run(handle->mplexer_handle, producer_routine, handle);
        if (errorcode_t::invalid_context == ret) {
            /* A Producer created before shutdown may enter after Multiplexer admission closes. */
            critical_section_guard admission_guard(handle->admission_lock);
            if (handle->shutdown_started) {
                ret = errorcode_t::success;
            }
        }
    }
    __finally2 {}

    return ret;
}

return_t network_server::producer_routine(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* user_context) {
    // see producer_thread
    return_t ret = errorcode_t::success;
    network_multiplexer_context_t* context = static_cast<network_multiplexer_context_t*>(user_context);
    network_server svr;
    uint32 event_type = type;

#if defined __linux__

    // void* handle = data_array[0];

    if ((multiplexer_event_type_t::mux_read == event_type) && ((handle_t)(arch_t)data_array[1] == (handle_t)context->listen_socket)) {
        /* Listener readiness is interpreted here, not by epoll. */
        event_type = (SOCK_DGRAM == context->svr_socket->socket_type()) ? multiplexer_event_type_t::mux_dgram : multiplexer_event_type_t::mux_connect;
    }

    if (multiplexer_event_type_t::mux_connect == event_type) {
        svr.accept_routine(context);
    } else if (multiplexer_event_type_t::mux_read == event_type) {
        int sockcli = (int)(long)data_array[1];
        bool close_session = false;
        {
            critical_section_guard admission_guard(context->admission_lock);
            if (true == context->shutdown_started) {
                return errorcode_t::success;
            }

            network_session* session_object = nullptr;
            ret = context->session_manager.find(sockcli, &session_object); /* reference increased, call release later */
            if (errorcode_t::success == ret) {
                /* consumer_routine (decrease), close_if_not_referenced (delete) */
                netbuffer_t* receive_buffer = session_object->get_buffer();
                int received = (int)::recv(sockcli, receive_buffer->buffer, receive_buffer->buflen, 0);
                int socket_error = (-1 == received) ? errno : 0;
                const char* read_stage = "produce";
                if (-1 == received) {
                    if ((EAGAIN == socket_error) || (EWOULDBLOCK == socket_error)) {
                        read_stage = "recv-would-block";
                        ret = errorcode_t::success;
                    } else {
                        read_stage = "recv-error";
                        ret = get_lasterror(received);
                    }
                } else if (0 == received) {
                    read_stage = "recv-closed";
                    ret = errorcode_t::closed;
                } else {
                    ret = session_object->produce(&context->event_queue, (byte_t*)receive_buffer->buffer, (size_t)received);
                }
#if defined DEBUG
                if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
                    trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_consume, [&](basic_stream& dbs) -> void {
                        dbs << "[ns] epoll read result fd=" << sockcli << " stage=" << read_stage << " recv=" << received << " errno=" << socket_error
                            << " result=" << (int)ret << "\n";
                    });
                }
#endif

                session_object->release(); /* find, refcount-- */
                close_session = (errorcode_t::success != ret);
            }
        }
        if (close_session) {
#if defined DEBUG
            if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
                trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_consume,
                                  [&](basic_stream& dbs) -> void { dbs << "[ns] retire trigger=epoll-read fd=" << sockcli << " result=" << (int)ret << "\n"; });
            }
#endif
            /* Retire outside admission_lock; session_closed acquires the boundary itself. */
            trace_session_close_caller("epoll-read-error", (handle_t)sockcli, ret);
            svr.session_closed(context, sockcli);
        }
    } else if (multiplexer_event_type_t::mux_write == event_type) {
        int sockcli = (int)(long)data_array[1];
        network_session* session_object = nullptr;
        {
            critical_section_guard admission_guard(context->admission_lock);
            if (true == context->shutdown_started) {
                return errorcode_t::success;
            }
            ret = context->session_manager.find(sockcli, &session_object);
        }
        if (errorcode_t::success == ret) {
            /* find() pins the Session; flush_send() pins its socket context. */
            ret = session_object->flush_send();
            session_object->release();
            if ((errorcode_t::success != ret) && (errorcode_t::invalid_context != ret)) {
#if defined DEBUG
                if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
                    trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_consume,
                                      [&](basic_stream& dbs) -> void { dbs << "[ns] retire trigger=epoll-write fd=" << sockcli << " result=" << (int)ret << "\n"; });
                }
#endif
                trace_session_close_caller("epoll-write-error", (handle_t)sockcli, ret);
                svr.session_closed(context, sockcli);
            }
        }
    } else if (multiplexer_event_type_t::mux_dgram == event_type) {
        critical_section_guard admission_guard(context->admission_lock);
        if (true == context->shutdown_started) {
            return errorcode_t::success;
        }

        network_session* dgram_session = nullptr;
        context->session_manager.get_dgram_session(&dgram_session, (handle_t)context->listen_socket, context->svr_socket, nullptr);
        if (dgram_session) {
            if (context->svr_socket->support_tls()) {
                sockaddr_storage_t* addr = &dgram_session->socket_info()->cli_addr;
                dgram_session->dgram_get_sockaddr(addr);
                network_session* dtls_session = nullptr;
                context->session_manager.get_dgram_cookie_session(&dtls_session, (handle_t)context->listen_socket, addr, context->svr_socket, nullptr);
                if (dtls_session) {
                    dtls_session->produce(&context->event_queue, nullptr, 0, addr);
                    dtls_session->release();
                }
            } else {
                /* consumer_routine (decrease), close_if_not_referenced (delete) */
                dgram_session->produce(&context->event_queue, nullptr, 0);
            }
            dgram_session->release(); /* find, refcount-- */
        }
    } else if (multiplexer_event_type_t::mux_disconnect == event_type) {
        int sockcli = (int)(long)data_array[1];
        trace_session_close_caller("epoll-disconnect-event", (handle_t)sockcli, ret);
        svr.session_closed(context, sockcli);
    }

#elif defined _WIN32 || defined _WIN64

    uint32 transferred = (uint32)(arch_t)data_array[1];
    network_session* session_object = (network_session*)data_array[2];
    if (session_object) {
        /*
         * IOCP reports completion status and byte count only. The Network
         * Server knows whether this completion belongs to its UDP listener.
         */
        if ((multiplexer_event_type_t::mux_read == event_type) && ((handle_t)session_object->get_event_socket() == (handle_t)context->listen_socket)) {
            if (SOCK_DGRAM == context->svr_socket->socket_type()) {
                event_type = multiplexer_event_type_t::mux_dgram;
            } else if (0 == transferred) {
                event_type = multiplexer_event_type_t::mux_disconnect;
            }
        } else if ((multiplexer_event_type_t::mux_read == event_type) && (0 == transferred)) {
            event_type = multiplexer_event_type_t::mux_disconnect;
        }
        OVERLAPPED* completed_overlapped = (OVERLAPPED*)data_array[3];
        bool send_completion = false;
        {
            critical_section_guard session_guard(session_object->_lock);
            socket_context_t* socket_handle = session_object->_session.netsock.event_handle;
            send_completion = socket_handle && socket_handle->send_inflight && (&socket_handle->send_overlapped == completed_overlapped);
        }

        io::multiplexer_operation_lease completed_receive_lease;
        if (send_completion) {
            /*
             * Send and Receive share the IOCP completion key, not the
             * OVERLAPPED identity. Settle the wire FIFO lease separately
             * so transport bytes never enter Session::produce().
             */
            void (*completion_test_hook)(void*) = nullptr;
            void* completion_test_parameter = nullptr;
            {
                critical_section_guard admission_guard(context->admission_lock);
                completion_test_hook = context->iocp_send_completion_test_hook;
                completion_test_parameter = context->iocp_send_completion_test_parameter;
            }
            if (completion_test_hook) {
                completion_test_hook(completion_test_parameter);
            }

            bool succeeded = (multiplexer_event_type_t::mux_disconnect != type) && (0 != transferred);
            ret = svr.complete_session_send(context, session_object, transferred, succeeded);
        } else {
            /*
             * Detach the completed Receive lease before a rearm can publish
             * its replacement. Keep this local lease alive through dispatch,
             * so the old and next operations overlap at the lifecycle boundary.
             */
            {
                critical_section_guard session_guard(session_object->_lock);
                completed_receive_lease = std::move(session_object->_receive_operation_lease);
            }

            if (multiplexer_event_type_t::mux_disconnect == event_type) {
                if (SOCK_DGRAM == context->svr_socket->socket_type()) {
                    /*
                     * The IOCP completion key is the shared Datagram Session
                     * registered when the listener was first bound. Keep that
                     * Session alive and retry the Receive while admission is
                     * open; retiring it would leave the listener associated
                     * with a stale completion key.
                     */
                    critical_section_guard admission_guard(context->admission_lock);
                    context->datagram_receive_submitted = false;
                    if (false == context->shutdown_started) {
                        return_t rearm = svr.submit_session_read(context, session_object);
                        if (errorcode_t::success == rearm) {
                            context->datagram_receive_submitted = true;
                        } else {
                            ret = rearm;
                        }
                    }
                } else {
                    /* A stream Receive disconnect retires its Session even during shutdown. */
                    trace_session_close_caller("iocp-receive-completion-closed", session_object->get_event_socket(), ret);
                    svr.session_closed(context, session_object->get_event_socket());
                }
            } else {
                bool close_stream_session = false;
                {
                    critical_section_guard admission_guard(context->admission_lock);
                    if (false == context->shutdown_started) {
                        if (multiplexer_event_type_t::mux_read == event_type) {
                            ret = session_object->produce(&context->event_queue, (byte_t*)session_object->wsabuf_read()->buf, transferred);
                            if (errorcode_t::success == ret) {
                                /* Arm the next read before releasing the completed operation's pin. */
                                ret = svr.submit_session_read(context, session_object);
                                if (errorcode_t::success != ret) {
                                    close_stream_session = true;
                                }
                            } else {
                                close_stream_session = true;
                            }
                        } else if (multiplexer_event_type_t::mux_dgram == event_type) {
                            /*
                             * The completed Receive is no longer pending. Only
                             * restore this flag after the replacement Receive is
                             * successfully submitted; a failed rearm stays retryable.
                             */
                            context->datagram_receive_submitted = false;

                            /* The completion pin belongs to the listening datagram Session. */
                            network_session* dgram_session = nullptr;
                            context->session_manager.get_dgram_session(&dgram_session, (handle_t)context->listen_socket, context->svr_socket, nullptr);
                            if (dgram_session) {
                                byte_t* buffer = (byte_t*)dgram_session->get_buffer()->bin.data();
                                sockaddr_storage_t* addr = &dgram_session->socket_info()->cli_addr;
                                if (context->svr_socket->support_tls()) {
                                    network_session* dtls_session = nullptr;
                                    context->session_manager.get_dgram_cookie_session(&dtls_session, (handle_t)context->listen_socket, addr, context->svr_socket,
                                                                                      nullptr);
                                    if (dtls_session) {
                                        dtls_session->produce(&context->event_queue, buffer, transferred, addr);
                                        dtls_session->release();
                                    }
                                } else {
                                    dgram_session->produce(&context->event_queue, buffer, transferred, addr);
                                }
                                return_t rearm = svr.submit_session_read(context, dgram_session);  // MSG_PEEK for DTLS
                                if (errorcode_t::success == rearm) {
                                    context->datagram_receive_submitted = true;
                                } else {
                                    ret = rearm;
                                }
                                dgram_session->release();
                            }
                        }
                    }
                }
                if (close_stream_session) {
                    trace_session_close_caller("iocp-receive-rearm-failed", session_object->get_event_socket(), ret);
                    svr.session_closed(context, session_object->get_event_socket());
                }
            }

            /*
             * Receive owns the Session reference registered by network_server::submit_session_read().
             * Send completions settle their own operation and global pins above.
             */
            session_object->complete_io_operation();
            io_completion_finished(context);
        }
    }

#endif

    return ret;
}

return_t network_server::producer_signal(void* user_context) {
    return_t ret = errorcode_t::success;
    network_multiplexer_context_t* handle = reinterpret_cast<network_multiplexer_context_t*>(user_context);

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (handle->producer_signal_test_hook) {
            ret = handle->producer_signal_test_hook(handle->producer_signal_test_parameter);
            if (errorcode_t::success != ret) {
                __leave2;
            }
        }
#if defined _WIN32 || defined _WIN64
        size_t active_producers = handle->producer_threads.active();
        size_t pending_operations = 0;
        {
            critical_section_guard completion_guard(handle->io_completion_lock);
            pending_operations = handle->io_pending_count;
        }
        if (pending_operations > 0) {
            if (0 == active_producers) {
                ret = errorcode_t::invalid_context;
                __leave2;
            }
            if (1 == active_producers) {
                ret = errorcode_t::max_reached;
                __leave2;
            }
        }
#endif
        network_server svr;
        ret = svr.mplexer.event_loop_break_concurrent(handle->mplexer_handle, 1);
    }
    __finally2 {}

    return ret;
}

return_t network_server::consumer_thread(void* user_context) {
    return_t ret = errorcode_t::success;
    network_multiplexer_context_t* handle = reinterpret_cast<network_multiplexer_context_t*>(user_context);

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        network_server svr;
        return_t ret_wait = errorcode_t::success;

        while (true) {
            unsigned cooltime = handle->event_queue.size() ? 1 : 100;
            ret_wait = handle->consumer_mutex.wait(cooltime);
            if (errorcode_t::success == ret_wait) {
                break;
            }
            if ((errorcode_t::timeout != ret_wait)
#if defined __linux__
                && (errorcode_t::eintr != ret_wait)
#endif
            ) {
                ret = ret_wait;
                break;
            }

            svr.consumer_routine(handle);
        }
    }
    __finally2 {}

    return ret;
}

return_t network_server::consumer_routine(network_multiplexer_context_t* handle) {
    // see consumer_thread
    return_t ret = errorcode_t::success;

    if (handle->event_queue.size()) {
        int priority = 0;
        network_session* session_object = nullptr;
        ret = handle->event_queue.pop(&priority, &session_object, 1);  // session priority
        if (errorcode_t::success == ret) {
            /*
             * The MLFQ may contain multiple entries for one Session. Serialize
             * the complete TCP consume-and-callback transaction so a later
             * pipelined request cannot overtake the callback for its predecessor.
             * Datagram peers keep their independent per-peer drain serialization.
             */
            const bool stream_session = (SOCK_STREAM == session_object->get_server_socket()->socket_type());
            critical_section_guard stream_consume_guard(session_object->_stream_consume_lock, false);
            if (stream_session) {
                if (false == stream_consume_guard.try_enter()) {
                    /*
                     * Another Consumer owns this Session's ordered transaction.
                     * Rotate this queue reference to the tail instead of parking
                     * a worker on the same Session; unrelated Sessions can then
                     * use the available Consumer while this entry waits its turn.
                     */
                    {
                        critical_section_guard admission_guard(handle->admission_lock);
                        if (false == handle->shutdown_started) {
                            critical_section_guard session_guard(session_object->_lock);
                            server_socket* session_server_socket = session_object->get_server_socket();
                            if ((false == session_object->_retiring) && (nullptr != session_server_socket) && (SOCK_STREAM == session_server_socket->socket_type())) {
                                ret = handle->event_queue.push(session_object->get_priority(), session_object);
                            }
                        }
                    }

                    if (errorcode_t::success != ret) {
                        network_server server;
                        trace_session_close_caller("consumer-requeue-failed", session_object->get_event_socket(), ret);
                        server.session_closed(handle, session_object->get_event_socket());
                    }
                    session_object->release();
                    return ret;
                }
            }

            // re-order by stream priority
            netstream_data* buffer_object = nullptr;
            network_protocol_parse_result_t parse_result;
            ret = session_object->consume(&handle->protocol_group, &buffer_object, &parse_result);
            bool consume_failed = (errorcode_t::success != ret) && (errorcode_t::empty != ret) && (errorcode_t::more_data != ret) &&
                                  (errorcode_t::not_supported != ret) && (errorcode_t::invalid_context != ret);
            if (consume_failed) {
#if defined DEBUG
                if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
                    trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_consume, [&](basic_stream& dbs) -> void {
                        dbs << "[ns] retire trigger=consume fd=" << (socket_t)session_object->get_event_socket() << " result=" << (int)ret << "\n";
                    });
                }
#endif
                /*
                 * Wire/adapter failures occur on the deferred consumer path.
                 * Retire the Session here; producer-side Receive has already
                 * completed and cannot report this adapter result.
                 */
                network_server server;
                trace_session_close_caller("consumer-error", session_object->get_event_socket(), ret);
                server.session_closed(handle, session_object->get_event_socket());
                while (buffer_object) {
                    netstream_data* temp = buffer_object;
                    buffer_object = buffer_object->next();
                    temp->release();
                }
            } else {
                /*
                 * Adapter consumption above may wait for IOCP control-Send
                 * completion. Acquire the callback gate only after it finishes,
                 * so a Producer retiring this Session never blocks completion
                 * dispatch behind the Consumer's parser/Adapter work.
                 */
                critical_section_guard callback_dispatch_guard(session_object->_callback_dispatch_lock,
                                                               SOCK_STREAM == session_object->get_server_socket()->socket_type());
                bool session_retiring = false;
                {
                    critical_section_guard session_guard(session_object->_lock);
                    session_retiring = session_object->_retiring;
                }
                if (session_retiring) {
                    while (buffer_object) {
                        netstream_data* temp = buffer_object;
                        buffer_object = buffer_object->next();
                        temp->release();
                    }
                } else {
                    sockaddr_storage_t addr;
                    bool abort_send = false;
                    if (parse_result.header_ready) {
                        void* header_event_data[6] = {};
                        header_event_data[0] = session_object->socket_info();
                        header_event_data[3] = session_object;
                        return_t header_ret = handle->callback_routine(multiplexer_event_type_t::mux_protocol_header, RTL_NUMBER_OF(header_event_data), header_event_data,
                                                                       nullptr, handle->callback_param);

                        /*
                         * Header callbacks own protocol-specific interim/control output.
                         * A returned error is fatal to this incomplete request because
                         * there is no completed-message callback to report the failure.
                         * Also observe an explicit Session Abort queued by the callback.
                         */
                        abort_send = (errorcode_t::success != header_ret);
                        if ((false == abort_send) && (SOCK_STREAM == session_object->get_server_socket()->socket_type())) {
                            critical_section_guard session_guard(session_object->_lock);
                            network_protocol_send_kind_t disposition = protocol_send_data;
                            abort_send = (false == session_object->_retiring) &&
                                         (errorcode_t::success == session_object->_network_stream.peek_disposition(&disposition)) && (protocol_send_abort == disposition);
                        }
                        if (abort_send) {
                            network_server server;
                            trace_session_close_caller("header-callback-abort", session_object->get_event_socket(), header_ret);
                            server.session_closed(handle, session_object->get_event_socket());
                        }
                    }

                    const bool completed_message_dispatched = (nullptr != buffer_object);
                    while (buffer_object && (false == abort_send)) {
                        buffer_object->get_sockaddr(&addr);

                        void* dispatch_data[6] = {
                            nullptr,
                        };
                        dispatch_data[0] = session_object->socket_info(); /* netserver_cb_type_t::netserver_cb_netsocket */
                        dispatch_data[1] = buffer_object->content();      /* netserver_cb_type_t::netserver_cb_dataptr */
                        dispatch_data[2] = (void*)buffer_object->size();  /* netserver_cb_type_t::netserver_cb_datasize */
                        dispatch_data[3] = session_object;                /* netserver_cb_type_t::netserver_cb_session */
                        dispatch_data[5] = &addr;                         /* netserver_cb_type_t::netserver_cb_sockaddr */

                        int socktype = session_object->get_server_socket()->socket_type();
                        auto muxtype = (SOCK_STREAM == socktype) ? multiplexer_event_type_t::mux_read : multiplexer_event_type_t::mux_dgram;
                        handle->callback_routine(muxtype, RTL_NUMBER_OF(dispatch_data), dispatch_data, nullptr, handle->callback_param);

                        /*
                         * A synchronous abort marker must not wait for the socket to
                         * become writable. An outstanding IOCP plaintext lease hides
                         * the marker until its completion; that path retires from the
                         * Send completion pump instead.
                         */
                        abort_send = false;
                        if (SOCK_STREAM == socktype) {
                            critical_section_guard session_guard(session_object->_lock);
                            network_protocol_send_kind_t disposition = protocol_send_data;
                            abort_send = (false == session_object->_retiring) &&
                                         (errorcode_t::success == session_object->_network_stream.peek_disposition(&disposition)) && (protocol_send_abort == disposition);
                        }
                        if (abort_send) {
                            network_server server;
                            trace_session_close_caller("message-callback-abort", session_object->get_event_socket(), ret);
                            server.session_closed(handle, session_object->get_event_socket());

                            /* Do not dispatch later messages from the same read after abort. */
                            while (buffer_object) {
                                netstream_data* temp = buffer_object;
                                buffer_object = buffer_object->next();
                                temp->release();
                            }
                            break;
                        }

                        netstream_data* temp = buffer_object;
                        buffer_object = buffer_object->next();
                        temp->release();
                    }

                    if (abort_send) {
                        while (buffer_object) {
                            netstream_data* temp = buffer_object;
                            buffer_object = buffer_object->next();
                            temp->release();
                        }
                    }

                    /*
                     * One Protocol dispatch may emit one complete message while
                     * retaining a pipelined successor in Network Read Queue. Requeue
                     * this Session only after the current callback has handled the
                     * completed message, preserving application response ordering.
                     */
                    if ((errorcode_t::more_data == ret) && completed_message_dispatched && (false == abort_send)) {
                        critical_section_guard admission_guard(handle->admission_lock);
                        if (false == handle->shutdown_started) {
                            critical_section_guard session_guard(session_object->_lock);
                            server_socket* session_server_socket = session_object->get_server_socket();
                            if ((false == session_object->_retiring) && (nullptr != session_server_socket) && (SOCK_STREAM == session_server_socket->socket_type())) {
                                network_protocol_send_kind_t disposition = protocol_send_data;
                                return_t disposition_ret = session_object->_network_stream.peek_disposition(&disposition);
                                const bool send_allows_requeue =
                                    (errorcode_t::empty == disposition_ret) || (errorcode_t::success == disposition_ret && protocol_send_data == disposition);
                                if (send_allows_requeue) {
                                    handle->event_queue.push(session_object->get_priority(), session_object);
                                }
                            }
                        }
                    }
                }
            }

            /*
             * The guard points into network_session. Release its lock before
             * dropping the Consumer's Session reference, which may be the last
             * reference after event-driven retirement.
             */
            stream_consume_guard.unlock();
            session_object->release();
        }
    } else {
        msleep(10);
    }

    return ret;
}

return_t network_server::consumer_signal(void* user_context) {
    return_t ret = errorcode_t::success;
    network_multiplexer_context_t* handle = reinterpret_cast<network_multiplexer_context_t*>(user_context);

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (handle->consumer_signal_test_hook) {
            ret = handle->consumer_signal_test_hook(handle->consumer_signal_test_parameter);
            if (errorcode_t::success != ret) {
                __leave2;
            }
        }
        ret = handle->consumer_mutex.signal();
    }
    __finally2 {}

    return ret;
}

return_t network_server::session_accepted(network_multiplexer_context_t* handle, socket_context_t* socket_handle, handle_t event_socket,
                                          sockaddr_storage_t* client_addr) {
    // see accept_routine, tls_accept_routine
    return_t ret = errorcode_t::success;
    bool close_session = false;
    bool session_pin = false;
    network_session* session_object = nullptr;

    __try2 {
        if ((nullptr == handle) || (INVALID_SOCKET == (socket_t)event_socket) || (nullptr == client_addr)) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != handle->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        {
            /*
             * Keep admission through mux_connect and the first Receive setup.
             * session_closed uses the same boundary before removing the manager
             * reference, so the borrowed socket_info remains valid in callback.
             */
            critical_section_guard admission_guard(handle->admission_lock);
            if (true == handle->shutdown_started) {
                if (socket_handle) {
                    handle->svr_socket->close(socket_handle);
                } else {
                    close_socket((socket_t)event_socket, true, 0);
                }
                ret = errorcode_t::invalid_context;
                __leave2;
            }

            ret = handle->session_manager.connected(event_socket, client_addr, handle->svr_socket, socket_handle, &session_object);
            if (errorcode_t::success != ret) {
                /* Session initialization did not adopt the accepted socket context. */
                if (socket_handle) {
                    handle->svr_socket->close(socket_handle);
                } else {
                    close_socket((socket_t)event_socket, true, 0);
                }
                __leave2;
            }
            /*
             * The manager reference may be transferred by a reentrant close
             * from mux_connect; keep this local pin through callback and first
             * Receive setup so socket_info/session_object stay valid.
             */
            session_object->addref();
            session_pin = true;
#if defined _WIN32 || defined _WIN64
            session_object->_server_context = handle;
            session_object->_server_managed = true;
#endif
#if defined __linux__
            session_object->_server_context = handle;
            session_object->set_multiplexer(handle->mplexer_handle);
#endif

            /* associate with multiplex object (iocp, epoll) */
            ret = mplexer.bind(handle->mplexer_handle, event_socket, session_object);
            if (errorcode_t::success != ret) {
                return_t bind_error = ret;
                network_session* failed_session = nullptr;
                if (errorcode_t::success == handle->session_manager.ready_to_close(event_socket, &failed_session)) {
                    /* bind failed before connect; release without mux_disconnect */
                    failed_session->release();
                }
                ret = bind_error;
                __leave2;
            }

            void* dispatch_data[4] = {
                nullptr,
            };
            dispatch_data[0] = (void*)session_object->socket_info();
            handle->callback_routine(multiplexer_event_type_t::mux_connect, RTL_NUMBER_OF(dispatch_data), dispatch_data, nullptr, handle->callback_param);

#if defined _WIN32 || defined _WIN64
            /* Register the first read only after mux_connect has been delivered. */
            ret = submit_session_read(handle, session_object);
            if (errorcode_t::success != ret) {
                close_session = true;
            }
#endif
        }

        if (close_session) {
            /* Release admission_lock before retiring the Session through the shared path. */
            trace_session_close_caller("iocp-initial-receive-submit-failed", event_socket, ret);
            session_closed(handle, event_socket);
        }
    }
    __finally2 {
        if (session_pin && (nullptr != session_object)) {
            session_object->release();
        }
    }

    return ret;
}

return_t network_server::session_closed(network_multiplexer_context_t* handle, handle_t event_socket) {
    // see producer_routine
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == handle || INVALID_SOCKET == (socket_t)event_socket) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != handle->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        network_session* session_object = nullptr;
#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_consume,
                              [&](basic_stream& dbs) -> void { dbs << "[ns] session_closed enter fd=" << (socket_t)event_socket << "\n"; });
        }
#endif
        {
            /*
             * Serialize retirement against Session admission and mux_connect
             * callback delivery. During coordinated server shutdown, the
             * shutdown batch owns retirement; event-driven disconnects become
             * no-ops after admission closes.
             */
            critical_section_guard admission_guard(handle->admission_lock);
            if (false == handle->shutdown_started) {
                ret = handle->session_manager.ready_to_close(event_socket, &session_object);
            }
        }
#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_consume, [&](basic_stream& dbs) -> void {
                dbs << "[ns] session_closed lookup fd=" << (socket_t)event_socket << " result=" << (int)ret << " session=";
                valist va;
                va << session_object;
                dbs.vaprintf("{1:x}", va);
                dbs << "\n";
            });
        }
#endif
        if ((errorcode_t::success == ret) && (nullptr != session_object)) {
            {
                /*
                 * A TCP Consumer acquires this gate only around application callback
                 * dispatch, after Adapter consumption has completed. This prevents a
                 * Producer waiting for disconnect ordering from blocking IOCP completion
                 * work needed by an in-flight TLS Adapter operation.
                 */
                critical_section_guard callback_dispatch_guard(session_object->_callback_dispatch_lock,
                                                               SOCK_STREAM == session_object->get_server_socket()->socket_type());

                /* no more associated, control_delete */
                mplexer.unbind(handle->mplexer_handle, session_object->get_event_socket(), session_object);

                void* dispatch_data[4] = {
                    nullptr,
                };
                dispatch_data[0] = (void*)session_object->socket_info();
                handle->callback_routine(multiplexer_event_type_t::mux_disconnect, 4, dispatch_data, nullptr, handle->callback_param);

                /*
                 * Retirement closes the native socket immediately on IOCP and releases
                 * the adapter context once no completion can still reference it. On
                 * epoll, no overlapped operation remains, so the context is released now.
                 */
                session_object->retire_socket_context();
            }
            session_object->release();
        }
    }
    __finally2 {}

    return ret;
}

}  // namespace net
}  // namespace hotplace
