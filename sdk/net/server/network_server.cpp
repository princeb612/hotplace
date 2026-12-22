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

#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/base/system/signalwait_threads.hpp>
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

struct accept_context_t {
    network_multiplexer_context_t* mplexer_context;
    socket_t cli_socket;
    sockaddr_storage_t client_addr;
    socklen_t client_addr_len;

    accept_context_t() : mplexer_context(nullptr), cli_socket(INVALID_SOCKET) { client_addr_len = sizeof(client_addr); }
};

typedef std::queue<accept_context_t> accept_queue_t;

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
    bool producer_threads_started;
#endif
    signalwait_threads producer_threads;
#if defined _WIN32 || defined _WIN64
    signalwait_threads accept_threads;
#endif
    signalwait_threads tls_accept_threads;
    signalwait_threads consumer_threads;

    network_session_manager session_manager;
    t_mlfq<network_session> event_queue;

    network_protocol_group protocol_group;

    accept_queue_t accept_queue;
    std::set<socket_t> active_tls_accept_sockets;
    critical_section accept_queue_lock;
    critical_section admission_lock;
    bool shutdown_started;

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
          producer_threads_started(false),
#endif
          shutdown_started(false),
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

return_t network_server::submit_session_read(network_multiplexer_context_t* context, network_session* session_object) {
    if (nullptr == session_object) {
        return errorcode_t::invalid_parameter;
    }

    return_t ret = errorcode_t::success;
    bool release_operation = false;
    if (context) {
        critical_section_guard pending_guard(context->io_completion_lock);
        ++context->io_pending_count;
    }

    {
        /* network_server owns native Receive submission; Session owns the buffers and lifetime pin. */
        critical_section_guard session_guard(session_object->_lock);
        socket_context_t* socket_handle = session_object->_session.netsock.event_handle;
        if (session_object->_retiring || (nullptr == socket_handle) || (INVALID_SOCKET == socket_handle->fd)) {
            ret = errorcode_t::invalid_context;
        } else {
            session_object->addref();
            ++session_object->_io_pending_count;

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
                        release_operation = true;
                    }
                }
            } else if (SOCK_DGRAM == type) {
                if (session_object->get_server_socket()->support_tls()) {
                    flags = MSG_PEEK;
                }
                if (SOCKET_ERROR == WSARecvFrom(sock, &wsabuf, 1, nullptr, &flags, (sockaddr*)&session_object->_session.netsock.cli_addr, &addrlen, &ov, nullptr)) {
                    int error = WSAGetLastError();
                    if (WSA_IO_PENDING != error) {
                        ret = error;
                        --session_object->_io_pending_count;
                        release_operation = true;
                    }
                }
            } else {
                ret = errorcode_t::not_supported;
                --session_object->_io_pending_count;
                release_operation = true;
            }
        }
    }

    if (release_operation) {
        session_object->release();
    }
    if ((errorcode_t::success != ret) && context) {
        /* A synchronous submission failure has no completion packet. */
        io_completion_finished(context);
    }
    return ret;
}

static void wait_for_io_completions(network_multiplexer_context_t* context) {
    for (;;) {
        {
            critical_section_guard guard(context->io_completion_lock);
            if (0 == context->io_pending_count) {
                break;
            }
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

return_t network_server::submit_session_send(void* opaque_context, network_session* session_object) {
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

    /*
     * The Send reservation and both lifetime pins were established by
     * network_session::send() or complete_session_send(). Admission and
     * Session locks protect only validation/capture here; Adapter execution
     * below must run outside both locks.
     */
    {
        critical_section_guard admission_guard(context->admission_lock);
        if (context->shutdown_started) {
            critical_section_guard session_guard(session_object->_lock);
            session_object->_send_kick_pending = false;
            session_object->_send_kick_again = false;
            ret = errorcode_t::invalid_context;
            release_pin = true;
        } else {
            critical_section_guard session_guard(session_object->_lock);
            socket_handle = session_object->_session.netsock.event_handle;
            if (session_object->_retiring || (session_object->_server_context != context) || (false == session_object->_send_kick_pending) ||
                (nullptr == socket_handle) || (INVALID_SOCKET == socket_handle->fd) || socket_handle->send_inflight) {
                ret = errorcode_t::invalid_context;
                session_object->_send_kick_pending = false;
                session_object->_send_kick_again = false;
                release_pin = true;
            } else {
                control_generation_before = session_object->_wire_send_generation;
                preparation_reserved = true;
            }
        }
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
            /* Revalidate the reservation and shutdown boundary before WSASend. */
            critical_section_guard admission_guard(context->admission_lock);
            if (context->shutdown_started) {
                critical_section_guard session_guard(session_object->_lock);
                session_object->_send_kick_pending = false;
                session_object->_send_kick_again = false;
                ret = errorcode_t::invalid_context;
                release_pin = true;
                rollback_wire_lease = wire_lease;
            } else {
                critical_section_guard session_guard(session_object->_lock);
                if (session_object->_retiring || (session_object->_server_context != context) || (false == session_object->_send_kick_pending) ||
                    (session_object->_session.netsock.event_handle != socket_handle) || (INVALID_SOCKET == socket_handle->fd) || socket_handle->send_inflight) {
                    ret = errorcode_t::invalid_context;
                    session_object->_send_kick_pending = false;
                    session_object->_send_kick_again = false;
                    release_pin = true;
                    rollback_wire_lease = wire_lease;
                } else {
                    network_protocol_send_kind_t disposition = protocol_send_data;
                    bool abort_pending = (errorcode_t::success == session_object->_network_stream.peek_disposition(&disposition)) && (protocol_send_abort == disposition);
                    bool control_send_pending = false;
                    {
                        std::lock_guard<std::mutex> wait_guard(session_object->_wire_send_wait_lock);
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
                        release_pin = true;
                    } else if (close_after_send) {
                        close_session = true;
                        session_object->_send_kick_pending = false;
                        session_object->_send_kick_again = false;
                        release_pin = true;
                        ret = errorcode_t::success;
                    } else if (errorcode_t::empty == ret) {
                        ret = errorcode_t::success;
                        if (session_object->_send_kick_again) {
                            /*
                             * A producer appended while the adapter preparation
                             * was in flight. Keep the existing pins/reservation
                             * and take another queue snapshot outside the locks.
                             */
                            session_object->_send_kick_again = false;
                            retry_send = true;
                        } else {
                            session_object->_send_kick_pending = false;
                            release_pin = true;
                        }
                    } else if (errorcode_t::success == ret) {
                        if ((nullptr == data) || (0 == size)) {
                            ret = errorcode_t::unexpected;
                            rollback_wire_lease = wire_lease;
                            session_object->_send_kick_pending = false;
                            session_object->_send_kick_again = false;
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
                                    release_pin = true;
                                    close_session = true;
                                }
                            }
                        }
                    } else {
                        session_object->_send_kick_pending = false;
                        session_object->_send_kick_again = false;
                        release_pin = true;
                    }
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
        server.session_closed(context, session_object->get_event_socket());
    }
    if (release_pin) {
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
                 * Reserve the next operation before releasing this completion's
                 * pins. The server admission lock precedes the Session lock.
                 */
                return_t pin_ret = pin_session_send(context);
                if (errorcode_t::success == pin_ret) {
                    session_object->addref();
                    ++session_object->_io_pending_count;
                    session_object->_send_kick_pending = true;
                    session_object->_send_kick_again = false;
                    schedule_next = true;
                } else {
                    ret = pin_ret;
                    retire_session = true;
                }
            }
        }
    }

    if (completed_wire_generation) {
        session_object->notify_wire_send_drained(completed_wire_generation);
    }
    if (retire_session) {
        session_object->notify_wire_send_failed((errorcode_t::success == ret) ? static_cast<return_t>(errorcode_t::disconnect) : ret);
        network_server server;
        server.session_closed(context, session_object->get_event_socket());
    }

    /* Release the pin belonging to the completion being dispatched. */
    session_object->complete_io_operation();
    io_completion_finished(context);

    if (schedule_next) {
        return_t next_ret = submit_session_send(context, session_object);
        if ((errorcode_t::success != next_ret) && (errorcode_t::success == ret)) {
            ret = next_ret;
        }
    }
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
#if defined __linux__
        if (svr_socket->support_tls() && (SOCK_DGRAM == svr_socket->socket_type())) {
            // [epoll] DTLS handshake only support single-thread model
            concurrent_produce = 1;
        }
#elif defined _WIN32 || defined _WIN64
        concurrent_produce = conf ? conf->get(netserver_config_t::serverconf_concurrent_network) : 1;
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
            mplexer.bind(mplexer_handle, sock, nullptr);
#elif defined _WIN32 || defined _WIN64
            // use dummy signal handler ... just call CloseListener first, and signal_and_wait_all
            context->accept_threads.set(1, accept_thread, signalwait_threads::dummy_signal, context);
#endif
        }

#if defined _WIN32 || defined _WIN64
        context->accept_threads.set_tag("accept_thread");
#endif
        context->tls_accept_threads.set_tag("tls_accept_threads");
        context->producer_threads.set_tag("producer_threads");
        context->consumer_threads.set_tag("consumer_threads");

        context->tls_accept_threads.set(concurrent_tls_accept, tls_accept_thread, tls_accept_signal, context);
        context->producer_threads.set(concurrent_produce, producer_thread, producer_signal, context);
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

        context->signature = NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE;

        if (SOCK_STREAM == socktype) {
#if defined _WIN32 || defined _WIN64
            context->accept_threads.create();
            // (iocp) and then bind client socket after accept
#endif
            if (svr_socket->support_tls()) {
                // (tls) tls_accept
                context->tls_accept_threads.create();
            }
        }

        svr_socket->addref();

        *handle = context;
    }
    __finally2 {
        if (errorcode_t::success != ret) {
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
                handle->tls_accept_threads.create();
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
            handle->tls_accept_threads.join();
        }
    }
    __finally2 {}

    return ret;
}

return_t network_server::event_loop_run(network_multiplexer_context_t* handle, uint32 concurrent_loop) {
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

#if defined _WIN32 || defined _WIN64
        handle->producer_threads_started = true;
#endif
        /* if a thread count of producer_threads reachs max-concurrent, no more thread is created. */
        for (uint32 i = 0; i < concurrent_loop; i++) {
            handle->producer_threads.create();
        }

        if (SOCK_DGRAM == handle->svr_socket->socket_type()) {
            // (epoll, iocp) bind udp.socket - mplexer.bind(mplexer_handle, (handle_t)sock, session_object);
            // (windows) async read

            // auto scheme = handle->svr_socket->get_scheme();
            socket_t listen_sock = handle->listen_socket;
            network_session* dgram_session = nullptr;
            handle->session_manager.get_dgram_session(&dgram_session, (handle_t)listen_sock, handle->svr_socket, nullptr);
            if (dgram_session) {
                mplexer.bind(handle->mplexer_handle, (handle_t)listen_sock, dgram_session);
                submit_session_read(handle, dgram_session);  // MSG_PEEK
                dgram_session->release();
            }
        }
    }
    __finally2 {}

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

        /* stop threads */
        uint32 i = 0;
        for (i = 0; i < concurrent_loop; i++) {
            handle->producer_threads.join();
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

        /* if a thread count of consumer_threads reachs max-concurrent, no more thread is created. */
        for (uint32 i = 0; i < concurrent_loop; i++) {
            handle->consumer_threads.create();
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

        /* stop threads */
        for (uint32 i = 0; i < concurrent_loop; i++) {
            handle->consumer_threads.join();
        }
    }
    __finally2 {}

    return ret;
}

return_t network_server::close(network_multiplexer_context_t* handle) {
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

        {
            critical_section_guard guard(handle->admission_lock);
            handle->shutdown_started = true;
        }

        server_socket* svr_socket = handle->svr_socket;
        svr_socket->close(handle->listen_handle);

        /* stop all threads */
#if defined _WIN32 || defined _WIN64
        handle->accept_threads.signal_and_wait_all();
#endif
        cleanup_tls_accept(handle);
        handle->tls_accept_threads.signal_and_wait_all();

        /*
         * Transfer every remaining manager reference into one shutdown batch.
         * Stream Sessions receive the same one-shot disconnect callback as an
         * ordinary session_closed() path. The shared UDP listener Session and
         * peer-keyed DTLS Sessions have no per-peer disconnect event.
         */
        network_session_manager::retirement_batch_t retirement_batch;
        handle->session_manager.take_all_for_retirement(retirement_batch);

        bool stream_socket = (SOCK_STREAM == svr_socket->socket_type());
        for (auto& item : retirement_batch.sessions) {
            network_session* session_object = item.second;
            if (stream_socket) {
                mplexer.unbind(handle->mplexer_handle, session_object->get_event_socket(), session_object);

                void* dispatch_data[4] = {
                    nullptr,
                };
                dispatch_data[0] = (void*)session_object->socket_info();
                handle->callback_routine(multiplexer_event_type_t::mux_disconnect, RTL_NUMBER_OF(dispatch_data), dispatch_data, nullptr, handle->callback_param);
            }

            session_object->retire_socket_context(stream_socket);
            session_object->release();
        }

        for (auto& item : retirement_batch.datagram_sessions) {
            network_session* session_object = item.second;
            session_object->retire_socket_context(false);
            session_object->release();
        }

        /*
         * Keep IOCP dispatchers alive until every submitted Receive/Send
         * completion has been consumed and its Session operation reference/context released.
         * shutdown_started and Session retirement prevent any new submissions.
         */
#if defined _WIN32 || defined _WIN64
        wait_for_io_completions(handle);
#endif
        handle->producer_threads.signal_and_wait_all();
        handle->consumer_threads.signal_and_wait_all();

        /*
         * No producer can enqueue new work and every consumer has returned.
         * Discard any entries that were still pending at the shutdown boundary;
         * clear() releases each queue-owned Session reference exactly once.
         * Do this before releasing protocol registrations.
         */
        handle->event_queue.clear(nullptr);
        handle->protocol_group.clear();

        svr_socket->release();

        mplexer.close(handle->mplexer_handle);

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

        {
            critical_section_guard guard(handle->admission_lock);
            if (true == handle->shutdown_started) {
                close_socket(accpt_ctx.cli_socket, true, 0);
                ret = errorcode_t::invalid_context;
                __leave2;
            }
        }

        /* allow/deny based on a network address */
        /* if protocol upgrade needed, use accept_control_handler callback */
        if (nullptr != handle->accept_control_handler) {
            CALLBACK_CONTROL control = CONTINUE_CONTROL;
            handle->accept_control_handler(accpt_ctx.cli_socket, &accpt_ctx.client_addr, &control, handle->callback_param);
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
        uint32 ret_wait = 0;
        uint32 interval = 1;
        bool ready = false;

        while (true) {
            ready = false;
            svr.tls_accept_ready(handle, &ready);

            interval = (true == ready) ? 1 : 100; /* control cpu usage */
            ret_wait = handle->tls_accept_mutex.wait(interval);
            if (0 == ret_wait) {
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
             * closing the raw accepted descriptor. tls_accept_fails() is
             * the single owner of raw-socket closure on this failure path.
             */
            svr_socket->tls_accept_fails(accpt_ctx.cli_socket);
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

        handle->tls_accept_mutex.signal();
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
            handle->accept_queue.pop();
            handle->svr_socket->tls_accept_fails(accpt_ctx.cli_socket);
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
        ret = svr.mplexer.event_loop_run(handle->mplexer_handle, (handle_t)handle->listen_socket, producer_routine, handle);
    }
    __finally2 {}

    return ret;
}

return_t network_server::producer_routine(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* user_context) {
    // see producer_thread
    return_t ret = errorcode_t::success;
    network_multiplexer_context_t* context = static_cast<network_multiplexer_context_t*>(user_context);
    network_server svr;

#if defined __linux__

    // void* handle = data_array[0];

    if (multiplexer_event_type_t::mux_connect == type) {
        svr.accept_routine(context);
    } else if (multiplexer_event_type_t::mux_read == type) {
        critical_section_guard admission_guard(context->admission_lock);
        if (true == context->shutdown_started) {
            return errorcode_t::success;
        }

        int sockcli = (int)(long)data_array[1];

        network_session* session_object = nullptr;
        ret = context->session_manager.find(sockcli, &session_object); /* reference increased, call release later */
        if (errorcode_t::success == ret) {
            /* consumer_routine (decrease), close_if_not_referenced (delete) */
            netbuffer_t* receive_buffer = session_object->get_buffer();
            int received = (int)::recv(sockcli, receive_buffer->buffer, receive_buffer->buflen, 0);
            if (-1 == received) {
                ret = get_lasterror(received);
            } else if (0 == received) {
                ret = errorcode_t::closed;
            } else {
                ret = session_object->produce(&context->event_queue, (byte_t*)receive_buffer->buffer, (size_t)received);
            }

            session_object->release(); /* find, refcount-- */

            if (errorcode_t::success != ret) {
                svr.session_closed(context, sockcli); /* call session_object->release() inside of closed */
            }
        }
    } else if (multiplexer_event_type_t::mux_write == type) {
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
                svr.session_closed(context, sockcli);
            }
        }
    } else if (multiplexer_event_type_t::mux_dgram == type) {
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
    } else if (multiplexer_event_type_t::mux_disconnect == type) {
        int sockcli = (int)(long)data_array[1];
        svr.session_closed(context, sockcli);
    }

#elif defined _WIN32 || defined _WIN64

    uint32 transferred = (uint32)(arch_t)data_array[1];
    network_session* session_object = (network_session*)data_array[2];
    if (session_object) {
        OVERLAPPED* completed_overlapped = (OVERLAPPED*)data_array[3];
        bool send_completion = false;
        {
            critical_section_guard session_guard(session_object->_lock);
            socket_context_t* socket_handle = session_object->_session.netsock.event_handle;
            send_completion = socket_handle && socket_handle->send_inflight && (&socket_handle->send_overlapped == completed_overlapped);
        }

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
            if (multiplexer_event_type_t::mux_disconnect == type) {
                /* A receive disconnect completion retires the Session even during shutdown. */
                svr.session_closed(context, session_object->get_event_socket());
            } else {
                critical_section_guard admission_guard(context->admission_lock);
                if (false == context->shutdown_started) {
                    if (multiplexer_event_type_t::mux_read == type) {
                        ret = session_object->produce(&context->event_queue, (byte_t*)session_object->wsabuf_read()->buf, transferred);
                        if (errorcode_t::success == ret) {
                            /* Arm the next read before releasing the completed operation's pin. */
                            ret = svr.submit_session_read(context, session_object);
                            if (errorcode_t::success != ret) {
                                return_t read_error = ret;
                                svr.session_closed(context, session_object->get_event_socket());
                                ret = read_error;
                            }
                        } else {
                            svr.session_closed(context, session_object->get_event_socket());
                        }
                    } else if (multiplexer_event_type_t::mux_dgram == type) {
                        /* The completion pin belongs to the listening datagram Session. */
                        network_session* dgram_session = nullptr;
                        context->session_manager.get_dgram_session(&dgram_session, (handle_t)context->listen_socket, context->svr_socket, nullptr);
                        if (dgram_session) {
                            byte_t* buffer = (byte_t*)dgram_session->get_buffer()->bin.data();
                            sockaddr_storage_t* addr = &dgram_session->socket_info()->cli_addr;
                            if (context->svr_socket->support_tls()) {
                                network_session* dtls_session = nullptr;
                                context->session_manager.get_dgram_cookie_session(&dtls_session, (handle_t)context->listen_socket, addr, context->svr_socket, nullptr);
                                if (dtls_session) {
                                    dtls_session->produce(&context->event_queue, buffer, transferred, addr);
                                    dtls_session->release();
                                }
                            } else {
                                dgram_session->produce(&context->event_queue, buffer, transferred, addr);
                            }
                            return_t rearm = svr.submit_session_read(context, dgram_session);  // MSG_PEEK for DTLS
                            if (errorcode_t::success != rearm) {
                                ret = rearm;
                            }
                            dgram_session->release();
                        }
                    }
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
        network_server svr;
        svr.mplexer.event_loop_break_concurrent(handle->mplexer_handle, 1); /* call event_loop_break just 1 time */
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
        uint32 ret_wait = 0;

        while (true) {
            unsigned cooltime = handle->event_queue.size() ? 1 : 100;
            ret_wait = handle->consumer_mutex.wait(cooltime);
            if (0 == ret_wait) {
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
            // re-order by stream priority
            netstream_data* buffer_object = nullptr;
            network_protocol_parse_result_t parse_result;
            ret = session_object->consume(&handle->protocol_group, &buffer_object, &parse_result);
            bool consume_failed = (errorcode_t::success != ret) && (errorcode_t::empty != ret) && (errorcode_t::more_data != ret) &&
                                  (errorcode_t::not_supported != ret) && (errorcode_t::invalid_context != ret);
            if (consume_failed) {
                /*
                 * Wire/adapter failures occur on the deferred consumer path.
                 * Retire the Session here; producer-side Receive has already
                 * completed and cannot report this adapter result.
                 */
                network_server server;
                server.session_closed(handle, session_object->get_event_socket());
                while (buffer_object) {
                    netstream_data* temp = buffer_object;
                    buffer_object = buffer_object->next();
                    temp->release();
                }
            } else {
                if (parse_result.header_ready) {
                    void* header_event_data[6] = {};
                    header_event_data[0] = session_object->socket_info();
                    header_event_data[3] = session_object;
                    handle->callback_routine(multiplexer_event_type_t::mux_protocol_header, RTL_NUMBER_OF(header_event_data), header_event_data, nullptr,
                                             handle->callback_param);
                }

                sockaddr_storage_t addr;
                bool abort_send = false;
                const bool completed_message_dispatched = (nullptr != buffer_object);
                while (buffer_object) {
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
                        abort_send = (false == session_object->_retiring) && (errorcode_t::success == session_object->_network_stream.peek_disposition(&disposition)) &&
                                     (protocol_send_abort == disposition);
                    }
                    if (abort_send) {
                        network_server server;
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
        handle->consumer_mutex.signal();
    }
    __finally2 {}

    return ret;
}

return_t network_server::session_accepted(network_multiplexer_context_t* handle, socket_context_t* socket_handle, handle_t event_socket,
                                          sockaddr_storage_t* client_addr) {
    // see accept_routine, tls_accept_routine
    return_t ret = errorcode_t::success;

    __try2 {
        if ((nullptr == handle) || (INVALID_SOCKET == (socket_t)event_socket) || (nullptr == client_addr)) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != handle->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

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

        network_session* session_object = nullptr;
        ret = handle->session_manager.connected(event_socket, client_addr, handle->svr_socket, socket_handle, &session_object);
        if (errorcode_t::success != ret) {
            __leave2;
        }
#if defined _WIN32 || defined _WIN64
        session_object->_server_context = handle;
        session_object->_server_managed = true;
#endif
#if defined __linux__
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
            return_t read_error = ret;
            session_closed(handle, event_socket);
            ret = read_error;
            __leave2;
        }
#endif
    }
    __finally2 {}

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
        /* remove from session manager, prevent double free(concurrent epoll_wait) */
        ret = handle->session_manager.ready_to_close(event_socket, &session_object);
        if (errorcode_t::success == ret) {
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
            session_object->release();
        }
    }
    __finally2 {}

    return ret;
}

}  // namespace net
}  // namespace hotplace
