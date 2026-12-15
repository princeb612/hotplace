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

#include <atomic>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/base/system/signalwait_threads.hpp>
#include <hotplace/sdk/net/basic/naive/naive_tcp_server_socket.hpp>
#include <hotplace/sdk/net/basic/naive/naive_udp_server_socket.hpp>
#include <hotplace/sdk/net/basic/openssl/openssl_tls.hpp>
#include <hotplace/sdk/net/server/network_protocol.hpp>
#include <hotplace/sdk/net/server/network_server.hpp>
#include <hotplace/sdk/net/server/network_session.hpp>
#include <hotplace/sdk/net/server/network_stream.hpp>
#include <queue>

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
    server_socket* svr_socket;

    semaphore tls_accept_mutex;
    semaphore consumer_mutex;
    signalwait_threads producer_threads;
#if defined _WIN32 || defined _WIN64
    signalwait_threads accept_threads;
#endif
    signalwait_threads tls_accept_threads;
    signalwait_threads consumer_threads;

    network_session_manager session_manager;
    network_io_tracker io_tracker;
    t_mlfq<network_session> event_queue;

    network_protocol_group protocol_group;

    accept_queue_t accept_queue;
    critical_section accept_queue_lock;

    ACCEPT_CONTROL_CALLBACK_ROUTINE accept_control_handler;
    std::atomic<bool> shutting_down;

    _network_multiplexer_context_t()
        : signature(0),
          mplexer_handle(nullptr),
          concurrent(0),
          callback_routine(nullptr),
          callback_param(nullptr),
          // listen_sock(INVALID_SOCKET),
          listen_handle(nullptr),
          svr_socket(nullptr),
          accept_control_handler(nullptr),
          shutting_down(false) {}
};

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

        if (SOCK_DGRAM == handle->svr_socket->socket_type()) {
            // Bind the UDP listener and arm its first receive before starting
            // producer workers. The IOCP may queue a completion immediately;
            // the workers can consume it as soon as they start.
            socket_t listen_sock = handle->listen_handle->fd;
            network_session* dgram_session = nullptr;
            ret = handle->session_manager.get_dgram_session(&dgram_session, (handle_t)listen_sock, handle->svr_socket, nullptr);
            if (errorcode_t::success != ret) {
                __leave2;
            }
            if (nullptr == dgram_session) {
                ret = errorcode_t::not_specified;
                __leave2;
            }

            dgram_session->set_io_tracker(&handle->io_tracker);
            ret = mplexer.bind(handle->mplexer_handle, (handle_t)listen_sock, (void*)(arch_t)dgram_session->get_session_id());
            if (errorcode_t::success == ret) {
                ret = dgram_session->ready_to_read();  // MSG_PEEK
            }
            dgram_session->release();
            if (errorcode_t::success != ret) {
                __leave2;
            }
        }

        /* if a thread count of producer_threads reachs max-concurrent, no more thread is created. */
        for (uint32 i = 0; i < concurrent_loop; i++) {
            handle->producer_threads.create();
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

        server_socket* svr_socket = handle->svr_socket;
        handle->shutting_down.store(true);
        handle->listen_handle->close_fd(true);

        /* Finish application callbacks before retiring the sessions they may still use. */
        handle->consumer_threads.signal_and_wait_all();

        /* Stop accept-side workers before retiring the sessions they may still be creating. */
#if defined _WIN32 || defined _WIN64
        handle->accept_threads.signal_and_wait_all();
#endif
        cleanup_tls_accept(handle);
        handle->tls_accept_threads.signal_and_wait_all();

        handle->session_manager.shutdown();

#if defined _WIN32 || defined _WIN64
        /*
         * The service facade may already have stopped the producer workers.
         * Restart one temporarily to consume cancellation completions while the
         * IOCP handle and its cached listener type are still available.
         */
        if ((0 == handle->producer_threads.running()) && (0 != handle->io_tracker.pending())) {
            ret = handle->producer_threads.create();
            if (errorcode_t::success != ret) {
                __leave2;
            }
        }
#endif

        handle->io_tracker.wait();
        handle->producer_threads.signal_and_wait_all();

        /* Drop queued references after producers and consumers have stopped. */
        while (handle->event_queue.size()) {
            int priority = 0;
            network_session* session_object = nullptr;
            ret = handle->event_queue.pop(&priority, &session_object, 1);
            if (errorcode_t::success == ret) {
                if (session_object) {
                    session_object->release();
                }
            } else {
                break;
            }
        }

        handle->protocol_group.clear();

        svr_socket->close(handle->listen_handle);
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

        socket_t listen_sock = handle->listen_handle->fd;
        server_socket* svr_socket = handle->svr_socket;
        if (nullptr == svr_socket) {
            __leave2;
        }

        accept_context_t accpt_ctx;
        accpt_ctx.mplexer_context = handle;

        ret = svr_socket->accept(&accpt_ctx.cli_socket, listen_sock, (struct sockaddr*)&accpt_ctx.client_addr, &accpt_ctx.client_addr_len);
        if (errorcode_t::success != ret) {
            __leave2;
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
            {
                critical_section_guard guard(handle->accept_queue_lock);
                handle->accept_queue.push(accpt_ctx);
            }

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

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        // see accept, accept_queue
        accept_context_t accpt_ctx;
        {
            critical_section_guard guard(handle->accept_queue_lock);
            if (false == handle->accept_queue.empty()) {
                accpt_ctx = handle->accept_queue.front();
                handle->accept_queue.pop();
            } else {
                ret = errorcode_t::empty;
                __leave2;
            }
        }

        // socket_t listen_sock = (socket_t)handle->listen_handle->fd;

        // int socktype = 0;
        // typeof_socket(listen_sock, socktype);
        // bool is_stream = (SOCK_STREAM == socktype);
        // bool is_dgram = (SOCK_DGRAM == socktype);

        server_socket* svr_socket = handle->svr_socket;
        socket_context_t* socket_handle = nullptr;

        return_t test = errorcode_t::success;

        test = svr_socket->tls_accept(&socket_handle, accpt_ctx.cli_socket);
        if (errorcode_t::success == test) {
            session_accepted(handle, socket_handle, (handle_t)accpt_ctx.cli_socket, &accpt_ctx.client_addr);
            /* socket_handle is release in session_closed member. */
        } else {
            // [APVR]
            // close socket
            //   openssl_tls_server_socket
            //     if tls_accept fails, close socket
            //     so do not close here
            //   trial_tls_server_socket
            //     close here
            svr_socket->tls_accept_fails(accpt_ctx.cli_socket);
        }
    }
    __finally2 {}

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
            close_socket(accpt_ctx.cli_socket, true, 0);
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
        ret = svr.mplexer.event_loop_run(handle->mplexer_handle, (handle_t)handle->listen_handle->fd, producer_routine, handle);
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

    if (true == context->shutting_down.load()) {
        return ret;
    }

    if (multiplexer_event_type_t::mux_connect == type) {
        svr.accept_routine(context);
    } else if (multiplexer_event_type_t::mux_read == type) {
        session_id_t session_id = (session_id_t)(arch_t)data_array[1];

        network_session* session_object = nullptr;
        ret = context->session_manager.find(session_id, &session_object); /* reference increased, call release later */
        if (errorcode_t::success == ret) {
            /* consumer_routine (decrease), close_if_not_referenced (delete) */
            ret = session_object->produce(&context->event_queue, nullptr, 0);

            session_object->release(); /* find, refcount-- */

            if (errorcode_t::success == ret) {
                // do nothing
            } else {
                svr.session_closed(context, session_id); /* call session_object->release() inside of closed */
            }
        }
    } else if (multiplexer_event_type_t::mux_dgram == type) {
        // auto scheme = context->svr_socket->get_scheme();
        session_id_t dgram_session_id = (session_id_t)(arch_t)data_array[1];
        network_session* dgram_session = nullptr;
        context->session_manager.find(dgram_session_id, &dgram_session);
        if (dgram_session) {
            if (context->svr_socket->support_tls()) {
                sockaddr_storage_t* addr = &dgram_session->socket_info()->cli_addr;
                dgram_session->dgram_get_sockaddr(addr);
                network_session* dtls_session = nullptr;
                context->session_manager.get_dgram_cookie_session(&dtls_session, (handle_t)context->listen_handle->fd, addr, context->svr_socket, nullptr);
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
        session_id_t session_id = (session_id_t)(arch_t)data_array[1];
        if (0 != session_id) {
            svr.session_closed(context, session_id);
        }
    }

#elif defined _WIN32 || defined _WIN64

    uint32 transferred = (uint32)(arch_t)data_array[1];
    session_id_t session_id = (session_id_t)(arch_t)data_array[2];
    OVERLAPPED* overlapped = (OVERLAPPED*)data_array[3];
    network_session* session_object = network_session::from_overlapped(overlapped);
    if (nullptr != session_object) {
        if ((session_object->get_session_id() == session_id) && (false == context->shutting_down.load()) && (false == session_object->is_retired())) {
            if (multiplexer_event_type_t::mux_read == type) {
                ret = session_object->produce(&context->event_queue, (byte_t*)session_object->wsabuf_read()->buf, transferred);
                if (errorcode_t::success == ret) {
                    ret = session_object->ready_to_read();
                    if (errorcode_t::success != ret) {
                        return_t read_error = ret;
                        svr.session_closed(context, session_id);
                        ret = read_error;
                    }
                } else {
                    svr.session_closed(context, session_id);
                }
            } else if (multiplexer_event_type_t::mux_disconnect == type) {
                svr.session_closed(context, session_id);
            } else if (multiplexer_event_type_t::mux_dgram == type) {
                network_session* dgram_session = session_object;
                byte_t* buffer = (byte_t*)dgram_session->get_buffer()->bin.data();
                sockaddr_storage_t* addr = &dgram_session->socket_info()->cli_addr;
                if (context->svr_socket->support_tls()) {
                    network_session* dtls_session = nullptr;
                    context->session_manager.get_dgram_cookie_session(&dtls_session, (handle_t)context->listen_handle->fd, addr, context->svr_socket, nullptr);
                    if (dtls_session) {
                        dtls_session->produce(&context->event_queue, buffer, transferred, addr);
                        dtls_session->release();
                    }
                } else {
                    dgram_session->produce(&context->event_queue, buffer, transferred, addr);
                }
                dgram_session->ready_to_read();
            }
        }
        session_object->complete_io();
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
            network_stream_data* buffer_object = nullptr;
            session_object->consume(&handle->protocol_group, &buffer_object);  // set stream priority while processing network_protocol::read_stream
            sockaddr_storage_t addr;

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

                network_stream_data* temp = buffer_object;
                buffer_object = buffer_object->next();
                temp->release();
            }

            basic_stream protocol_output;
            bool close_after_protocol_output = false;
            return_t output_ret = session_object->getstream()->take_protocol_output(&protocol_output, &close_after_protocol_output);
            if (errorcode_t::success == output_ret) {
                if (protocol_output.size()) {
                    return_t send_ret = session_object->send(protocol_output.data(), protocol_output.size());
                    if (errorcode_t::success != send_ret) {
                        // A peer cannot make progress after a failed or partial protocol control write.
                        session_object->getstream()->set_close_after_write();
                    }
                }
                if (close_after_protocol_output) {
                    session_object->getstream()->set_close_after_write();
                }
            } else {
                session_object->getstream()->set_close_after_write();
            }

            if (session_object->getstream()->close_after_write()) {
                session_closed(handle, session_object->get_session_id());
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

        if (true == handle->shutting_down.load()) {
            handle->svr_socket->close(socket_handle);
            __leave2;
        }

        network_session* session_object;
        ret = handle->session_manager.connected(event_socket, client_addr, handle->svr_socket, socket_handle, &session_object);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        session_object->set_io_tracker(&handle->io_tracker);

        /* associate with multiplex object (iocp, epoll) */
        ret = mplexer.bind(handle->mplexer_handle, event_socket, (void*)(arch_t)session_object->get_session_id());
        if (errorcode_t::success != ret) {
            return_t bind_error = ret;
            network_session* failed_session = nullptr;
            if (errorcode_t::success == handle->session_manager.ready_to_close(session_object->get_session_id(), &failed_session)) {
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
        ret = session_object->ready_to_read();
        if (errorcode_t::success != ret) {
            return_t read_error = ret;
            session_closed(handle, session_object->get_session_id());
            ret = read_error;
            __leave2;
        }
#endif
    }
    __finally2 {}

    return ret;
}

return_t network_server::session_closed(network_multiplexer_context_t* handle, session_id_t session_id) {
    // see producer_routine
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == handle || 0 == session_id) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (NETWORK_MULTIPLEXER_CONTEXT_SIGNATURE != handle->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        network_session* session_object = nullptr;
        /* remove from session manager, prevent double free(concurrent epoll_wait) */
        ret = handle->session_manager.ready_to_close(session_id, &session_object);
        if (errorcode_t::success == ret) {
            session_object->retire();

            /* no more associated, control_delete */
            mplexer.unbind(handle->mplexer_handle, (handle_t)session_object->socket_info()->event_handle->fd, nullptr);

            void* dispatch_data[4] = {
                nullptr,
            };
            dispatch_data[0] = (void*)session_object->socket_info();
            handle->callback_routine(multiplexer_event_type_t::mux_disconnect, 4, dispatch_data, nullptr, handle->callback_param);

            /* The socket closes now; outstanding operations retain the session/context storage. */
            session_object->close_socket_handle();
            session_object->release();
        }
    }
    __finally2 {}

    return ret;
}

}  // namespace net
}  // namespace hotplace
