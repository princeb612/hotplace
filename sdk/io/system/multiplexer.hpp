/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   multiplexer.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_IO_SYSTEM_MULTIPLEXER__
#define __HOTPLACE_SDK_IO_SYSTEM_MULTIPLEXER__

#include <hotplace/sdk/io/types.hpp>

namespace hotplace {
namespace io {

enum multiplexer_type_t {
    mux_type_completionport = 1, /* Windows, Solaris 10, AIX 5 */
    mux_type_epoll = 2,          /* linux */
    mux_type_kqueue = 3,         /* Mac, FreeBSD */
};

enum multiplexer_lifecycle_state_t {
    multiplexer_lifecycle_created = 0,
    multiplexer_lifecycle_running = 1,
    multiplexer_lifecycle_quiescing = 2,
    multiplexer_lifecycle_draining = 3,
    multiplexer_lifecycle_stopping = 4,
    multiplexer_lifecycle_stopped = 5,
    multiplexer_lifecycle_closed = 6,
};

enum multiplexer_event_type_t {
    mux_tryconnect = 0,      /* try to sslaccept */
    mux_connect = 1,         /* stream connected */
    mux_read = 2,            /* stream read */
    mux_write = 3,           /* stream send, reserved */
    mux_disconnect = 4,      /* stream closed */
    mux_dgram = 5,           /* datagram read */
    mux_protocol_header = 6, /* Protocol reported a complete header before its message body */
};

typedef struct {
} multiplexer_context_t;
typedef struct {
} multiplexer_controller_context_t;

class multiplexer_operation_lease {
   public:
    multiplexer_operation_lease() : _context(nullptr), _release(nullptr) {}
    ~multiplexer_operation_lease() { reset(); }
    multiplexer_operation_lease(const multiplexer_operation_lease&) = delete;
    multiplexer_operation_lease& operator=(const multiplexer_operation_lease&) = delete;
    multiplexer_operation_lease(multiplexer_operation_lease&& other) noexcept : _context(other._context), _release(other._release) {
        other._context = nullptr;
        other._release = nullptr;
    }
    multiplexer_operation_lease& operator=(multiplexer_operation_lease&& other) noexcept {
        if (this != &other) {
            reset();
            _context = other._context;
            _release = other._release;
            other._context = nullptr;
            other._release = nullptr;
        }
        return *this;
    }
    bool valid() const { return (nullptr != _context) && (nullptr != _release); }
    void reset() {
        multiplexer_context_t* context = _context;
        void (*release)(multiplexer_context_t*) = _release;
        _context = nullptr;
        _release = nullptr;
        if (release) release(context);
    }

   private:
    friend class multiplexer_iocp;
    friend class multiplexer_epoll;
    void acquire(multiplexer_context_t* context, void (*release)(multiplexer_context_t*)) {
        _context = context;
        _release = release;
    }
    multiplexer_context_t* _context;
    void (*_release)(multiplexer_context_t*);
};

/**
 * @breif   windows iocp
 * @example
 *
 *          // step.1 create a listen socket and handle
 *          svr_socket = WSASocket (family, type, proto, nullptr, 0, WSA_FLAG_OVERLAPPED);
 *          mplexer.open (&handle, 0);
 *
 *          // step.2 create a thread outside Multiplexer, then run the event loop on it
 *          mplexer.event_loop_run (handle, producer_routine, param);
 *
 *          // step.3 accept and bind
 *          cli_socket = accept (svr_socket, ...)
 *          mplexer.bind (handle, cli_socket, param);
 *          WSARecv (cli_socket, ...);
 *
 *          // step.4 network routine
 *          return_t producer_routine (uint32 type, uint32 count, void* data[], CALLBACK_CONTROL* control, void* user_context)
 *          {
 *              uint32 BytesTransferred = (uint32)data[1];
 *              LPNETSOCKET_CONTEXT* data = (LPNETSOCKET_CONTEXT)data[2];
 *              if (multiplexer_event_type_t::mux_read == type)
 *              {
 *                  ...
 *                  WSARecv (cli_socket, ...);
 *              }
 *              if (multiplexer_event_type_t::mux_disconnect == type) ...
 *              // ...
 *          }
 *
 *          // step.5 stop accepting and break a network loop
 *          closesocket (svr_socket);
 *          mplexer.event_loop_break_concurrent (handle, 1);
 *          mplexer.close (handle);
 *
 */
class HOTPLACE_IO_API multiplexer_iocp {
   public:
    multiplexer_iocp();
    ~multiplexer_iocp();

    /**
     * @brief   open
     * @param[out] phandle - (multiplexer_context_t**) handle
     * @param[in] reserved - (size_t) reserved
     * @return  error code (see error.hpp)
     */
    return_t open(multiplexer_context_t** phandle, size_t reserved);
    /**
     * @brief   close
     * @param[in] handle - (void*) handle
     * @return  error code (see error.hpp)
     */
    return_t close(multiplexer_context_t* handle);
    return_t acquire_operation(multiplexer_context_t* handle, multiplexer_operation_lease* lease);
    return_t request_shutdown(multiplexer_context_t* handle);
    /**
     * @brief   bind
     * @param[in] handle - (multiplexer_context_t*) Multiplexer context.
     * @param[in] eventsource - (handle_t) client socket
     * @param[in] data - (void*) completion key, cannot be nullptr
     * @return  error code (see error.hpp)
     */
    return_t bind(multiplexer_context_t* handle, handle_t eventsource, void* data);
    /**
     * @brief   unbind
     * @param[in] handle - (multiplexer_context_t*) handle
     * @param[in] eventsource - (handle_t) client socket
     * @param[in] data - (void*) completion key, cannot be nullptr
     * @return  error code (see error.hpp)
     */
    return_t unbind(multiplexer_context_t* handle, handle_t eventsource, void* data);
    /**
     * @brief   loop
     * @param[in] handle - (multiplexer_context_t*)
     * @note    The legacy overload accepting listenfd remains for source compatibility.
     * @param[in] callback_routine - (TYPE_CALLBACK_HANDLEREXV)
     * @param[in] user_context - (void*)
     * @return  error code (see error.hpp)
     * @reamrks
     *
     *   // see post method
     *   return_t producer_routine (uint32 type, uint32 count, void* data[], CALLBACK_CONTROL* control, void* user_context)
     */
    return_t event_loop_run(multiplexer_context_t* handle, TYPE_CALLBACK_HANDLEREXV callback_routine, void* user_context);
    /** Retrieve the backend lifecycle state under its lifecycle gate. */
    return_t get_lifecycle_state(multiplexer_context_t* handle, multiplexer_lifecycle_state_t* state);

    /** Legacy source-compatible overload; listenfd is ignored and has no backend meaning. */
    return_t event_loop_run(multiplexer_context_t* handle, handle_t listenfd, TYPE_CALLBACK_HANDLEREXV callback_routine, void* user_context) {
        (void)listenfd;
        return event_loop_run(handle, callback_routine, user_context);
    }
    /**
     * @brief   break event_loop_run method
     * @param[in] handle - (multiplexer_context_t*)
     * @param[in] token_handle - (arch_t* optional) event-loop token, if nullptr all event loops stop
     * @return  error code (see error.hpp)
     */
    return_t event_loop_break(multiplexer_context_t* handle, arch_t* token_handle = nullptr);
    /**
     * @brief   break event_loop_run method
     * @param[in] handle - (multiplexer_context_t*)
     * @param[in] concurrent - (size_t) number of event loops to stop; requests
     *                          also cover loops that have started but
     *                          have not registered their controller token yet.
     *                          Already-broken registrations satisfy repeated
     *                          requests and do not cause additional loops to stop
     * @return  error code (see error.hpp)
     */
    return_t event_loop_break_concurrent(multiplexer_context_t* handle, size_t concurrent);
    /**
     * @brief post
     * @param[in] handle - (multiplexer_context_t*)
     * @param[in] count - (uint32)
     * @param[in] data - (void*[]) Completion data array; entries are interpreted by the backend.
     *                data[0] ignore (multiplexer_iocp handle)
     *                data[1] bytes transferred
     *                data[2] completion key
     *                        see bind(void*, handle_t, void* data)
     *                data[3] overlapped (win32)
     * @return  error code (see error.hpp)
     */
    return_t post(multiplexer_context_t* handle, uint32 count, void* data[]);
    /**
     * @brief   setoption
     * @param[in] handle - (multiplexer_context_t*)
     * @param[in] optionvalue - (arch_t)
     * @param[in] size_optionvalue - (size_t)
     * @return  error code (see error.hpp)
     * @remarks reserved
     */
    return_t setoption(multiplexer_context_t* handle, arch_t optionvalue, size_t size_optionvalue);
    /**
     * @brief   mux_type_completionport
     */
    multiplexer_type_t type() const;

   private:
    static void release_operation_lease(multiplexer_context_t* handle);

   protected:
};

/**
 * @brief linux epoll
 * @example
 *
 *    // step.1 create a listen socket and make a binding
 *    svr_socket = socket (family, type, proto);
 *    mplexer.open (&handle, 1024);
 *    mplexer.bind (handle, svr_socket, nullptr);
 *
 *    // step.2 create a thread outside Multiplexer, then run the event loop on it
 *    mplexer.event_loop_run (handle, producer_routine, param);
 *
 *    // step.3 accept and bind
 *    cli_socket = accept
 *    mplexer.bind (handle, cli_socket, param);
 *
 *    // step.4 network routine
 *    return_t producer_routine (uint32 type, uint32 count, void* data[], CALLBACK_CONTROL* control, void* user_context)
 *    {
 *        uint32 BytesTransferred = (uint32)data[1];
 *        LPNETSOCKET_CONTEXT* data = (LPNETSOCKET_CONTEXT)data[2];
 *        if (multiplexer_event_type_t::mux_connect == type) ...
 *        if (multiplexer_event_type_t::mux_read == type) ...
 *        // ...
 *    }
 *
 *    // step.5 stop accepting and break a network loop
 *    closesocket (svr_socket);
 *    mplexer.event_loop_break_concurrent (handle, 1);
 *    mplexer.close (handle);
 *
 */
class HOTPLACE_IO_API multiplexer_epoll {
   public:
    multiplexer_epoll();
    ~multiplexer_epoll();

    /**
     * @brief   open
     * @param[out] handle - (multiplexer_context_t**)
     * @param[in] concurrent - (size_t) epoll_create parameter
     * @return  error code (see error.hpp)
     */
    return_t open(multiplexer_context_t** handle, size_t concurrent);
    /**
     * @brief   close
     * @param[in] handle - (multiplexer_context_t*)
     * @return  error code (see error.hpp)
     */
    return_t close(multiplexer_context_t* handle);
    return_t acquire_operation(multiplexer_context_t* handle, multiplexer_operation_lease* lease);
    return_t request_shutdown(multiplexer_context_t* handle);
    /**
     * @brief   bind
     * @param[in] handle - (multiplexer_context_t*) handle
     * @param[in] eventsource - (handle_t) client socket
     * @param[in] data - (void*) optional epoll registration identity; it is not exposed in the callback vector
     * @return  error code (see error.hpp)
     */
    return_t bind(multiplexer_context_t* handle, handle_t eventsource, void* data);
    /**
     * @brief   unbind
     * @param[in] handle - (multiplexer_context_t*) handle
     * @param[in] eventsource - (handle_t) client socket
     * @param[in] data - (void*) optional registration identity; epoll rejects a non-matching identity without removing a replacement registration
     * @return  error code (see error.hpp)
     */
    return_t unbind(multiplexer_context_t* handle, handle_t eventsource, void* data);
    /** Enable or disable level-triggered writable readiness for an existing registration. */
    return_t set_write_interest(multiplexer_context_t* handle, handle_t eventsource, void* data, bool enabled);

    /**
     * @brief loop
     * @param[in] handle - (multiplexer_context_t*)
     * @note    The legacy overload accepting listenfd remains for source compatibility.
     * @param[in] lpfnEventHandler - (TYPE_CALLBACK_HANDLEREXV)
     *              data[0] multiplexer_epoll handle
     *              data[1] eventsource depends on multiplexer_event_type_t
     *              multiplexer_event_type_t::mux_connect listen-socket
     *              multiplexer_event_type_t::mux_read client-socket
     * @param[in] user_context - (void*)
     * @return  error code (see error.hpp)
     * @reamrks
     */
    return_t event_loop_run(multiplexer_context_t* handle, TYPE_CALLBACK_HANDLEREXV lpfnEventHandler, void* user_context);
    /** Retrieve the backend lifecycle state under its lifecycle gate. */
    return_t get_lifecycle_state(multiplexer_context_t* handle, multiplexer_lifecycle_state_t* state);
#if defined __linux__
    /** Legacy source-compatible overload; listenfd is ignored and has no backend meaning. */
    return_t event_loop_run(multiplexer_context_t* handle, handle_t listenfd, TYPE_CALLBACK_HANDLEREXV lpfnEventHandler, void* user_context) {
        (void)listenfd;
        return event_loop_run(handle, lpfnEventHandler, user_context);
    }
#endif
    /**
     * @brief   break event_loop_run method
     * @param[in] handle - (multiplexer_context_t*)
     * @param[in] token_handle - (arch_t* optional) event-loop token, if nullptr all event loops stop
     * @return  error code (see error.hpp)
     */
    return_t event_loop_break(multiplexer_context_t* handle, arch_t* token_handle = nullptr);
    /**
     * @brief   break event_loop_run method
     * @param[in] handle - (multiplexer_context_t*)
     * @param[in] concurrent - (size_t) call event_loop_break
     * @return  error code (see error.hpp)
     */
    return_t event_loop_break_concurrent(multiplexer_context_t* handle, size_t concurrent);
    /**
     * @brief   post
     * @param[in] handle - (multiplexer_context_t*)
     * @param[in] count - (uint32)
     * @param[in] data - (void*[]) Completion data array; entries are interpreted by the backend.
     * @return  error code (see error.hpp)
     * @remarks
     *          do nothing
     */
    return_t post(multiplexer_context_t* handle, uint32 count, void* data[]);
    /**
     * @brief   setoption
     * @param[in] handle - (multiplexer_context_t*)
     * @param[in] optionvalue - (arch_t)
     * @param[in] size_optionvalue - (size_t)
     * @return  error code (see error.hpp)
     * @remarks reserved
     */
    return_t setoption(multiplexer_context_t* handle, arch_t optionvalue, size_t size_optionvalue);
    /**
     * @brief mux_type_epoll
     */
    multiplexer_type_t type() const;

   private:
    static void release_operation_lease(multiplexer_context_t* handle);

   protected:
};

/**
 * @brief support event_loop_break (multiplexer_iocp, multiplexer_epoll, MultiplexerKqueue)
 */
class HOTPLACE_IO_API multiplexer_controller {
   public:
    multiplexer_controller();
    ~multiplexer_controller();

    /**
     * @brief   create a handle
     * @param[out] handle - (multiplexer_controller_context_t**) handle
     * @return  error code (see error.hpp)
     */
    return_t open(multiplexer_controller_context_t** handle);
    /**
     * @brief   destroy a handle
     * @param[in] handle - (multiplexer_controller_context_t*) handle
     * @return  error code (see error.hpp)
     */
    return_t close(multiplexer_controller_context_t* handle);

    /**
     * @brief   run one event loop on the calling thread
     * @param[in] handle - (multiplexer_controller_context_t*) handle
     * @param[out] token_handle - (arch_t*) token identifying this event-loop registration
     * @return  error code (see error.hpp)
     */
    return_t event_loop_new(multiplexer_controller_context_t* handle, arch_t* token_handle);
    /**
     * @brief   stop (one or all)
     * @param[in] handle - (multiplexer_controller_context_t*) handle
     * @param[in] token_handle - (arch_t*) if nullptr, all event_loop_run stop
     * @return  error code (see error.hpp)
     */
    return_t event_loop_break(multiplexer_controller_context_t* handle, arch_t* token_handle);
    /**
     * @brief   stop all
     * @param[in] handle - (multiplexer_controller_context_t*) handle
     * @param[in] concurrent - (size_t) number of concurrent event loops
     * @return  error code (see error.hpp)
     */
    return_t event_loop_break_concurrent(multiplexer_controller_context_t* handle, size_t concurrent);
    /**
     * @brief   wait signal
     * @param[in] handle - (multiplexer_controller_context_t*) handle
     * @param[in] token_handle - (arch_t) token
     */
    bool event_loop_test_broken(multiplexer_controller_context_t* handle, arch_t token_handle);
    /**
     * @brief   free resource
     * @param[in] handle - (multiplexer_controller_context_t*) handle
     * @param[in] token_handle - (arch_t) token
     * @return  error code (see error.hpp)
     */
    return_t event_loop_close(multiplexer_controller_context_t* handle, arch_t token_handle);
};

}  // namespace io
}  // namespace hotplace

#endif
