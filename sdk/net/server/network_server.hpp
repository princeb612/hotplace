/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   network_server.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Event-driven network server that accepts client sockets, dispatches
 *         transport events, assembles protocol messages, and invokes application callbacks.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_SERVER_NETWORKSERVER__
#define __HOTPLACE_SDK_NET_SERVER_NETWORKSERVER__

#include <hotplace/sdk/base/nostd/keyvalue.hpp>
#include <hotplace/sdk/io/system/multiplexer.hpp>
#include <hotplace/sdk/net/basic/types.hpp>
#include <hotplace/sdk/net/server/types.hpp>

namespace hotplace {
namespace net {

enum netserver_config_t {
    /* network_server */
    serverconf_concurrent_event = 1,       // epoll
    serverconf_concurrent_tls_accept = 2,  // max number of tls_accept thread
    serverconf_concurrent_network = 3,     // max number of network thread (producer)
    serverconf_concurrent_consume = 4,     // max number of consume thread (consumer)

    /* http_server */
    serverconf_enable_ipv4 = 5,
    serverconf_enable_ipv6 = 6,
    serverconf_verify_peer = 7,
    serverconf_enable_http = 8,   // http scheme
    serverconf_enable_https = 9,  // https scheme
    serverconf_port_http = 10,    // http port
    serverconf_port_https = 11,   // https port
    serverconf_enable_h1 = 12,    // HTTP/1.1
    serverconf_enable_h2 = 13,    // HTTP/2
    serverconf_enable_h3 = 14,    // HTTP/3

    serverconf_tcp_bufsize = 15,
    serverconf_udp_bufsize = 16,
    serverconf_peer_state_idle_timeout = 17,  // Plain UDP peer-state idle timeout in seconds
    serverconf_peer_state_max_entries = 18,   // Maximum retained peer-state entries
};

class HOTPLACE_NET_API server_conf : public t_key_value<netserver_config_t, uint16> {
   public:
    server_conf();
    server_conf(const server_conf& other);
};

enum netserver_cb_type_t {
    netserver_cb_netsocket = 0,     // netsocket_t* (can be nullptr in case of mux_tryconnect)
    netserver_cb_dataptr = 1,       // char*, byte_t*
    netserver_cb_datasize = 2,      // size_t
    netserver_cb_session = 3,       // network_session*
    netserver_cb_http_request = 4,  // http_request*
    netserver_cb_sockaddr = 5,      // sockaddr_storage_t*, udp client address
    netserver_cb_socket = 6,        // mux_tryconnect
};

typedef return_t (*ACCEPT_CONTROL_CALLBACK_ROUTINE)(socket_t socket, sockaddr_storage_t* client_addr, CALLBACK_CONTROL* control, void* parameter);

struct _network_multiplexer_context_t;
typedef struct _network_multiplexer_context_t network_multiplexer_context_t;

/**
 * @brief Event-driven network server and protocol dispatcher.
 * @details The server separates socket event production from stream consumption:
 *          transport bytes are queued first, then registered network_protocol handlers
 *          identify and assemble application messages before the user callback runs.
 *          Socket creation is delegated to the configured server_socket implementation.
 * @remarks
 *  Server Prototype 1. NetServer (2010) supports windows only
 *  Server Prototype 2. network_server (2015) supports windows, linux
 *
 *  flow
 *  1. network i/o event (based on network_multiplexer - iocp, epoll, kqueue) - MultiplexerKqueue not implemented yet
 *  2. produce (producer_thread in event_loop_run, put into raw stream)
 *  3. consume (consumer_thread in consumer_loop_run, put raw stream into composed stream, using protocol interpreter)
 *  4. call user_defined_callback (multiplexer_event_type_t::mux_read, vector data); Protocol header-ready events use mux_protocol_header
 *
 * @example
 *
 *  network_server netserver;
 *  server_conf conf;
 *  conf.set(netserver_config_t::serverconf_concurrent_event, 1024) // concurrent (linux epoll concerns, windows ignore)
 *      .set(netserver_config_t::serverconf_concurrent_tls_accept, 1)
 *      .set(netserver_config_t::serverconf_concurrent_network, 2)
 *      .set(netserver_config_t::serverconf_concurrent_consume, 2);
 *  network_multiplexer_context_t* handle = nullptr;
 *  // serversocket is supplied by the selected server_socket_adapter.
 *  netserver.open(&handle, AF_INET, PORT, serversocket, &conf, NetworkRoutine, nullptr);
 *  netserver.consumer_loop_run (handle, 2);
 *  netserver.event_loop_run (handle, 2);
 *
 *  // ...
 *
 *  netserver.event_loop_break (handle, 2);
 *  netserver.consumer_loop_break (handle, 2);
 *  netserver.close (handle);
 *
 * @example
 *
 *  // callback
 *  return_t NetworkRoutine (uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* user_context)
 *  {
 *     return_t ret = errorcode_t::success;
 *     netsocket_t* netsock = (netsocket_t*)data_array[0]; // netserver_cb_type_t::netserver_cb_netsocket
 *     char* buf = (char*)data_array[1]; // netserver_cb_type_t::netserver_cb_dataptr
 *     size_t bufsize = (size_t)data_array[2]; // netserver_cb_type_t::netserver_cb_datasize
 *
 *     switch(type)
 *     {
 *     case multiplexer_event_type_t::mux_connect:
 *         _log(LOGHELPER_DEBUG, "connect %d", netsock->get_event_socket());
 *         break;
 *     case multiplexer_event_type_t::mux_read:
 *         _log(LOGHELPER_DEBUG, "read %d msg [\n%.*s]", netsock->get_event_socket(), bufsize, buf);
 *         break;
 *     case multiplexer_event_type_t::mux_disconnect:
 *         _log(LOGHELPER_DEBUG, "disconnect %d", netsock->get_event_socket());
 *         break;
 *     }
 *     return ret;
 *  }
 *
 */
class network_session;

class HOTPLACE_NET_API network_server {
   public:
    network_server();
    ~network_server();

    /**
     * @brief   Open the listening endpoint and initialize the event, producer, and consumer context.
     * @param[out] handle - (network_multiplexer_context_t**) handle
     * @param[in] family - (unsigned int) AF_INET for ipv4, AF_INET6 for ipv6
     * @param[in] port - (uint16) port
     * @param[in] svr_socket - (server_socket*) socket
     * @param[in] conf - (server_conf* optional)
     *
     *          serverconf_concurrent_event         default 1024
     *          serverconf_concurrent_tls_accept    default 1
     *          serverconf_concurrent_network       default 1
     *          serverconf_concurrent_consume       default 2
     * @param[in] callback_routine - (TYPE_CALLBACK_HANDLEREXV) callback
     *            return_t (*TYPE_CALLBACK_HANDLEREXV)
     *                         (uint32 type, uint32 count, void* data[], CALLBACK_CONTROL* control, void* parameter);
     *            parameter 1
     *              multiplexer_event_type_t::mux_connect
     *              multiplexer_event_type_t::mux_read
     *              multiplexer_event_type_t::mux_write
     *              multiplexer_event_type_t::mux_disconnect
     *            parameter 2
     *              RTL_NUMBER_OF(third parameter)
     *            parameter 3
     *              data_array[0] netsocket_t*
     *                equivalant data_array[netserver_cb_type_t::netserver_cb_netsocket]
     *              data_array[1] transfered buffer
     *                equivalant data_array[netserver_cb_type_t::netserver_cb_dataptr]
     *              data_array[2] transfered size
     *                equivalant data_array[netserver_cb_type_t::netserver_cb_datasize]
     *              data_array[3] network_session*
     *                equivalant data_array[netserver_cb_type_t::netserver_cb_session]
     *              data_array[5] sockaddr_storage_t*
     *                equivalant data_array[netserver_cb_type_t::netserver_cb_sockaddr]
     *
     *            parameter 4
     *              CALLBACK_CONTROL* is always null
     *            parameter 5
     *              see void* callback_param
     *
     *            parameter 1
     *              multiplexer_event_type_t::mux_tryconnect
     *            parameter 2
     *              RTL_NUMBER_OF(third parameter)
     *            parameter 3
     *              data_array[5] sockaddr_storage_t*
     *              data_array[6] socket_t
     *
     * @param[in] callback_param - (void*) callback parameter
     * @return  error code (see error.hpp)
     * @remarks
     *          It'll be automatically created 1 tls_accept_thread, if server_socketis an instance of openssl_tls_server_socket class.
     *          see tls_accept_loop_run/tls_accept_loop_break
     *          svr_socket is borrowed for this call. The caller must keep its owning
     *          Adapter/socket reference alive until open() returns; on success, Network
     *          Server retains its own socket reference for the context lifetime.
     *          On startup failure, open() normally completes rollback and leaves
     *          handle null. If rollback cannot complete, handle may contain the
     *          retained Context; the caller must retry close(handle).
     */
    return_t open(network_multiplexer_context_t** handle, unsigned int family, uint16 port, server_socket* svr_socket, server_conf* conf,
                  TYPE_CALLBACK_HANDLEREXV callback_routine, void* callback_param);

    /**
     * @brief   Install or replace the accept-time policy callback before TLS or protocol processing.
     * @param[in] handle - (network_multiplexer_context_t*)
     * @param[in] accept_control_handler - (ACCEPT_CONTROL_CALLBACK_ROUTINE)
     * @return  error code (see error.hpp)
     * @remarks
     *    The callback pointer is snapshotted under the server admission lock. An accept already
     *    executing its callback keeps that snapshot; later accepts observe the replacement.
     *    The user callback itself runs outside the admission lock.
     *    typedef return_t (*ACCEPT_CONTROL_CALLBACK_ROUTINE)
     *       (socket_t socket, sockaddr_storage_t* client_addr, CALLBACK_CONTROL* control, void* parameter);
     *
     *  1. ip address control
     *
     *    ipaddr_acl acl;
     *    acl.add_rule ("127.0.0.1", true);
     *    acl.add_rule ("::1", true);
     *    acl.setmode (IPADDRESS_ACCESS_CONTROL_WHITELIST);
     *    bool result = false;
     *
     *    // accept only source address is 127.0.0.1 or ::1
     *    return_t accept_handler (socket_t socket, sockaddr_storage_t* client_addr, CALLBACK_CONTROL* control, void* parameter)
     *    {
     *      acl.determine (client_addr, result);
     *      if (control) *control = result ? CONTINUE_CONTROL : STOP_CONTROL;
     *      // ...
     *    }
     *
     *  2. if protocol upgrade needed, use accept_control_handler callback
     *    return_t accept_handler (socket_t socket, sockaddr_storage_t* client_addr, CALLBACK_CONTROL* control, void* parameter)
     *    {
     *      ::send (socket, message_data, message_length);
     *      // ...
     *    }
     */
    return_t set_accept_control_handler(network_multiplexer_context_t* handle, ACCEPT_CONTROL_CALLBACK_ROUTINE accept_control_handler);

    /**
     * @brief   Register a protocol interpreter and retain its reference.
     * @param[in] handle - (network_multiplexer_context_t*)
     * @param[in] protocol - (network_protocol*)
     * @return  error code (see error.hpp)
     * @remarks
     *          increase protocol reference counter; registration is rejected after shutdown admission closes
     */
    return_t add_protocol(network_multiplexer_context_t* handle, network_protocol* protocol);
    /**
     * @brief   Unregister a protocol interpreter and release the server-held reference.
     * @param[in] handle - (network_multiplexer_context_t*)
     * @param[in] protocol - (network_protocol*)
     * @return  error code (see error.hpp)
     * @remarks
     *          decrease protocol reference counter; removal is rejected after shutdown admission closes
     */
    return_t remove_protocol(network_multiplexer_context_t* handle, network_protocol* protocol);
    /**
     * @brief   Remove all registered protocol interpreters.
     * @param[in] handle - (network_multiplexer_context_t*)
     * @return  error code (see error.hpp)
     * @remarks
     *          implicitly close method call clear_protocols; explicit clearing is rejected after shutdown admission closes
     */
    return_t clear_protocols(network_multiplexer_context_t* handle);
    /**
     * @brief   create/stop tls_accept thread
     * @param[in] handle - (network_multiplexer_context_t*)
     * @param[in] concurrent_loop - (uint32) thread count
     * @return  error code (see error.hpp)
     */
    return_t tls_accept_loop_run(network_multiplexer_context_t* handle, uint32 concurrent_loop);
    /**
     * @brief Signal and join the requested number of TLS accept workers.
     * @remarks This operation is not guarded by shutdown admission. Complete it before
     *          close(); do not race this join against context teardown.
     */
    return_t tls_accept_loop_break(network_multiplexer_context_t* handle, uint32 concurrent_loop);
    /**
     * @brief   create/stop event thread
     * @param[in] handle - (network_multiplexer_context_t*)
     * @param[in] concurrent_loop - (uint32) thread count
     * @return  error code (see error.hpp)
     * @remarks
     */
    return_t event_loop_run(network_multiplexer_context_t* handle, uint32 concurrent_loop);
    /**
     * @brief Stop and join the requested number of Producer threads.
     * @remarks This operation is not guarded by shutdown admission. Complete it before
     *          close(); do not race this join against context teardown.
     *          On IOCP, max_reached is returned if pending overlapped operations
     *          require retaining the final active Producer as a completion dispatcher.
     */
    return_t event_loop_break(network_multiplexer_context_t* handle, uint32 concurrent_loop);
    /**
     * @brief   create/stop consumer thread
     * @param[in] handle - (network_multiplexer_context_t*)
     * @param[in] concurrent_loop - (uint32) thread count
     * @return  error code (see error.hpp)
     */
    return_t consumer_loop_run(network_multiplexer_context_t* handle, uint32 concurrent_loop);
    /**
     * @brief Stop and join the requested number of protocol-consumer workers.
     * @remarks This operation is not guarded by shutdown admission. Complete it before
     *          close(); do not race this join against context teardown.
     */
    return_t consumer_loop_break(network_multiplexer_context_t* handle, uint32 concurrent_loop);

    /**
     * @brief   close
     * @param[in] handle - (network_multiplexer_context_t*)
     * @return  error code (see error.hpp)
     * @remarks
     *  do many following things
     *  1) signal and wait accept-related threads
     *  2) signal and wait protocol-related threads
     *  3) signal and wait service-related threads
     *  4) release all protocols (clear_protocols)
     *  5) close epoll multiplexer
     */
    /**
     * @brief Close new-work admission, stop server workers, clear protocols, close the multiplexer, and release the context.
     * @remarks The caller transfers the context's sole close responsibility to this call. Invoke close exactly once
     *          from an external thread, not from an accept, TLS-accept, event, producer, consumer, or application
     *          callback executed by this server, because close waits for those worker groups to terminate.
     *          The caller must ensure every other public operation has returned before the context is released,
     *          and must never use the context after close completes. Concurrent or reentrant close calls are not
     *          supported. The admission-guarded configuration, Protocol-registration, and *_loop_run methods
     *          acquire admission_lock and reject calls after shutdown admission closes; they may overlap that
     *          admission boundary only while the caller independently guarantees the context remains alive until
     *          they return. The *_loop_break methods do not acquire admission_lock and must complete before close.
     */
    return_t close(network_multiplexer_context_t* handle);

   protected:
    /**
     * @brief   tcp accept
     * @return  error code (see error.hpp)
     */
    static return_t accept_thread(void* user_context);
    return_t accept_routine(network_multiplexer_context_t* handle);
    /**
     * @brief accepted, before tlsaccept
     * @param[in] handle - (network_multiplexer_context_t*)
     * @param[in] cli_socket - (socket_t)
     * @param[in] client_addr - (sockaddr_storage_t*)
     */
    return_t try_connected(network_multiplexer_context_t* handle, socket_t cli_socket, sockaddr_storage_t* client_addr);
    return_t tls_accept_ready(network_multiplexer_context_t* handle, bool* ready);
    /**
     * @brief   Tls accept
     * @return  error code (see error.hpp)
     */
    static return_t tls_accept_thread(void* user_context);
    return_t tls_accept_routine(network_multiplexer_context_t* handle);
    /**
     * @brief   stop 1 tls_accept_thread
     * @return  error code (see error.hpp)
     */
    static return_t tls_accept_signal(void* user_context);
    /**
     * @brief   stop tls_accept
     * @return  error code (see error.hpp)
     */
    return_t cleanup_tls_accept(network_multiplexer_context_t* handle);

    /**
     * @brief   read packet and compose a request
     * @return  error code (see error.hpp)
     */
    static return_t producer_thread(void* user_context);
    /**
     * @brief   network processor
     * @param[in] type - (uint32) see mux_event_type
     * @param[in] data_count - (uint32) count
     * @param[in] data_array - (void*[]) Array of callback data values. data
     * @param[in] callback_control - (CALLBACK_CONTROL*) nullptr
     * @param[in] user_context - (void*) see open method
     * @return  error code (see error.hpp)
     * @remarks
     *          see callback parameter of multiplexer_xxx::event_loop_run
     */
    static return_t producer_routine(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* user_context);
    /**
     * @brief   stop 1 producer_thread
     * @return  error code (see error.hpp)
     */
    static return_t producer_signal(void* user_context);

    /**
     * @brief   if a request is composed, dispatch a request into callback
     * @return  error code (see error.hpp)
     */
    static return_t consumer_thread(void* user_context);

    return_t consumer_routine(network_multiplexer_context_t* handle);

    // signal ... see signal_wait_threads, signalwait_thread_routine

    /**
     * @brief   stop 1 consumer_thread
     * @return  error code (see error.hpp)
     */
    static return_t consumer_signal(void* user_context);

    /**
     * @brief   accept
     * @param[in] handle - (network_multiplexer_context_t*)
     * @param[in] socket_handle - (socket_context_t*)
     * @param[in] cli_socket - (handle_t)
     * @param[in] client_addr - (sockaddr_storage_t*)
     * @return  error code (see error.hpp)
     * @remarks
     */
    /** @brief Complete network-session setup after a socket has been accepted. */
    return_t session_accepted(network_multiplexer_context_t* handle, socket_context_t* socket_handle, handle_t cli_socket, sockaddr_storage_t* client_addr);
    /**
     * @brief   connection-close detected
     * @param[in] handle - (network_multiplexer_context_t*)
     * @param[in] cli_socket - (handle_t)
     * @return  error code (see error.hpp)
     */
    /** @brief Remove and release the session associated with a closed client socket. */
    return_t session_closed(network_multiplexer_context_t* handle, handle_t cli_socket);

   private:
    friend class network_session;
    friend class network_server_test_access;
    /** Install a test-only failure boundary after the one-time Session retirement batch. */
    static return_t set_close_retirement_test_hook(void* context, return_t (*hook)(void*), void* parameter);
    /** Inject a Producer stop-signal failure before the Multiplexer event loop is broken. */
    static return_t set_producer_signal_test_hook(void* context, return_t (*hook)(void*), void* parameter);
    /** Inject a Consumer stop-signal failure before the native semaphore is signaled. */
    static return_t set_consumer_signal_test_hook(void* context, return_t (*hook)(void*), void* parameter);
    /** Inject a TLS-Accept stop-signal failure before the native semaphore is signaled. */
    static return_t set_tls_accept_signal_test_hook(void* context, return_t (*hook)(void*), void* parameter);
    /** Acquire a pre-shutdown backend lease for the final-close retry regression. */
    static return_t acquire_close_test_operation_lease(void* context, io::multiplexer_operation_lease* lease);
    /** Install test-only UDP Session acquisition and listener-bind failure hooks before startup. */
    static return_t set_udp_session_acquire_test_hook(void* context, return_t (*hook)(void*), void* parameter);
    static return_t set_udp_listener_bind_test_hook(void* context, return_t (*hook)(void*), void* parameter);
    /** Flush the Session-owned Wire FIFO through the native socket transport. */
    static return_t flush_session_wire(network_session* session_object, bool* drained);
#if defined _WIN32 || defined _WIN64
    friend class network_server_iocp_test_access;
    /** Install a test-only IOCP Send completion gate before producer threads start. */
    static return_t set_iocp_send_completion_test_hook(void* context, void (*hook)(void*), void* parameter);
    /** Install a test-only gate after Send Lease publication and before Adapter preparation. */
    static return_t set_iocp_send_prepare_test_hook(void* context, void (*hook)(void*), void* parameter);
    /** Install a test-only synchronous UDP Receive submission failure hook before Producer startup. */
    static return_t set_iocp_udp_receive_submit_test_hook(void* context, return_t (*hook)(void*), void* parameter);
    /** Submit the next native Receive operation and retain its Session lifetime pin. */
    return_t submit_session_read(network_multiplexer_context_t* context, network_session* session_object);
    /** Pin an application-thread Send submission before Session lock is released. */
    static return_t pin_session_send(void* context);
    /** Acquire a pre-gate IOCP operation lease for a synthetic completion fixture. */
    static return_t acquire_session_send_lease(void* context, io::multiplexer_operation_lease* lease);
    /** Submit one leased plaintext/ciphertext FIFO head through IOCP. */
    static return_t submit_session_send(void* context, network_session* session_object, uint64 reservation_generation);
    /** Settle a completed Send and schedule the next FIFO item when admission remains open. */
    static return_t complete_session_send(void* context, network_session* session_object, uint32 transferred, bool succeeded);
#endif
#if defined __linux__
    /** Pin the Server Context while a Session operation holds its non-owning pointer. Caller holds the Session lock. */
    static void pin_session_operation_context(void* context);
    /** Release a Session operation's Server Context pin after its backend Lease and final Context access. */
    static void release_session_operation_context(void* context);
    /** Acquire a Send Lease while the Server admission gate still permits new work. */
    static return_t acquire_session_operation_lease(void* context, io::multiplexer_operation_lease* lease);
    multiplexer_epoll mplexer;
#elif defined __APPLE__
    multiplexer_kqueue mplexer;
#elif defined _WIN32 || defined _WIN64
    multiplexer_iocp mplexer;
#endif
};

typedef network_server net_server;

}  // namespace net
}  // namespace hotplace

#endif
