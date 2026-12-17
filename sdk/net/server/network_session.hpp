/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   network_session.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Per-client network state joining socket metadata, raw/composed streams,
 *         protocol session data, and reference-counted lifetime management.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_SERVER_NETWORKSESSION__
#define __HOTPLACE_SDK_NET_SERVER_NETWORKSESSION__

#include <hotplace/sdk/io/system/mlfq.hpp>
#include <hotplace/sdk/net/basic/types.hpp>
#include <hotplace/sdk/net/http/http2/http2_session.hpp>  // http2_session
#include <hotplace/sdk/net/server/network_stream.hpp>     // network_stream
#include <map>

namespace hotplace {
namespace net {

/**
 * @brief Application/session metadata associated with one network_session.
 * @details Stores key/value state shared by protocol handlers during the lifetime of
 *          the client session.
 */
class HOTPLACE_NET_API network_session_data : public skey_value {
   public:
    network_session_data() {}
    virtual ~network_session_data() {}
};

/**
 * @brief Per-client network session.
 * @details A stream session owns the accepted socket context and its raw/composed byte
 *          queues. Datagram sessions are associated with a peer address; DTLS cookie
 *          sessions are keyed by peer address after cookie validation. QUIC session
 *          lookup is maintained separately by network_session_manager.
 * @example
 *          network_session* session = nullptr;
 *          session_manager.connected(event_socket, &peer, server_socket, socket_context, &session);
 *          if (session) {
 *              session->send(reply.data(), reply.size());
 *              session->release();
 *          }
 */
class HOTPLACE_NET_API network_session {
    friend class network_server;
    friend class network_session_manager;

   public:
    /**
     * @brief   constructor
     * @param[in] svr_socket - (server_socket*)
     * @param[in] addr - (const sockaddr_storage_t* optional)
     * @remarks
     *          // dgram_session is bound to listenfd
     *          session_manager.get_dgram_session(&dgram_session, listenfd, ...);
     *          const auto& addr = dgram_session->socket_info()->cli_addr;
     *
     *          // dtls_session is bound to addr
     *          session_manager.get_dgram_cookie_session(&dtls_session, listenfd, &addr, ...);
     */
    network_session(server_socket* svr_socket, const sockaddr_storage_t* addr = nullptr);
    virtual ~network_session();

    /**
     * @brief   connect handler
     * @param[in] event_socket - (handle_t)
     * @param[in] sockaddr - (sockaddr_storage_t*)
     * @param[in] socket_handle - (socket_context_t*)
     * @return  error code (see error.hpp)
     * @remarks copy socket and address
     */
    return_t connected(handle_t event_socket, sockaddr_storage_t* sockaddr, socket_context_t* socket_handle);
    /**
     * @brief   Bind this datagram session to the server's listening UDP socket.
     */
    return_t udp_session_open(handle_t listen_sock);
    /**
     * @brief   Initialize a DTLS peer session on the listening socket.
     */
    return_t dtls_session_open(handle_t listen_sock);
    return_t dtls_session_open(handle_t listen_sock, const binary_t& cookie);
    /**
     * @brief   Drive the DTLS handshake for this peer session.
     */
    return_t dtls_session_handshake();
    /**
     * @brief Prepare the platform-specific asynchronous receive operation.
     * @return  error code (see error.hpp)
     */
    return_t ready_to_read();

    /**
     * @brief Queue or send application bytes through the session's server socket.
     * @param[in] data_ptr - (const char*)
     * @param[in] size_data - (size_t)
     * @return  error code (see error.hpp)
     */
    return_t send(const char* data_ptr, size_t size_data);
    return_t send(const byte_t* data_ptr, size_t size_data);
    /** @brief Send a datagram to the supplied peer address. */
    return_t sendto(const char* data_ptr, size_t size_data, sockaddr_storage_t* addr);
    /** @brief Send a datagram byte range to the supplied peer address. */
    return_t sendto(const byte_t* data_ptr, size_t size_data, sockaddr_storage_t* addr);

    /**
     * @brief return socket information
     */
    netsocket_t* socket_info();
    netbuffer_t* get_buffer();

#if defined _WIN32 || defined _WIN64
    /**
     * @brief in windows return wsabuf structure
     */
    WSABUF* wsabuf_read();
#endif
    /**
     * @brief return raw-stream
     */
    /** @brief Access the raw stream populated by the transport producer. */
    network_stream* getstream();
    /**
     * @brief return composed-stream
     */
    /** @brief Access the protocol-composed stream consumed by application handlers. */
    network_stream* getrequest();

    /**
     * @brief return priority
     */
    int get_priority() const;
    /**
     * @brief elevate priority
     * @param[in] priority - (int)
     */
    void set_priority(int priority);

    int addref();
    /**
     * @brief release object if not referenced
     */
    virtual int release();
    /**
     * @brief produce, push into stream
     * @param[in] q - (t_mlfq<network_session>*)
     * @param[in] buf_read - (byte_t*)
     * @param[in] size_buf_read - (size_t)
     * @param[in] addr - (const sockaddr_storage_t* optional)
     * @remarks
     */
    /** @brief Queue received transport bytes for protocol processing. */
    return_t produce(t_mlfq<network_session>* q, byte_t* buf_read, size_t size_buf_read, const sockaddr_storage_t* addr = nullptr);
    /**
     * @brief consume from stream and put into request, then read stream buffer list from request
     * @param[in] protocol_group - (network_protocol_group*)
     * @param[out] ptr_network_stream_buffer - (network_stream_data**) see network_stream::consume
     */
    /** @brief Run protocol interpreters over queued bytes and return completed message data. */
    return_t consume(network_protocol_group* protocol_group, network_stream_data** ptr_network_stream_buffer);

    server_socket* get_server_socket();
    network_session_data* get_session_data();
    http2_session* get_http2_session();

    return_t dgram_get_sockaddr(sockaddr_storage_t* addr);

   protected:
    return_t produce_stream(t_mlfq<network_session>* q, byte_t* buf_read, size_t size_buf_read, const sockaddr_storage_t* addr = nullptr);
    return_t produce_dgram(t_mlfq<network_session>* q, byte_t* buf_read, size_t size_buf_read, const sockaddr_storage_t* addr = nullptr);

   private:
    netsession_t _session;
    network_stream _stream;
    network_stream _request;
    network_session_data _session_data;

    http2_session* _http2_session;

    t_shared_reference<network_session> _shared;
    critical_section _lock;
    bool _retiring;
    uint32 _io_pending_count;

    /** Close admission for new transport operations while existing references drain. */
    bool begin_retirement(bool close_native_socket = true);

    /** Return the current descriptor under the same lock used by retirement/close. */
    handle_t get_event_socket();
    /** Retire the transport context when no overlapped operation can still reference it. */
    void retire_socket_context(bool close_native_socket = true);
    /** Complete one overlapped receive, retire its context if needed, and release its operation reference. */
    void complete_io_operation();
};

/**
 * @brief Manager for stream, UDP, DTLS-cookie, and QUIC network sessions.
 * @details Maintains lookup maps for connected sockets and datagram peers. Ownership
 *          depends on the operation: connected() returns the manager-owned pointer while
 *          registered; find() and datagram lookup methods return an additional reference;
 *          ready_to_close() transfers the manager-owned reference to its caller.
 */
class HOTPLACE_NET_API network_session_manager {
   public:
    network_session_manager();
    ~network_session_manager();

    void set_server_conf(server_conf* conf);
    server_conf* get_server_conf();

    /**
     * @brief   [TCP/TLS] new network_session
     * @param[in] event_socket - (handle_t)
     * @param[in] sockaddr - (sockaddr_storage_t*)
     * @param[in] svr_socket - (server_socket*)
     * @param[in] socket_handle - (socket_context_t*)
     * @param[out] ptr_session_object - (network_session**) borrowed; manager owns the initial reference while registered
     * @return  error code (see error.hpp)
     */
    return_t connected(handle_t event_socket, sockaddr_storage_t* sockaddr, server_socket* svr_socket, socket_context_t* socket_handle,
                       network_session** ptr_session_object);
    /**
     * @brief   [TCP/TLS] find a network session
     * @param[in] event_socket - (handle_t)
     * @param[out] ptr_session_object - (network_session**) referenced, call release
     * @return  error code (see error.hpp)
     * @example
     *          network_session* session = session_manager.find (event_socket);
     *          if (nullptr != session)
     *          {
     *              session->release (); // decrease reference counter
     *          }
     */
    return_t find(handle_t event_socket, network_session** ptr_session_object);
    /**
     * @brief   [TCP/TLS] operator[socket]
     * @return  error code (see error.hpp)
     * @remarks
     * @example
     *          network_session* session = session_manager[event_socket];
     *          if (nullptr != session)
     *          {
     *              session->release (); // decrease reference counter
     *          }
     */
    network_session* operator[](handle_t event_socket);
    /**
     * @brief   [TCP/TLS] remove from session list
     * @param[in] event_socket - (handle_t)
     * @param[out] ptr_session_object - (network_session**) receives the manager-owned reference; caller must release once
     * @return  error code (see error.hpp)
     */
    return_t ready_to_close(handle_t event_socket, network_session** ptr_session_object);

    /**
     * @brief   [UDP] handle udp data without cookie secret
     * @remarks Returns a caller-owned reference; release it after use.
     */
    return_t get_dgram_session(network_session** ptr_session_object, handle_t listen_sock, server_socket* svr_socket, socket_context_t* socket_handle);
    /**
     * @brief   [DTLS] handle dtls session
     * @remarks Returns a caller-owned reference; release it after use.
     */
    return_t get_dgram_cookie_session(network_session** ptr_session_object, handle_t listen_sock, const sockaddr_storage_t* sockaddr, server_socket* svr_socket,
                                      socket_context_t* socket_handle);
    /**
     * @brief   [DTLS] find DTLS session
     * @remarks
     *          network_session* session_object = nullptr;
     *          ret = session_manager.find(&sa, &session_object); // refcount++
     *          if (errorcode_t::success == ret) {
     *              // do something
     *              session_object->release(); // refcount--
     *          } else {
     *              // do something
     *          }
     */
    // return_t dgram_find(const sockaddr_storage_t* sockaddr, network_session** ptr_session_object);

    /** @brief Find or create the QUIC session associated with the listening socket context. */
    return_t get_quic_session(network_session** ptr_session_object, handle_t listen_sock, server_socket* svr_socket, socket_context_t* socket_handle);

    /**
     * @brief Manager-owned references transferred out during server shutdown.
     * @details sessions contains stream Sessions or the shared UDP listener Session;
     *          datagram_sessions contains peer-keyed DTLS Sessions. The caller owns
     *          each transferred reference and must retire its context and release it.
     */
    struct retirement_batch_t {
        std::map<handle_t, network_session*> sessions;
        std::map<binary_t, network_session*> datagram_sessions;
    };

    /** Mark every registered Session as retiring and transfer all manager references. */
    void take_all_for_retirement(retirement_batch_t& batch);

   protected:
    void shutdown();

   private:
    typedef std::map<handle_t, network_session*> network_session_map_t;
    typedef std::map<binary_t, network_session*> dgram_session_map_t;
    typedef std::map<binary_t, network_session*> quic_session_map_t;

    critical_section _session_lock;
    network_session_map_t _session_map;
    dgram_session_map_t _dgram_session_map;
    server_conf* _server_conf;
};

typedef struct netsocket_t net_session_socket_t;
typedef struct netsession_t net_session_t;
typedef network_session_data net_session_data;
typedef network_session net_session;
typedef network_session_manager net_session_manager;

}  // namespace net
}  // namespace hotplace

#endif
