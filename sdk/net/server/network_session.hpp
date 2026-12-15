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

#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/base/system/semaphore.hpp>
#include <hotplace/sdk/io/system/mlfq.hpp>
#include <hotplace/sdk/net/basic/types.hpp>
#include <hotplace/sdk/net/http/http2/http2_session.hpp>  // http2_session
#include <hotplace/sdk/net/server/network_stream.hpp>     // network_stream

namespace hotplace {
namespace net {

/**
 * @brief Tracks outstanding overlapped I/O submissions for one network-server context.
 */
class network_io_tracker {
   public:
    network_io_tracker() : _pending(0) {}

    void begin() {
        critical_section_guard guard(_lock);
        ++_pending;
    }

    void end() {
        bool signal = false;
        {
            critical_section_guard guard(_lock);
            if (0 < _pending) {
                --_pending;
                signal = (0 == _pending);
            }
        }
        if (signal) {
            _signal.signal();
        }
    }

    size_t pending() {
        critical_section_guard guard(_lock);
        return _pending;
    }

    void wait() {
        while (0 != pending()) {
            _signal.wait(10);
        }
    }

   private:
    critical_section _lock;
    semaphore _signal;
    size_t _pending;
};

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
     * @return  error code (see error.hpp); `send_failure` when the socket accepted fewer bytes than requested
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

    /** @brief Return the stable logical identity, independent of the current socket handle. */
    session_id_t get_session_id() const;
#if defined _WIN32 || defined _WIN64
    /** @brief Recover the pinned Session from its embedded overlapped receive context. */
    static network_session* from_overlapped(OVERLAPPED* overlapped);
#endif

   protected:
    return_t produce_stream(t_mlfq<network_session>* q, byte_t* buf_read, size_t size_buf_read, const sockaddr_storage_t* addr = nullptr);
    return_t produce_dgram(t_mlfq<network_session>* q, byte_t* buf_read, size_t size_buf_read, const sockaddr_storage_t* addr = nullptr);

   private:
    const session_id_t _session_id;
    netsession_t _session;
    network_stream _stream;
    network_stream _request;
    network_session_data _session_data;

    http2_session* _http2_session;

    t_shared_reference<network_session> _shared;
    critical_section _lock;
    bool _retired;
    network_io_tracker* _io_tracker;

    void set_io_tracker(network_io_tracker* tracker);
    void complete_io();
    void retire();
    void close_socket_handle();
    bool is_retired();
};

/**
 * @brief Manager for stream, UDP, DTLS-cookie, and QUIC network sessions.
 * @details Maintains a Session-ID lookup map for active sessions and a peer-address map for DTLS cookie sessions.
 *          Methods returning a network_session** provide a referenced object that the
 *          caller must release.
 */
class HOTPLACE_NET_API network_session_manager {
    friend class network_server;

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
     * @param[out] ptr_session_object - (network_session**) use release to free
     * @return  error code (see error.hpp)
     */
    return_t connected(handle_t event_socket, sockaddr_storage_t* sockaddr, server_socket* svr_socket, socket_context_t* socket_handle,
                       network_session** ptr_session_object);
    /**
     * @brief   [TCP/TLS] find a network session
     * @param[in] session_id - (session_id_t)
     * @param[out] ptr_session_object - (network_session**) referenced, call release
     * @return  error code (see error.hpp)
     * @example
     *          network_session* session = session_manager.find (session_id);
     *          if (nullptr != session)
     *          {
     *              session->release (); // decrease reference counter
     *          }
     */
    return_t find(session_id_t session_id, network_session** ptr_session_object);
    /**
     * @brief   [TCP/TLS] operator[session_id]
     * @return  error code (see error.hpp)
     * @remarks
     * @example
     *          network_session* session = session_manager[session_id];
     *          if (nullptr != session)
     *          {
     *              session->release (); // decrease reference counter
     *          }
     */
    network_session* operator[](session_id_t session_id);
    /**
     * @brief   [TCP/TLS] remove from session list
     * @param[in] session_id - (session_id_t)
     * @param[out] ptr_session_object - (network_session**)
     * @return  error code (see error.hpp)
     */
    return_t ready_to_close(session_id_t session_id, network_session** ptr_session_object);

    /**
     * @brief   [UDP] handle udp data without cookie secret
     */
    return_t get_dgram_session(network_session** ptr_session_object, handle_t listen_sock, server_socket* svr_socket, socket_context_t* socket_handle);
    /**
     * @brief   [DTLS] handle dtls session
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

   protected:
    void shutdown();

   private:
    typedef std::map<session_id_t, network_session*> network_session_map_t;
    typedef std::map<binary_t, network_session*> dgram_session_map_t;
    typedef std::map<binary_t, network_session*> quic_session_map_t;

    critical_section _session_lock;
    network_session_map_t _session_map;
    dgram_session_map_t _dgram_session_map;
    server_conf* _server_conf;
    session_id_t _dgram_session_id;
};

typedef struct netsocket_t net_session_socket_t;
typedef struct netsession_t net_session_t;
typedef network_session_data net_session_data;
typedef network_session net_session;
typedef network_session_manager net_session_manager;

}  // namespace net
}  // namespace hotplace

#endif
