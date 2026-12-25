/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   network_session.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Per-client network state joining socket metadata, wire/cleartext/protocol streams,
 *         application session data, and reference-counted lifetime management.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_SERVER_NETWORKSESSION__
#define __HOTPLACE_SDK_NET_SERVER_NETWORKSESSION__

#include <chrono>
#include <condition_variable>
#include <deque>
#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/io/system/mlfq.hpp>
#include <hotplace/sdk/io/system/multiplexer.hpp>
#include <hotplace/sdk/net/basic/types.hpp>
#include <hotplace/sdk/net/http/http2/http2_session.hpp>       // http2_session
#include <hotplace/sdk/net/server/network_protocol_group.hpp>  // network_protocol_group, network_protocol
#include <hotplace/sdk/net/server/network_stream.hpp>          // network_stream
#include <hotplace/sdk/net/server/types.hpp>
#include <map>
#include <memory>
#include <vector>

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

/** Resource limits for peer-isolated Plain UDP input queues. */
struct network_datagram_peer_options_t {
    uint16 peer_idle_timeout_seconds;
    uint16 peer_max_entries;

    network_datagram_peer_options_t() : peer_idle_timeout_seconds(300), peer_max_entries(4096) {}
};

/**
 * @brief Per-client network session.
 * @details A stream session owns the accepted socket context and its raw-wire,
 *          bidirectional cleartext Network stream, and completed-message queues. Datagram sessions are associated with a peer address; DTLS cookie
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
    friend class network_session_lifecycle_test_access;
    friend class network_session_shutdown_test_access;
#if defined _WIN32 || defined _WIN64
    friend class network_session_receive_lease_test_access;
#endif
#if defined _WIN32 || defined _WIN64
    friend class network_session_iocp_test_access;
    friend class network_server_iocp_test_access;
#endif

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
#if defined __linux__
    void set_multiplexer(io::multiplexer_context_t* handle);
#endif

    /**
     * Atomically queue and transfer the transport-owned abort marker under the Session lock.
     * send_pending reports an active IOCP Send or a reserved next Send submission.
     */
    return_t queue_abort(bool* send_pending = nullptr);
    /** Atomically enqueue trailing cleartext and the transport abort marker; send_pending has the same meaning. */
    return_t queue_abort(const char* trailing_data, size_t trailing_size, bool* send_pending = nullptr);
    /**
     * @brief Queue application bytes in stream order; success means accepted into the session/adapter Send path, not necessarily delivered on the wire.
     * @param[in] data_ptr - (const char*)
     * @param[in] size_data - (size_t)
     * @return  error code (see error.hpp)
     */
    return_t send(const char* data_ptr, size_t size_data);
    return_t send(const byte_t* data_ptr, size_t size_data);
    /** Stage opaque transport Send data in FIFO order; the next send/flush operation advances it. */
    return_t queue_send(const byte_t* data_ptr, size_t size_data);
    /** Append a transport-owned close-after-flush marker after queued Send data. */
    return_t queue_close_after_flush();
    /** Resume cleartext preparation and Session-owned Wire Send after the transport becomes writable. */
    return_t flush_send(bool* drained = nullptr);
    /** Queue adapter-generated TLS control ciphertext and start server-managed Wire progression. */
    return_t queue_control_wire(const binary_t& wire);
    /** Wait until all control Wire Send queued before this call has completed. */
    return_t wait_control_wire();
    /** True when this Session is attached to a live Network Server event/completion context. */
    bool is_server_managed();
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
    /** @brief Access the typed raw transport-byte queue. */
    network_wire_stream* getwire_stream();
    /** @brief Access the bidirectional cleartext Network stream around the TLS adapter. */
    network_stream* getnetwork_stream();
    /** @brief Legacy accessor retained for source compatibility. */
    network_stream* getcleartext_stream();
    /** @brief Legacy raw-stream accessor retained for source compatibility. */
    netstream_base* getstream();
    /** @brief Access the typed queue of completed protocol units. */
    protocol_stream* getprotocol_stream();
    /** @brief Legacy request-stream accessor retained for source compatibility. */
    netstream_base* getrequest();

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
     * @param[out] ptr_network_stream_buffer - (netstream_data**) see network_stream::consume
     */
    /** @brief Run protocol interpreters over queued bytes and return completed message data. */
    return_t consume(network_protocol_group* protocol_group, netstream_data** ptr_network_stream_buffer, network_protocol_parse_result_t* parse_result = nullptr);

    server_socket* get_server_socket();
    network_session_data* get_session_data();
    http2_session* get_http2_session();

    return_t dgram_get_sockaddr(sockaddr_storage_t* addr);

   protected:
    return_t produce_stream(t_mlfq<network_session>* q, byte_t* buf_read, size_t size_buf_read, const sockaddr_storage_t* addr = nullptr);
    /** Enqueue bytes already received by Network Server into the wire-stage input queue. */
    return_t receive_wire_stream(byte_t* buffer, size_t size);
    /** Transfer queued wire bytes through the selected adapter into cleartext Network input. */
    return_t transfer_wire_to_network_stream(netstream_data* wire_data, bool* data_ready);
    return_t produce_dgram(t_mlfq<network_session>* q, byte_t* buf_read, size_t size_buf_read, const sockaddr_storage_t* addr = nullptr);

   private:
    /** Peer-isolated parser and completed-message queues for shared Plain UDP listeners. */
    struct datagram_peer_state_t {
        datagram_peer_state_t() : last_activity(std::chrono::steady_clock::now()) {}
        ~datagram_peer_state_t() {
            for (netstream_data* datagram : pending_datagrams) {
                datagram->release();
            }
        }
        binary_t key;
        critical_section processing_lock;
        std::deque<netstream_data*> pending_datagrams;
        bool processing{false};
        network_stream stream;
        protocol_stream protocol_send;
        std::chrono::steady_clock::time_point last_activity;
    };
    typedef std::map<binary_t, std::shared_ptr<datagram_peer_state_t>> datagram_peer_state_map_t;

    netsession_t _session;
    network_wire_stream _wire_stream;  // inbound and outbound raw wire bytes
    network_stream _network_stream;    // inbound cleartext and ordered outbound cleartext around the adapter
    protocol_stream _protocol_stream;  // complete logical Protocol units
    network_session_data _session_data;

    network_datagram_peer_options_t _datagram_peer_options;
    critical_section _dgram_peer_lock;
    datagram_peer_state_map_t _dgram_peer_states;
    http2_session* _http2_session;

    t_shared_reference<network_session> _shared;
    critical_section _lock;
    critical_section _stream_consume_lock;     // serialize same-Session TCP parse and callback dispatch across Consumer threads
    critical_section _callback_dispatch_lock;  // keep application and disconnect callbacks ordered before Adapter retirement
    critical_section _wire_transfer_lock;      // serialize detached Wire batches while adapter I/O runs outside the Session lock
    critical_section _dgram_routing_lock;      // serialize Network Read batch detachment and peer-FIFO admission, never parser execution
    critical_section _dgram_handshake_lock;    // serialize DTLS peer handshake and retirement
    bool _dgram_handshake_failed{false};
    return_t _dgram_handshake_error{errorcode_t::success};
    bool _retiring;
    bool _operation_admission_closed;                  // protected by _lock; closes new work before final Session retirement
    bool _socket_context_retirement_requested{false};  // protected by _lock; set after callback-ordered retirement reaches the context boundary
    bool _send_close_requested{false};                 // protected by _lock
    bool _send_abort_requested{false};                 // protected by _lock
    bool _server_managed{false};                       // remains true after retirement to prevent adapter fallback writes
#if defined _WIN32 || defined _WIN64
    void* _server_context;                                     // non-owning; valid while this Session is admitted by its server
    io::multiplexer_operation_lease _receive_operation_lease;  // held from WSARecv submission through completion dispatch
    io::multiplexer_operation_lease _send_operation_lease;     // held from Adapter preparation through Send completion
    bool _send_kick_pending;                                   // protected by _lock; one thread owns the next IOCP Send submission
    bool _send_kick_again;                                     // a producer appended a Send item while the reserved Send was preparing
    uint64 _send_reservation_generation{0};                    // identifies the unique producer reservation across lock-free preparation
#endif
#if defined __linux__
    io::multiplexer_context_t* _mplexer_handle;
    void* _server_context;                 // non-owning; protected by a Session operation pin until Server close drains it
    critical_section _send_transfer_lock;  // serialize Adapter preparation and Wire flush outside _lock
#endif
    uint32 _io_pending_count;
    std::condition_variable_any _io_pending_wait;
    uint64 _wire_send_generation{0};  // protected by _lock
    critical_section _wire_send_wait_lock;
    std::condition_variable_any _wire_send_wait;
    uint64 _wire_send_completed{0};                   // protected by _wire_send_wait_lock
    return_t _wire_send_error{errorcode_t::success};  // protected by _wire_send_wait_lock

    void notify_wire_send_drained(uint64 generation);
    void notify_wire_send_failed(return_t error);
#if defined __linux__
    return_t flush_wire_send_unlocked(bool* drained, uint64* completed_generation);
    /** Wait until every synchronous Session operation pin has released its backend Lease. */
    void wait_for_io_operations();
#endif

    /** Find/create peer-isolated state, safely retiring expired idle entries under the configured capacity. */
    return_t get_datagram_peer_state(const sockaddr_storage_t* addr, std::shared_ptr<datagram_peer_state_t>* state);
    /** Unregister only the exact peer state that failed; a replacement with the same key is never removed. */
    bool unregister_datagram_peer(const std::shared_ptr<datagram_peer_state_t>& peer);
    /** Admit a detached Plain UDP batch to peer FIFOs in Network Read Queue order. */
    return_t enqueue_datagrams(network_protocol_group* protocol_group, netstream_data* datagrams, std::vector<std::shared_ptr<datagram_peer_state_t>>* drain_peers);
    /** Drain admitted peer FIFOs without holding the global routing lock. */
    return_t drain_datagram_peers(network_protocol_group* protocol_group, const std::vector<std::shared_ptr<datagram_peer_state_t>>& drain_peers,
                                  netstream_data** completed);
#if defined _WIN32 || defined _WIN64
    /** Prepare the next IOCP Wire lease; caller holds lifetime pins but no Session/server locks. */
    return_t begin_async_send(socket_context_t* socket_handle, const char** data, size_t* size, bool* close_session);
#endif
    /** Settle the active IOCP wire lease and clear Session-owned Send metadata; caller holds _lock. */
    return_t complete_async_send(size_t transferred, bool succeeded, bool* drained, bool* discarded = nullptr);
    return_t send_internal(const char* data_ptr, size_t size_data, bool transport_send_kick);
    return_t kick_send();
    /** Stage already-serialized application bytes in the transport-owned Network Stream Send queue. */
    return_t enqueue_transport_send_locked(const byte_t* data, size_t size);
    return_t flush_send_locked(bool* drained = nullptr, bool settle_disposition = false);
#if defined __linux__
    /** Pin Session/socket context, then prepare and flush outbound data without holding _lock. */
    return_t flush_send_unlocked(bool* drained, bool settle_disposition);
#endif

    /** Close admission for new transport operations without starting Session retirement. */
    void close_operation_admission();
    /** Close admission and enter final Session retirement after backend quiescence. */
    bool begin_retirement(bool close_native_socket = true);

    /** Return the current descriptor under the same lock used by retirement/close. */
    handle_t get_event_socket();
    /** Retire the transport context when no overlapped operation can still reference it. */
    void retire_socket_context(bool close_native_socket = true);
    /** Complete one overlapped Receive or Send, retire its context if needed, and release its operation reference. */
    void complete_io_operation();
};

typedef struct netsocket_t net_session_socket_t;
typedef struct netsession_t net_session_t;
typedef network_session_data net_session_data;
typedef network_session net_session;

}  // namespace net
}  // namespace hotplace

#endif