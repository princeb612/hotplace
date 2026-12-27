/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   types.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Shared socket flags, transport/backend scheme values, and network-session
 *         structures used by the basic socket and server layers.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_TYPES__
#define __HOTPLACE_SDK_NET_BASIC_TYPES__

#include <atomic>
#include <hotplace/sdk/net/types.hpp>
#include <memory>

namespace hotplace {
namespace net {

/** Flags describing ownership and I/O mode for a socket_context_t. */
enum socket_context_flag_t {
    closesocket_ondestroy = (1 << 0),
    tls_nbio = (1 << 1),
    closesocket_if_tcp = (1 << 2),
    tls_using_openssl = (1 << 3),
};

/** Select stages and modes in the TLS socket I/O pipeline. */
enum tls_io_flag_t {
    read_ssl_read = (1 << 0),                                        // 0000 0001
    read_bio_write = (1 << 1),                                       // 0000 0010
    read_socket_recv = (1 << 2),                                     // 0000 0100
    send_ssl_write = (1 << 3),                                       // 0000 1000
    send_bio_read = (1 << 4),                                        // 0001 0000
    send_socket_send = (1 << 5),                                     // 0010 0000
    read_iocp = (read_bio_write),                                    // 0000 0010
    read_epoll = (read_bio_write | read_socket_recv),                // 0000 0110
    send_all = (send_ssl_write | send_bio_read | send_socket_send),  // 0011 1000
    peek_msg = (1 << 6),                                             // 0100 0000
};

/**
 * @brief Bit flags identifying a socket's transport, backend, role, and protocol version.
 * @details Combine one transport flag with an optional backend, role, and version flag.
 *          The mask constants extract each field; socket_scheme_openssl is zero because
 *          OpenSSL is the default backend value.
 * @example
 *          uint32 scheme = socket_scheme_tls | socket_scheme_trial | socket_scheme_server;
 *          uint32 transport = scheme & socket_scheme_mask;
 *          uint32 backend = scheme & socket_scheme_mask_powered_by;
 * @sa  server_socket_builder, server_socket_adapter
 */
enum socket_scheme_t : uint32 {
    // 0x0000FFFF
    socket_scheme_tcp = 0x00000001,
    socket_scheme_udp = 0x00000002,
    socket_scheme_tls = 0x00008000,
    socket_scheme_dtls = 0x00008001,
    socket_scheme_quic = 0x00008002,
    socket_scheme_quic2 = 0x00008004,
    // 0x000F0000
    socket_scheme_openssl = 0x00000000,
    socket_scheme_trial = 0x00010000,
    // 0x00F00000
    socket_scheme_client = 0x00100000,
    socket_scheme_server = 0x00200000,
    // 0xFF000000
    // socket_scheme_tls, socket_scheme_dtls
    socket_scheme_tls1_2 = 0x01000000,
    socket_scheme_tls1_3 = 0x02000000,
    socket_scheme_tls1 = socket_scheme_tls1_2 | socket_scheme_tls1_3,
    // mask
    socket_scheme_mask = 0x0000ffff,
    socket_scheme_mask_secure = 0x00008000,
    socket_scheme_mask_powered_by = 0x000f0000,
    socket_scheme_mask_dir = 0x00f00000,
    socket_scheme_mask_tune = 0xff000000,
};

class tls_session;
class network_session;
class network_wire_stream;
#if defined _WIN32 || defined _WIN64
/** Identifies which stable FIFO lease is currently exposed to an IOCP Send operation. */
enum socket_send_source_t {
    socket_send_source_none = 0,
    socket_send_source_plaintext,
    socket_send_source_adapter_wire,
};
#endif

struct socket_context_t {
    socket_t fd;   // socket
    uint32 flags;  // see socket_context_flag_t
    union {
        SSL* ssl;  // TLS (openssl-specific)
        tls_session* session;
    } handle;

    /** Bootstrap wire stream, transferred to the Session's wire stream on attachment. */
    std::unique_ptr<network_wire_stream> wire_stream_owner;
    /** Non-owning pointer to the active wire stream. */
    network_wire_stream* wire_stream;
    /** Non-owning Session owner, null until the accepted context is attached. */
    std::atomic<network_session*> owner_session{nullptr};
    /** Distinguishes bootstrap contexts from contexts detached during Session retirement. */
    std::atomic<bool> session_attached{false};

#if defined _WIN32 || defined _WIN64
    /*
     * Send has its own operation identity and WSABUF. Receive continues to use
     * netbuffer_t::overlapped; the two operations may coexist on one socket.
     * The Session pins this context and its wire stream until Send completion.
     */
    OVERLAPPED send_overlapped;
    WSABUF send_wsabuf;
    socket_send_source_t send_source;
    bool send_inflight;
#endif

    HOTPLACE_NET_API socket_context_t();
    HOTPLACE_NET_API socket_context_t(socket_t s, uint32 f = closesocket_ondestroy);
    HOTPLACE_NET_API ~socket_context_t();
    HOTPLACE_NET_API return_t ensure_wire_stream(network_wire_stream** stream);
    HOTPLACE_NET_API void close_fd(bool force = false);
};

#define DEFAULT_NET_BUFFER_SIZE 1500

struct HOTPLACE_NET_API netbuffer_t {
#if defined __linux__
    char* buffer;
    size_t buflen;
#elif defined _WIN32 || defined _WIN64
    /* windows overlapped */
    // assign per socket
    OVERLAPPED overlapped;
    WSABUF wsabuf;
    DWORD flags;
    int addrlen;
#endif

    std::vector<char> bin;
    size_t bufsize;

    netbuffer_t() { set_bufsize(DEFAULT_NET_BUFFER_SIZE); }
    void init() {
#if defined __linux__
        buffer = bin.data();
        buflen = bin.size();
#elif defined _WIN32 || defined _WIN64
        memset(&overlapped, 0, sizeof(OVERLAPPED));
        flags = 0;
        addrlen = sizeof(sockaddr_storage_t);
        wsabuf.len = t_narrow_cast(bin.size());
        wsabuf.buf = bin.data();
#endif
    }
    void set_bufsize(uint16 size) {
        if (size) {
            bufsize = size;
            bin.resize(bufsize);
            init();
        }
    }
};

struct netsocket_t {
    socket_context_t* event_handle;
    sockaddr_storage_t cli_addr;  // both ipv4 and ipv6

    netsocket_t() : event_handle(nullptr) { memset(&cli_addr, 0, sizeof(cli_addr)); }
    socket_t get_event_socket() { return event_handle->fd; }
    operator handle_t() { return (handle_t)get_event_socket(); }
};

class server_socket;
struct netsession_t {
    netbuffer_t buf;      // socket buffer (OVERLAPPED in windows)
    netsocket_t netsock;  // contains socket_context_t, sockaddr_storage_t

    void* mplexer_handle;
    server_socket* svr_socket;
    int priority;

    netsession_t() : mplexer_handle(nullptr), svr_socket(nullptr), priority(0) {}
    netsocket_t* socket_info() { return &netsock; }
    netbuffer_t& get_buffer() { return buf; }
};

class client_socket;
class ipaddr_acl;

class naive_tcp_client_socket;
class naive_tcp_server_socket;
class naive_udp_client_socket;
class naive_udp_server_socket;

class openssl_dtls_client_socket;
class openssl_dtls_server_socket;
class openssl_tls_client_socket;
class openssl_tls_server_socket;
class openssl_tls;
class openssl_tls_context;

class trial_tcp_client_socket;
class trial_udp_client_socket;
class trial_tls_client_socket;
class trial_dtls_client_socket;
class trial_quic_client_socket;
class trial_tls_server_socket;
class trial_dtls_server_socket;
class trial_quic_server_socket;

class trial_composer;
class tls_composer;
class quic_composer;

class server_socket_builder;

class server_socket_adapter;
class openssl_server_socket_adapter;
class trial_server_socket_adapter;

}  // namespace net
}  // namespace hotplace

#endif
