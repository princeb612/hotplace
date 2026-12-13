/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   openssl_dtls_server_socket.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   UDP server socket implementation that creates per-peer DTLS contexts,
 *         performs datagram handshakes, and protects datagram application I/O.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_OPENSSL_OPENSSLDTLSSERVERSOCKET__
#define __HOTPLACE_SDK_NET_BASIC_OPENSSL_OPENSSLDTLSSERVERSOCKET__

#include <hotplace/sdk/net/basic/naive/naive_udp_server_socket.hpp>  // naive_udp_server_socket
#include <hotplace/sdk/net/basic/openssl/openssl_tls.hpp>
#include <hotplace/sdk/net/basic/openssl/openssl_tls_context.hpp>

namespace hotplace {
namespace net {

/**
 * @brief OpenSSL-backed DTLS server socket.
 * @details Extends the UDP server socket with per-peer DTLS sessions. The listening
 *          datagram socket is shared, while each peer handshake uses its own context.
 */
class HOTPLACE_NET_API openssl_dtls_server_socket : public naive_udp_server_socket {
   public:
    openssl_dtls_server_socket(openssl_tls* tls);
    virtual ~openssl_dtls_server_socket();

    /**
     * @brief   Create a DTLS session context associated with the listening socket.
     * @param[out] handle - (socket_context_t**)
     * @param[in] listen_sock - (socket_t)
     */
    virtual return_t dtls_open(socket_context_t** handle, socket_t listen_sock);
    /**
     * @brief   Perform the DTLS handshake for the specified peer address.
     * @param[in] handle - (socket_context_t*) DTLS session context.
     * @param[in] addr - (sockaddr*) Peer address used for the DTLS handshake.
     * @param[in] addrlen - (socklen_t)
     */
    virtual return_t dtls_handshake(socket_context_t* handle, sockaddr* addr, socklen_t addrlen);
    /**
     * @brief   Receive and process a DTLS datagram from a peer.
     * @param[in] handle - (socket_context_t*)
     * @param[in] mode - (int)
     * @param[out] ptr_data - (char*)
     * @param[in] size_data - (size_t)
     * @param[out] cbread - (size_t*)
     * @param[out] addr - (struct sockaddr*) receives the datagram peer address
     * @param[in,out] addrlen - (socklen_t*)
     */
    virtual return_t recvfrom(socket_context_t* handle, int mode, char* ptr_data, size_t size_data, size_t* cbread, struct sockaddr* addr, socklen_t* addrlen);
    /**
     * @brief   Protect and send an application datagram to the peer.
     * @param[in] handle - (socket_context_t*)
     * @param[in] ptr_data - (const char*)
     * @param[in] size_data - (size_t)
     * @param[out] cbsent - (size_t*)
     * @param[in] addr - (const struct sockaddr*)
     * @param[in] addrlen - (socklen_t)
     */
    virtual return_t sendto(socket_context_t* handle, const char* ptr_data, size_t size_data, size_t* cbsent, const struct sockaddr* addr, socklen_t addrlen);

    /**
     * @override
     * @return True; this server socket supports DTLS.
     */
    virtual bool support_tls() const;

    /** @brief Access the OpenSSL TLS/DTLS engine associated with this socket. */
    openssl_tls* get_openssl_tls();

    virtual int addref();
    virtual int release();

    virtual uint32 get_scheme() const;

   protected:
   private:
    openssl_tls* _tls;
};

}  // namespace net
}  // namespace hotplace

#endif
