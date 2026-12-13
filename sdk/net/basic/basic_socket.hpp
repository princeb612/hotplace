/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   basic_socket.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Common reference-counted interface for client and server sockets.
 *         Concrete implementations may use the native socket API, OpenSSL, or Trial.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_BASICSOCKET__
#define __HOTPLACE_SDK_NET_BASIC_BASICSOCKET__

#include <hotplace/sdk/base/system/shared_instance.hpp>
#include <hotplace/sdk/net/basic/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   Common base interface for network sockets.
 * @details Defines transport/backend capabilities and the socket scheme used by
 *          adapters and builders. It does not itself implement TCP, UDP, TLS, or DTLS I/O.
 * @sa      client_socket, server_socket, server_socket_adapter, server_socket_builder
 */
class HOTPLACE_NET_API basic_socket {
   public:
    virtual ~basic_socket();

    /**
     * @brief   Report whether the concrete socket provides a TLS-protected transport.
     * @return  true for TLS/DTLS implementations; false for plain TCP/UDP sockets.
     *          naive_tcp_server_socket, naive_udp_server_socket
     *          naive_tcp_client_socket, naive_udp_client_socket
     *            return false
     *          openssl_tls_client_socket, openssl_tls_server_socket
     *          openssl_dtls_client_socket, openssl_dtls_server_socket
     *            return true
     */
    virtual bool support_tls() const; /* override */
    /**
     * @brief   Return the underlying socket type used by the transport.
     * @return  SOCK_STREAM for TCP/TLS and SOCK_DGRAM for UDP/DTLS.
     *          naive_tcp_server_socket, openssl_tls_server_socket
     *          naive_tcp_client_socket, openssl_tls_client_socket
     *            return SOCK_STREAM
     *          naive_udp_server_socket, openssl_dtls_server_socket
     *          naive_udp_client_socket, openssl_dtls_client_socket
     *            return SOCK_DGRAM
     */
    virtual int socket_type() const; /* override */

    virtual int addref();
    virtual int release();

    /**
     * @brief   Describe the transport, backend, and role of this socket.
     * @sa      socket_scheme_t
     * @remarks
     *          naive_tcp_client_socket    - socket_scheme_tcp | socket_scheme_client
     *          naive_tcp_server_socket    - socket_scheme_tcp | socket_scheme_server
     *          naive_udp_client_socket    - socket_scheme_udp | socket_scheme_client
     *          naive_udp_server_socket    - socket_scheme_udp | socket_scheme_server
     *          openssl_tls_client_socket  - socket_scheme_tls | socket_scheme_openssl | socket_scheme_client
     *          openssl_tls_server_socket  - socket_scheme_tls | socket_scheme_openssl | socket_scheme_server
     *          openssl_dtls_client_socket - socket_scheme_dtls | socket_scheme_openssl | socket_scheme_client
     *          openssl_dtls_server_socket - socket_scheme_dtls | socket_scheme_openssl | socket_scheme_server
     *          trial_tcp_client_socket    - socket_scheme_tcp | socket_scheme_trial | socket_scheme_client
     *          trial_udp_client_socket    - socket_scheme_udp | socket_scheme_trial | socket_scheme_client
     *          trial_tls_client_socket    - socket_scheme_tls | socket_scheme_trial | socket_scheme_client
     *          trial_tls_server_socket    - socket_scheme_tls | socket_scheme_trial | socket_scheme_server
     *          trial_dtls_client_socket   - socket_scheme_dtls | socket_scheme_trial | socket_scheme_client
     *          trial_dtls_server_socket   - socket_scheme_dtls | socket_scheme_trial | socket_scheme_server
     */
    virtual uint32 get_scheme() const;

   protected:
    basic_socket();

   private:
    t_shared_reference<basic_socket> _shared;
};

}  // namespace net
}  // namespace hotplace

#endif
