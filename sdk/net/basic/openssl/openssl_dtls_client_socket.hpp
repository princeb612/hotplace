/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   openssl_dtls_client_socket.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   UDP client socket implementation that establishes a DTLS session and
 *         exchanges protected datagrams with a configured peer.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_OPENSSL_OPENSSLDTLSCLIENTSOCKET__
#define __HOTPLACE_SDK_NET_BASIC_OPENSSL_OPENSSLDTLSCLIENTSOCKET__

#include <hotplace/sdk/net/basic/naive/naive_udp_client_socket.hpp>  // naive_udp_client_socket
#include <hotplace/sdk/net/basic/openssl/openssl_tls.hpp>
#include <hotplace/sdk/net/basic/openssl/openssl_tls_context.hpp>

namespace hotplace {
namespace net {

/**
 * @brief OpenSSL-backed DTLS client socket.
 * @details Uses the supplied openssl_tls engine with a UDP transport. open() prepares
 *          the peer address and DTLS context; sendto()/recvfrom() exchange application
 *          datagrams through the secure session.
 */
class HOTPLACE_NET_API openssl_dtls_client_socket : public client_socket {
   public:
    openssl_dtls_client_socket(openssl_tls* tls);
    virtual ~openssl_dtls_client_socket();

    /** @brief Resolve the peer address and initialize the DTLS client context. */
    virtual return_t open(sockaddr_storage_t* sa, const char* address, uint16 port);
    virtual return_t close();

    /** @brief Receive and decrypt one datagram from the peer. */
    virtual return_t recvfrom(char* ptr_data, size_t size_data, size_t* cbread, struct sockaddr* addr, socklen_t* addrlen);
    /** @brief Protect and send one datagram to the specified peer. */
    virtual return_t sendto(const char* ptr_data, size_t size_data, size_t* cbsent, const struct sockaddr* addr, socklen_t addrlen);

    virtual bool support_tls() const;
    virtual int socket_type() const;
    virtual socket_t get_socket() const;

    virtual uint32 get_scheme() const;

   protected:
    openssl_tls* _tls;
    socket_context_t* _handle;
};

}  // namespace net
}  // namespace hotplace

#endif
