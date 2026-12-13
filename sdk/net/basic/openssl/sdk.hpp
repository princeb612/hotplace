/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   sdk.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   OpenSSL-specific helpers for extracting DTLS peer addresses and creating
 *         address-bound datagram cookies.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_OPENSSL_SDK__
#define __HOTPLACE_SDK_NET_BASIC_OPENSSL_SDK__

#include <hotplace/sdk/net/types.hpp>

namespace hotplace {
namespace net {

/** @brief Generate a DTLS cookie using the peer address associated with an OpenSSL SSL object. */
HOTPLACE_NET_API return_t dtls_cookie_dgram_peer_sockaddr(binary_t& cookie, SSL* ssl);

/**
 * @brief Convert an OpenSSL BIO_ADDR into the caller-provided sockaddr buffer.
 */
HOTPLACE_NET_API return_t BIO_ADDR_to_sockaddr(BIO_ADDR* bio_addr, struct sockaddr* sockaddr, socklen_t addrlen);
/**
 * @brief Read the datagram peer address from an OpenSSL SSL/BIO object.
 * @remarks BIO_dgram_get_peer(ssl)
 */
HOTPLACE_NET_API return_t SSL_dgram_peer_sockaddr(SSL* ssl, struct sockaddr* sockaddr, socklen_t addrlen);

}  // namespace net
}  // namespace hotplace

#endif
