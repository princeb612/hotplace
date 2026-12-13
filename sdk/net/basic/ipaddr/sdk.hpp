/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   sdk.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Stateless DTLS cookie helper declarations for binding a cookie to a peer
 *         socket address.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_UTIL_SDK__
#define __HOTPLACE_SDK_NET_BASIC_UTIL_SDK__

#include <hotplace/sdk/net/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Generate a DTLS cookie bound to a peer socket address.
 * @details The cookie construction uses an application-instance secret/nonce and the
 *          peer address as the authenticated input. The caller supplies the address
 *          bytes and is responsible for validating the cookie during the handshake.
 * @remarks HMAC-based cookie construction prevents an unauthenticated peer from
 *          allocating full DTLS session state before address validation.
 */
HOTPLACE_NET_API return_t generate_cookie_sockaddr(binary_t& cookie, const sockaddr* addr, socklen_t addrlen);

}  // namespace net
}  // namespace hotplace

#endif
