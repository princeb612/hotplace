/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_cookie.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS 1.3 Cookie extension codec for HelloRetryRequest and ClientHello2.
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONCOOKIE__
#define __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONCOOKIE__

#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>

namespace hotplace {
namespace net {

/**
 * @brief TLS 1.3 Cookie extension used by HelloRetryRequest and the second ClientHello.
 *
 * The extension body is a uint16 length followed by a non-empty opaque cookie.
 * The client retains the HRR value in connection state and automatically echoes
 * the exact bytes in ClientHello2. The server checks that the second ClientHello
 * returns the cookie it placed in the HRR. Cookie generation and any stateless
 * integrity validation remain the server application's responsibility.
 */
class HOTPLACE_NET_API tls_extension_cookie : public tls_extension {
   public:
    explicit tls_extension_cookie(tls_handshake* handshake);
    virtual ~tls_extension_cookie();

    /** Return the opaque cookie bytes without the uint16 wire length. */
    const binary_t& get_cookie() const;
    /** Set the opaque cookie bytes to serialize in an HRR or ClientHello2. */
    void set_cookie(const binary_t& cookie);

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    binary_t _cookie;
};

}  // namespace net
}  // namespace hotplace

#endif
