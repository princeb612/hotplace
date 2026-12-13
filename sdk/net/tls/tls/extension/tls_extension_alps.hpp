/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_alps.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Read-only codec for the Application-Layer Protocol Settings extension
 *         associated with an ALPN protocol.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONALPS__
#define __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONALPS__

#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Application-Layer Protocol Settings extension (ALPS).
 *
 * Parses and exposes the length-prefixed application settings bytes associated
 * with ALPN. The current implementation is read-only: do_write_body() returns
 * not_supported, so this class does not serialize an ALPS offer or response.
 */
class HOTPLACE_NET_API tls_extension_alps : public tls_extension {
   public:
    tls_extension_alps(tls_handshake* handshake);
    virtual ~tls_extension_alps();

    /** @brief Return the application-settings bytes decoded from the extension. */
    const binary_t& get_alpn() const;

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    uint16 _alps_len;
    binary_t _alpn;
};

}  // namespace net
}  // namespace hotplace

#endif
