/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_unknown.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Fallback TLS extension codec for registered extension types that do not
 *         have a dedicated body parser or serializer.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONUNKNOWN__
#define __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONUNKNOWN__

#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Fallback representation for extensions without a dedicated codec.
 *
 * Retains the extension type through the base class and consumes its bounded
 * body without interpreting or preserving its contents. The Extended Master
 * Secret extension receives additional context and empty-body validation. This fallback
 * is not an opaque extension passthrough: unknown body bytes are not retained for rewrite.
 */
class HOTPLACE_NET_API tls_extension_unknown : public tls_extension {
   public:
    tls_extension_unknown(tls_extension_type_t type, tls_handshake* handshake);
    virtual ~tls_extension_unknown();

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   protected:
};

}  // namespace net
}  // namespace hotplace

#endif
