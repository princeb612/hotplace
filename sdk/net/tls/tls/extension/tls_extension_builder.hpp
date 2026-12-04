/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_builder.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONBUILDER__
#define __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONBUILDER__

#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Constructs the extension implementation for a wire extension type.
 *
 * The handshake and direction provide the context needed to choose client-
 * versus server-specific implementations for extensions such as key_share,
 * pre_shared_key, and supported_versions. Types without a dedicated codec
 * are represented by tls_extension_unknown.
 */
class HOTPLACE_NET_API tls_extension_builder {
   public:
    tls_extension_builder();
    tls_extension_builder& set(tls_handshake* hs);
    tls_extension_builder& set(tls_extension_type_t type);
    tls_extension_builder& set(tls_direction_t dir);
    tls_extension* build();

    tls_handshake* get_handshake() const;
    tls_extension_type_t get_type() const;
    tls_direction_t get_direction() const;

   private:
    tls_handshake* _hs;
    tls_extension_type_t _type;
    tls_direction_t _dir;
};

}  // namespace net
}  // namespace hotplace

#endif
