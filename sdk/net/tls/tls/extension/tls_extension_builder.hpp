/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_builder.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Factory for selecting and constructing the concrete TLS extension codec
 *         appropriate to a handshake type, extension type, and wire direction.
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
 * @example
 *          tls_extension_builder builder;
 *          tls_extension* extension = builder.set(handshake)
 *                                           .set(tls_extension_type_t::supported_versions)
 *                                           .set(from_client)
 *                                           .build();
 */
class HOTPLACE_NET_API tls_extension_builder {
   public:
    tls_extension_builder();
    /** @brief Set the parent handshake that owns the extension context. */
    tls_extension_builder& set(tls_handshake* hs);
    /** @brief Select the extension type to construct. */
    tls_extension_builder& set(tls_extension_type_t type);
    /** @brief Select the sender direction used to choose a role-specific codec. */
    tls_extension_builder& set(tls_direction_t dir);
    /** @brief Construct the selected extension implementation. */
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
