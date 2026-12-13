/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_supported_groups.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS supported_groups extension codec for NamedGroup offers and
 *         protection-context capability tracking.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONSUPPORTEDGROUPS__
#define __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONSUPPORTEDGROUPS__

#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>

namespace hotplace {
namespace net {

/**
 * @brief SupportedGroups (formerly Supported Elliptic Curves) extension.
 *
 * Retains the peer's complete 16-bit NamedGroup offer, including values not
 * supported locally, and publishes it to the protection context. Local
 * capability filtering is applied when constructing a serialized offer or
 * selecting a group for key exchange.
 * @example
 *          tls_extension_supported_groups groups(client_hello);
 *          groups.add("X25519").add("secp256r1");
 */
class HOTPLACE_NET_API tls_extension_supported_groups : public tls_extension {
   public:
    tls_extension_supported_groups(tls_handshake* handshake);
    virtual ~tls_extension_supported_groups();

    /** @brief Append a NamedGroup registry value to the offer. */
    tls_extension_supported_groups& add(tls_group_t code);
    /** @brief Append a NamedGroup by its registered name. */
    tls_extension_supported_groups& add(const std::string& name);

    /** @brief Return the number of groups retained in the extension. */
    size_t numberof_groups() const;
    /** @brief Clear the configured NamedGroup offer. */
    void clear();

   protected:
    virtual return_t do_postprocess(tls_direction_t dir);
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    std::list<tls_group_t> _supported_groups;
};

}  // namespace net
}  // namespace hotplace

#endif
