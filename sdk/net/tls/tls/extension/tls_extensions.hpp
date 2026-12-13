/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extensions.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Ordered collection and wire codec for the TLS extensions attached to one
 *         handshake message.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONS__
#define __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONS__

#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>
#include <hotplace/sdk/net/tls/tls_container.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Ordered, distinct-type collection and codec for handshake extensions.
 *
 * Reads an extension block through tls_extension_builder, rejects duplicate
 * types, and applies block-level ordering and context rules such as the
 * ClientHello PSK-last requirement. Writing also filters ineligible PSK and
 * early_data extensions while coordinating their provisional session state.
 * The collection owns its entries through the TLS container.
 * @example
 *          handshake->get_extensions().add(tls_extension_type_t::supported_groups, dir, handshake,
 *              [](tls_extension* extension) -> return_t {
 *                  static_cast<tls_extension_supported_groups*>(extension)->add("X25519");
 *                  return errorcode_t::success;
 *              });
 */
class HOTPLACE_NET_API tls_extensions {
   public:
    tls_extensions();

    /** @brief Parse the extension block from a handshake message and advance pos. */
    return_t read(tls_handshake* handshake, tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    /** @brief Parse an extension block from a complete binary buffer. */
    return_t read(tls_handshake* handshake, tls_direction_t dir, const binary_t& bin);
    /** @brief Serialize eligible extensions in protocol-required order. */
    return_t write(tls_direction_t dir, binary_t& bin);

    /**
     * @brief Add an extension instance or build one from its registered type.
     * @example
     *  case 1
     *          auto extension = new tls_extension_unknown(tls_extension_type_t::encrypt_then_mac, handshake);
     *          handshake->get_extensions().add(extension);
     *  case 2
     *          handshake->get_extensions().add(tls_extension_type_t::encrypt_then_mac, dir, handshake, nullptr);
     *  case 3
     *          handshake->get_extensions().add(tls_extension_type_t::ec_point_formats, dir, handshake, [](tls_extension* extension) -> return_t {
     *              (*(tls_extension_ec_point_formats*)extension).add("uncompressed");
     *              return errorcode_t::success;
     *          });
     */
    return_t add(tls_extension* extension, bool upref = false);
    tls_extensions& add(tls_extension_type_t type, tls_direction_t dir, tls_handshake* handshake, std::function<return_t(tls_extension*)> func = nullptr,
                        bool upref = false);
    tls_extensions& operator<<(tls_extension* extension);
    tls_extensions& operator<<(tls_extensions* extensions);
    return_t for_each(std::function<return_t(tls_extension*)> func);
    /** @brief Find an extension by type; optionally acquire an additional reference. */
    tls_extension* get(tls_extension_type_t type, bool upref = false);
    /** @brief Return an extension by insertion order; optionally acquire a reference. */
    tls_extension* getat(size_t index, bool upref = false);
    tls_extension* operator[](size_t index);
    bool find(tls_extension_type_t type, std::vector<size_t>& indexes, size_t& size);
    bool empty() const;
    size_t size() const;
    void clear();
    return_t get_returncode() const;

   protected:
   private:
    t_tls_distinct_container<tls_extension*, tls_extension_type_t> _extensions;
};

}  // namespace net
}  // namespace hotplace

#endif
