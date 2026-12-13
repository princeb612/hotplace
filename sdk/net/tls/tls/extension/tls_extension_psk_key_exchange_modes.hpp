/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_psk_key_exchange_modes.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS 1.3 ClientHello psk_key_exchange_modes extension codec for the
 *         psk_ke and psk_dhe_ke negotiation options.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONPSKKEYEXCHANGEMODES__
#define __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONPSKKEYEXCHANGEMODES__

#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>

namespace hotplace {
namespace net {

/**
 * @brief ClientHello vector of supported PSK key-exchange modes.
 *
 * Stores the offered PskKeyExchangeMode values and serializes the non-empty
 * one-byte-length-prefixed vector. get_modes() returns a bit mask for the
 * low-numbered mode values, allowing negotiation to test psk_ke and
 * psk_dhe_ke offers.
 * @example
 *          tls_extension_psk_key_exchange_modes modes(handshake);
 *          modes.add(0).add(1);  // psk_ke and psk_dhe_ke
 */
class HOTPLACE_NET_API tls_extension_psk_key_exchange_modes : public tls_extension {
   public:
    tls_extension_psk_key_exchange_modes(tls_handshake* handshake);
    virtual ~tls_extension_psk_key_exchange_modes();

    tls_extension_psk_key_exchange_modes& add(uint8 code);
    tls_extension_psk_key_exchange_modes& add(const std::string& name);
    /** @brief Return the bit mask of the advertised PSK key-exchange modes. */
    uint8 get_modes() const;

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    std::list<uint8> _modes;
};

}  // namespace net
}  // namespace hotplace

#endif
