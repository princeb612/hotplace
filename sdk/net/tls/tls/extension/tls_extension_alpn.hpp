/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_alpn.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS Application-Layer Protocol Negotiation extension codec for the
 *         ProtocolNameList exchanged during the handshake.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONALPN__
#define __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONALPN__

#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>

namespace hotplace {
namespace net {

/**
 * @brief ALPN extension carrying the protocol-name list (RFC 7301).
 *
 * Stores the encoded ProtocolNameList as a length-prefixed byte vector.
 * Parsing delegates selection to the TLS advisor; a server-side negotiated
 * value is also retained in the session's ALPN secret.
 * @example
 *          tls_extension_alpn alpn(handshake);
 *          alpn.set_protocols(encoded_protocol_name_list);
 */
class HOTPLACE_NET_API tls_extension_alpn : public tls_extension {
   public:
    tls_extension_alpn(tls_handshake* handshake);
    virtual ~tls_extension_alpn();

    /** @brief Return the encoded ProtocolNameList bytes. */
    const binary_t& get_protocols() const;
    /** @brief Set the encoded ProtocolNameList offered or selected by the endpoint. */
    void set_protocols(const binary_t& protocols);

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    binary_t _protocols;
};

}  // namespace net
}  // namespace hotplace

#endif
