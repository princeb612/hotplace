/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_renegotiation_info.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS secure-renegotiation binding extension codec for the Finished
 *         verify_data values defined by RFC 5746.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONRENEGOTIATIONINFO__
#define __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONRENEGOTIATIONINFO__

#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>

namespace hotplace {
namespace net {

/**
 * @brief RFC 5746 secure-renegotiation binding extension.
 *
 * Encodes or verifies the concatenated Finished verify_data values appropriate
 * to the client or server side of renegotiation. Outside renegotiation, the
 * initial-handshake form must be empty; inconsistent bindings raise a fatal
 * illegal_parameter alert. The extension is relevant to TLS 1.2 renegotiation and
 * the initial secure-renegotiation indication; it is not a TLS 1.3 negotiation feature.
 */
class HOTPLACE_NET_API tls_extension_renegotiation_info : public tls_extension {
   public:
    tls_extension_renegotiation_info(tls_handshake* handshake);
    virtual ~tls_extension_renegotiation_info();

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);
};

}  // namespace net
}  // namespace hotplace

#endif
