/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_early_data.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS 1.3 early_data extension codec for ClientHello offers,
 *         EncryptedExtensions acceptance, and NewSessionTicket limits.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONEARLYDATA__
#define __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONEARLYDATA__

#include <hotplace/sdk/base/nostd/binary.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>

namespace hotplace {
namespace net {

/**
 * @brief TLS 1.3 early_data indication for 0-RTT and ticket parameters.
 *
 * The body is empty in ClientHello and EncryptedExtensions; in NewSessionTicket
 * it carries the ticket's uint32 max_early_data_size. Processing validates
 * the handshake-message/direction context and coordinates the offer or
 * acceptance with the session's early-data state. The ticket limit is meaningful only
 * when this extension is carried by NewSessionTicket.
 * @example
 *          tls_extension_early_data early_data(handshake);
 *          early_data.set_max_early_data_size(16384);  // NewSessionTicket context
 */
class HOTPLACE_NET_API tls_extension_early_data : public tls_extension {
   public:
    tls_extension_early_data(tls_handshake* handshake);
    virtual ~tls_extension_early_data();

    /** @brief Return the NewSessionTicket max_early_data_size value. */
    uint32 get_max_early_data_size() const;
    /** @brief Set the NewSessionTicket max_early_data_size value. */
    void set_max_early_data_size(uint32 value);

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    uint32 _max_early_data_size = 0;
};

}  // namespace net
}  // namespace hotplace

#endif
