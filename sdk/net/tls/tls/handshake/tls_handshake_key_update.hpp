/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_key_update.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS 1.3 KeyUpdate post-handshake message codec for updating one
 *         direction's application traffic keys.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKEKEYUPDATE__
#define __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKEKEYUPDATE__

#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>

namespace hotplace {
namespace net {

/**
 * @brief TLS 1.3 post-handshake traffic-key update message.
 *
 * The one-byte request_update field indicates whether the sender requests a
 * reciprocal update. Processing coordinates the message with the sending
 * direction's Finished state and key-generation limits; this implementation
 * deliberately does not apply this TLS-stream transition to DTLS or QUIC.
 * @example
 *          tls_record_application_data record(session);  // TLS 1.3 protected post-handshake content
 *          binary_t packet;
 *          auto update = new tls_handshake_key_update(session);
 *          update->set_request_update(1);  // request reciprocal update
 *          record.get_handshakes().add(update);
 *          record.write(from_client, packet);
 */
class HOTPLACE_NET_API tls_handshake_key_update : public tls_handshake {
   public:
    explicit tls_handshake_key_update(tls_session* session);
    virtual ~tls_handshake_key_update();

    /** @brief Return the request_update value carried by the message. */
    uint8 get_request_update() const;
    /** @brief Set whether the peer is requested to update its sending keys. */
    void set_request_update(uint8 request_update);

   protected:
    virtual return_t do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size);
    virtual return_t do_preprocess(tls_direction_t dir, tls_io_operation_t opdir);
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    uint8 _request_update;
};

}  // namespace net
}  // namespace hotplace

#endif
