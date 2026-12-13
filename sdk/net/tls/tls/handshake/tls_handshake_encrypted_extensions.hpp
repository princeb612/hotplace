/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_encrypted_extensions.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS 1.3 EncryptedExtensions handshake-message codec for server-selected
 *         extension responses following ServerHello.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKEENCRYPTEDEXTENSIONS__
#define __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKEENCRYPTEDEXTENSIONS__

#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>

namespace hotplace {
namespace net {

/**
 * @brief TLS 1.3 EncryptedExtensions handshake message.
 *
 * Carries the server's negotiated extension responses after ServerHello.
 * Processing validates the bounded extension vector, handles the server's
 * early-data acceptance or rejection decision, updates the transcript and
 * handshake status, and retires provisional 0-RTT state on failure.
 * @example
 *          tls_record_application_data record(session);
 *          binary_t packet;
 *          auto handshake = new tls_handshake_encrypted_extensions(session);
 *
 *          auto extension = new tls_extension_alpn(handshake);
 *          binary_t protocols;
 *          binary_append(protocols, uint8(2));
 *          binary_append(protocols, "h2");
 *          binary_append(protocols, uint8(8));
 *          binary_append(protocols, "http/1.1");
 *          extension->set_protocols(protocols);
 *
 *          handshake->get_extensions().add(extension);
 *          record.get_handshakes().add(handshake);
 *          record.write(from_server, packet);  // S -> C, protected handshake traffic
 */
class HOTPLACE_NET_API tls_handshake_encrypted_extensions : public tls_handshake {
   public:
    tls_handshake_encrypted_extensions(tls_session* session);
    virtual ~tls_handshake_encrypted_extensions();

   protected:
    virtual return_t do_preprocess(tls_direction_t dir, tls_io_operation_t opdir);
    virtual return_t do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size);
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);
};

}  // namespace net
}  // namespace hotplace

#endif
