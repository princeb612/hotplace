/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_server_key_exchange.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS 1.2 ServerKeyExchange message codec for ephemeral key-exchange
 *         parameters and the associated server signature.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKESERVERKEYEXCHANGE__
#define __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKESERVERKEYEXCHANGE__

#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>

namespace hotplace {
namespace net {

/**
 * @brief TLS 1.2 ServerKeyExchange message.
 *
 * RFC 5246 7.4.3.  Server Key Exchange Message
 *
 * Carries the server's ephemeral key-exchange parameters and their signature
 * when required by the negotiated cipher suite. The reader validates the
 * signature scheme against the ClientHello offer, cipher-suite authentication
 * type, and peer certificate key before accepting the key-exchange value. TLS 1.3
 * uses ServerHello key_share instead of this handshake message.
 */
class HOTPLACE_NET_API tls_handshake_server_key_exchange : public tls_handshake {
   public:
    tls_handshake_server_key_exchange(tls_session* session);
    virtual ~tls_handshake_server_key_exchange();

   protected:
    virtual return_t do_preprocess(tls_direction_t dir, tls_io_operation_t opdir);
    virtual return_t do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size);
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);
};

}  // namespace net
}  // namespace hotplace

#endif
