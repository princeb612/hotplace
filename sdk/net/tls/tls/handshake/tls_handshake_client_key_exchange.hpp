/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_client_key_exchange.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS 1.2 ClientKeyExchange message codec for RSA and finite-field or
 *         elliptic-curve Diffie-Hellman key-exchange contributions.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKECLIENTKEYEXCHANGE__
#define __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKECLIENTKEYEXCHANGE__

#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>

namespace hotplace {
namespace net {

/**
 * @brief TLS 1.2 ClientKeyExchange message.
 *
 * Processes the client key-exchange contribution selected by the negotiated
 * cipher suite (for example, an RSA encrypted premaster secret or a
 * Diffie-Hellman public value) and feeds the resulting key material into the
 * TLS 1.2 key schedule. It is not the TLS 1.3 key_share mechanism.
 * @remarks
 *          RFC 5246 7.4.7.  Client Key Exchange Message
 *          struct {
 *              select (KeyExchangeAlgorithm) {
 *                  case rsa:
 *                      EncryptedPreMasterSecret;
 *                  case dhe_dss:
 *                  case dhe_rsa:
 *                  case dh_dss:
 *                  case dh_rsa:
 *                  case dh_anon:
 *                      ClientDiffieHellmanPublic;
 *              } exchange_keys;
 *          } ClientKeyExchange;
 */
class HOTPLACE_NET_API tls_handshake_client_key_exchange : public tls_handshake {
   public:
    tls_handshake_client_key_exchange(tls_session* session);
    virtual ~tls_handshake_client_key_exchange();

   protected:
    virtual return_t do_preprocess(tls_direction_t dir, tls_io_operation_t opdir);
    virtual return_t do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size);
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);
};

}  // namespace net
}  // namespace hotplace

#endif
