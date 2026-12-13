/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS protocol-overview reference and diagnostic helpers for dumping
 *         record, handshake, and extension wire structures.
 *
 * Revision History
 * Date         Name                Description
 *
 * studying
 *  RFC 8446
 *  RFC 5246
 *  -- RFC 8996 --
 *  RFC 4346
 *  RFC 2246
 *
 * RFC 8446 2.  Protocol Overview
 *
 *        Client                                           Server
 *
 * Key  ^ ClientHello
 * Exch | + key_share*
 *      | + signature_algorithms*
 *      | + psk_key_exchange_modes*
 *      v + pre_shared_key*       -------->
 *                                                   ServerHello  ^ Key
 *                                                  + key_share*  | Exch
 *                                             + pre_shared_key*  v
 *                                         {EncryptedExtensions}  ^  Server
 *                                         {CertificateRequest*}  v  Params
 *                                                {Certificate*}  ^
 *                                          {CertificateVerify*}  | Auth
 *                                                    {Finished}  v
 *                                <--------  [Application Data*]
 *      ^ {Certificate*}
 * Auth | {CertificateVerify*}
 *      v {Finished}              -------->
 *        [Application Data]      <------->  [Application Data]
 *
 *               +  Indicates noteworthy extensions sent in the
 *                  previously noted message.
 *
 *               *  Indicates optional or situation-dependent
 *                  messages/extensions that are not always sent.
 *
 *               {} Indicates messages protected using keys
 *                  derived from a [sender]_handshake_traffic_secret.
 *
 *               [] Indicates messages protected using keys
 *                  derived from [sender]_application_traffic_secret_N.
 *
 *                Figure 1: Message Flow for Full TLS Handshake
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_TLS__
#define __HOTPLACE_SDK_NET_TLS_TLS_TLS__

#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/base/system/types.hpp>
#include <hotplace/sdk/crypto/basic/crypto_key.hpp>
#include <hotplace/sdk/crypto/basic/types.hpp>
#include <hotplace/sdk/net/tls/tls/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Diagnostic helpers for decoding and displaying TLS wire structures.
 * @param[out] s - (stream_t*)
 * @param[in] dir - (tls_direction_t) Record direction.
 * @param[in] stream - (const byte_t*)
 * @param[in] size - (size_t)
 * @param[in,out] pos - (size_t&)
 * @remarks
 */
/** @brief Parse and dump one TLS/DTLS record from the supplied byte stream. */
HOTPLACE_NET_API return_t tls_dump_record(tls_session* session, tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
/** @brief Parse and dump one TLS/DTLS handshake message from the supplied stream. */
HOTPLACE_NET_API return_t tls_dump_handshake(tls_session* session, tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
/** @brief Parse and dump one extension body using its parent handshake context. */
HOTPLACE_NET_API return_t tls_dump_extension(tls_handshake* handshake, tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);

}  // namespace net
}  // namespace hotplace

#endif
