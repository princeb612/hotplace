/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   sdk.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS/DTLS/QUIC helper functions for loading local certificate material,
 *         configuring key logging, and classifying handshake/frame protection spaces.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_SDK__
#define __HOTPLACE_SDK_NET_TLS_SDK__

#include <hotplace/sdk/net/tls/quic/types.hpp>
#include <hotplace/sdk/net/tls/tls/types.hpp>
#include <hotplace/sdk/net/tls/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Load a certificate, its matching private key, and an optional chain.
 * @param[in] certfile - (const char*)
 * @param[in] keyfile - (const char*)
 * @param[in] chainfile - (const char*)
 * @example
 *          load_certificate("rsa.crt", "rsa.key", nullptr);
 *          load_certificate("ecdsa.crt", "ecdsa.key", nullptr);
 */
HOTPLACE_NET_API return_t load_certificate(const char* certfile, const char* keyfile, const char* chainfile);

/**
 * @brief Register the process-wide callback used to receive NSS SSLKEYLOGFILE lines.
 */
HOTPLACE_NET_API void set_tls_keylog_callback(std::function<void(const char*)> func);

/** @brief Classify a handshake message by the TLS/QUIC protection space it belongs to. */
HOTPLACE_NET_API return_t kindof_handshake(tls_handshake* handshake, protection_space_t& space);
/** @brief Test whether a handshake message belongs to the requested protection space. */
HOTPLACE_NET_API bool is_kindof_handshake(tls_handshake* handshake, protection_space_t space);
/** @brief Classify a QUIC frame object by the packet protection space that carries it. */
HOTPLACE_NET_API return_t kindof_frame(quic_frame* frame, protection_space_t& space);
/** @brief Test whether a QUIC frame object belongs to the requested protection space. */
HOTPLACE_NET_API bool is_kindof_frame(quic_frame* frame, protection_space_t space);
/** @brief Classify a QUIC frame type by its packet protection space. */
HOTPLACE_NET_API return_t kindof_frame(quic_frame_t type, protection_space_t& space);
/** @brief Test whether a QUIC frame type belongs to the requested protection space. */
HOTPLACE_NET_API bool is_kindof_frame(quic_frame_t type, protection_space_t space);

/** @brief Test whether the session negotiated the specified ALPN protocol identifier. */
HOTPLACE_NET_API bool is_kindof_alpn(tls_session* session, const std::string& alpn);

}  // namespace net
}  // namespace hotplace

#endif
