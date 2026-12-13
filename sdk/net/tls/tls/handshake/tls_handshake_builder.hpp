/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_builder.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Factory for selecting the concrete TLS/DTLS handshake-message class
 *         from a handshake type and associated session.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_HANDSHAKE_TLSHANDSHAKEBUILDER__
#define __HOTPLACE_SDK_NET_TLS_HANDSHAKE_TLSHANDSHAKEBUILDER__

#include <hotplace/sdk/net/tls/tls/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Factory for concrete handshake-message objects.
 *
 * Selects a message implementation from its wire handshake type and the
 * session's negotiated protocol version. Types without a dedicated
 * implementation, and CertificateRequest outside TLS 1.3, use the unknown
 * message handler.
 * @example
 *          tls_handshake_builder builder;
 *          tls_handshake* hello = builder.set(tls_handshake_type_t::client_hello)
 *                                          .set(session)
 *                                          .build();
 */
class HOTPLACE_NET_API tls_handshake_builder {
   public:
    tls_handshake_builder();

    /** @brief Select the handshake message type to construct. */
    tls_handshake_builder& set(tls_handshake_type_t type);
    /** @brief Associate the TLS session used by the message implementation. */
    tls_handshake_builder& set(tls_session* session);
    /** @brief Construct the selected handshake-message implementation. */
    tls_handshake* build();
    /** @brief Construct a message and optionally configure it before returning. */
    tls_handshake* build(tls_handshake_type_t type, tls_session* session, std::function<return_t(tls_handshake*)> func = nullptr);

    tls_handshake_type_t get_type() const;
    tls_session* get_session() const;
    /** @brief Return the first construction or initializer error. */
    return_t get_returncode() const;
    /** @brief Clear the stored construction error so the builder can be reused. */
    tls_handshake_builder& clear_returncode();

   private:
    tls_handshake_type_t _type;
    tls_session* _session;
    return_t _returncode;
};

}  // namespace net
}  // namespace hotplace

#endif
