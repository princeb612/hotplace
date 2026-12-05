/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_builder.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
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
 */
class HOTPLACE_NET_API tls_handshake_builder {
   public:
    tls_handshake_builder();

    tls_handshake_builder& set(tls_handshake_type_t type);
    tls_handshake_builder& set(tls_session* session);
    tls_handshake* build();
    tls_handshake* build(tls_handshake_type_t type, tls_session* session, std::function<return_t(tls_handshake*)> func = nullptr);

    tls_handshake_type_t get_type() const;
    tls_session* get_session() const;
    return_t get_returncode() const;
    tls_handshake_builder& clear_returncode();

   private:
    tls_handshake_type_t _type;
    tls_session* _session;
    return_t _returncode;
};

}  // namespace net
}  // namespace hotplace

#endif
