/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_unknown.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Generic fallback handler for handshake message types that do not have
 *         a dedicated concrete handshake codec.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKEUNKNOWN__
#define __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKEUNKNOWN__

#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Fallback handler for handshake types without a dedicated class.
 *
 * Retains the received handshake type and provides the generic message path.
 * The implementation has explicit HelloRequest handling for TLS 1.2 secure
 * renegotiation; other unknown message bodies are not interpreted by this
 * class and its generic writer emits an empty body. It is therefore not a transparent
 * unknown-message relay and must not be used to preserve unrecognized payload bytes.
 */
class HOTPLACE_NET_API tls_handshake_unknown : public tls_handshake {
   public:
    tls_handshake_unknown(tls_handshake_type_t type, tls_session* session);
    virtual ~tls_handshake_unknown();

    virtual return_t write(tls_direction_t dir, binary_t& bin);

   protected:
    virtual return_t do_preprocess(tls_direction_t dir, tls_io_operation_t opdir);
    virtual return_t do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size);
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    bool _ignore_hello_request;
};

}  // namespace net
}  // namespace hotplace

#endif
