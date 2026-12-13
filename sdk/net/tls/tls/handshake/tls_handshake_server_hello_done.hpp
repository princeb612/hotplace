/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_server_hello_done.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS 1.2 ServerHelloDone empty-body message codec marking completion
 *         of the server's initial certificate and key-exchange flight.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKESERVERHELLODONE__
#define __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKESERVERHELLODONE__

#include <hotplace/sdk/base/nostd/binary.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>

namespace hotplace {
namespace net {

/**
 * @brief TLS 1.2 ServerHelloDone handshake message.
 *
 * Marks the end of the server's initial certificate/key-exchange flight in a
 * full TLS 1.2 handshake. The message has no body; its processing validates
 * the sender and preceding ServerKeyExchange state before updating the
 * transcript and handshake status. This message is not part of TLS 1.3.
 */
class HOTPLACE_NET_API tls_handshake_server_hello_done : public tls_handshake {
   public:
    tls_handshake_server_hello_done(tls_session* session);
    virtual ~tls_handshake_server_hello_done();

   protected:
    virtual return_t do_preprocess(tls_direction_t dir, tls_io_operation_t opdir);
    virtual return_t do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size);

   private:
};

}  // namespace net
}  // namespace hotplace

#endif
