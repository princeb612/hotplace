/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_end_of_early_data.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS 1.3 EndOfEarlyData message codec used by the client after the
 *         server accepts early data.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKEENDOFEARLYDATA__
#define __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKEENDOFEARLYDATA__

#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>

namespace hotplace {
namespace net {

/**
 * @brief TLS 1.3 EndOfEarlyData handshake message.
 *
 * This message has an empty body and is sent by the client only when the
 * server accepted 0-RTT. It closes the client's early-data protection epoch
 * before the client switches to handshake traffic keys for Finished. It is not sent
 * when early data was rejected or when the connection did not offer 0-RTT.
 */
class HOTPLACE_NET_API tls_handshake_end_of_early_data : public tls_handshake {
   public:
    tls_handshake_end_of_early_data(tls_session* session);
    virtual ~tls_handshake_end_of_early_data();

   protected:
    virtual return_t do_preprocess(tls_direction_t dir, tls_io_operation_t opdir);
    virtual return_t do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size);
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);
};

}  // namespace net
}  // namespace hotplace

#endif
