/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_frame_handshake_done.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   QUIC HANDSHAKE_DONE frame sent by the server to confirm handshake
 *         completion to the client.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAMEHANDSHAKEDONE__
#define __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAMEHANDSHAKEDONE__

#include <hotplace/sdk/net/tls/quic/frame/quic_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief QUIC HANDSHAKE_DONE frame.
 * @details This frame is sent by the server after completing the handshake. It has no
 *          payload and is valid only in the 1-RTT packet-number space.
 * @see RFC 9000 §19.20 HANDSHAKE_DONE Frames
 */
class HOTPLACE_NET_API quic_frame_handshake_done : public quic_frame {
   public:
    quic_frame_handshake_done(tls_session* session);
    virtual ~quic_frame_handshake_done();

   protected:
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);
};

}  // namespace net
}  // namespace hotplace

#endif
