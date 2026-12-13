/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_frame_new_token.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   QUIC NEW_TOKEN frame codec for delivering a token that a client may
 *         present in a subsequent Initial packet.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAMENEWTOKEN__
#define __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAMENEWTOKEN__

#include <hotplace/sdk/net/tls/quic/frame/quic_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief QUIC NEW_TOKEN frame.
 * @details Carries a length-prefixed token from the server to the client for use in a
 *          later connection attempt. The current declaration exposes the frame codec
 *          through the inherited read/write interface.
 * @see RFC 9000 §19.7 NEW_TOKEN Frames
 */
class HOTPLACE_NET_API quic_frame_new_token : public quic_frame {
   public:
    quic_frame_new_token(tls_session* session);
    virtual ~quic_frame_new_token();

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);
};

}  // namespace net
}  // namespace hotplace

#endif
