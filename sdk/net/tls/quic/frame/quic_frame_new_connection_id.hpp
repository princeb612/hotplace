/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_frame_new_connection_id.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   QUIC NEW_CONNECTION_ID frame codec for advertising a new connection ID,
 *         its sequence numbers, and stateless-reset token.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAMENEWCONNECTIONID__
#define __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAMENEWCONNECTIONID__

#include <hotplace/sdk/net/tls/quic/frame/quic_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief QUIC NEW_CONNECTION_ID frame.
 * @details Carries a connection-ID sequence number, retire_prior_to value, new
 *          connection-ID bytes, and stateless-reset token. The current declaration
 *          exposes the frame codec through the inherited read/write interface.
 * @see RFC 9000 §19.15 NEW_CONNECTION_ID Frames
 */
class HOTPLACE_NET_API quic_frame_new_connection_id : public quic_frame {
   public:
    quic_frame_new_connection_id(tls_session* session);
    virtual ~quic_frame_new_connection_id();

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);
};

}  // namespace net
}  // namespace hotplace

#endif
