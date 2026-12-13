/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_frame_connection_close.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   QUIC CONNECTION_CLOSE frame codec for terminating a connection with
 *         a transport or application error code and optional reason phrase.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAMECONNECTIONCLOSE__
#define __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAMECONNECTIONCLOSE__

#include <hotplace/sdk/net/tls/quic/frame/quic_frame.hpp>

namespace hotplace {
namespace net {

// RFC 9000 19.16. RETIRE_CONNECTION_ID Frames
// RFC 9000 19.17. PATH_CHALLENGE Frames
// RFC 9000 19.18. PATH_RESPONSE Frames

// RFC 9000 19.19.  CONNECTION_CLOSE Frames
/**
 * @brief QUIC CONNECTION_CLOSE frame.
 * @details Represents connection termination at the QUIC transport or application layer.
 *          The wire format distinguishes transport errors from application errors and
 *          carries the triggering frame type for transport-level closure.
 */
class HOTPLACE_NET_API quic_frame_connection_close : public quic_frame {
   public:
    quic_frame_connection_close(tls_session* session);
    virtual ~quic_frame_connection_close();

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);
};

}  // namespace net
}  // namespace hotplace

#endif
