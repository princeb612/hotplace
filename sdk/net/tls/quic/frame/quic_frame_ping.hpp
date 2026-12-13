/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_frame_ping.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   QUIC PING frame codec used to elicit an acknowledgment and test path
 *         reachability.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAMEPING__
#define __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAMEPING__

#include <hotplace/sdk/net/tls/quic/frame/quic_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief QUIC PING frame.
 * @details PING has no payload and is acknowledged by an ACK frame covering the packet
 *          that carried it. It may be used to keep a path active or probe reachability.
 * @see RFC 9000 §19.2 PING Frames
 */
class HOTPLACE_NET_API quic_frame_ping : public quic_frame {
   public:
    quic_frame_ping(tls_session* session);
    virtual ~quic_frame_ping();

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);
};

}  // namespace net
}  // namespace hotplace

#endif
