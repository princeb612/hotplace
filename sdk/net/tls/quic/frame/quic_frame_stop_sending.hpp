/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_frame_stop_sending.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   QUIC STOP_SENDING frame codec for requesting that the peer stop sending
 *         on the identified stream direction.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAMESTOPSENDING__
#define __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAMESTOPSENDING__

#include <hotplace/sdk/net/tls/quic/frame/quic_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief QUIC STOP_SENDING frame.
 * @details Requests that the peer abort its sending direction for the identified stream
 *          and reports the application error code associated with the request.
 * @see RFC 9000 §19.5 STOP_SENDING Frames
 */
class HOTPLACE_NET_API quic_frame_stop_sending : public quic_frame {
   public:
    quic_frame_stop_sending(tls_session* session);
    virtual ~quic_frame_stop_sending();

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);
};

}  // namespace net
}  // namespace hotplace

#endif
