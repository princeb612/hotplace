/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_frame_reset_stream.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   QUIC RESET_STREAM frame codec for aborting one send direction of a stream
 *         with an application error code and final size.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAMERESETSTREAM__
#define __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAMERESETSTREAM__

#include <hotplace/sdk/net/tls/quic/frame/quic_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief QUIC RESET_STREAM frame.
 * @details Communicates that the sender will send no more data on the identified stream
 *          direction and supplies the final size and application error code.
 * @see RFC 9000 §19.4 RESET_STREAM Frames
 */
class HOTPLACE_NET_API quic_frame_reset_stream : public quic_frame {
   public:
    quic_frame_reset_stream(tls_session* session);
    virtual ~quic_frame_reset_stream();

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);
};

}  // namespace net
}  // namespace hotplace

#endif
