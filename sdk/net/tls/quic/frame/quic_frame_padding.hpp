/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_frame_padding.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   QUIC PADDING frame codec for adding zero-valued bytes to a packet payload
 *         for packet sizing or padding policy.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAMEPADDING__
#define __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAMEPADDING__

#include <hotplace/sdk/net/tls/quic/frame/quic_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief QUIC PADDING frame.
 * @details Emits the requested number of PADDING bytes. The quic_pad_packet flag targets
 *          the complete packet size rather than appending a fixed frame length.
 * @see RFC 9000 §19.1 PADDING Frames
 */
class HOTPLACE_NET_API quic_frame_padding : public quic_frame {
   public:
    quic_frame_padding(tls_session* session);
    virtual ~quic_frame_padding();

    /**
     * @brief Append padding or extend the packet to a requested size.
     * @param[in] len - (size_t)
     * @param[in] flags - (uint32 optional) see quic_packet_flag_t
     *          pad(300);               // add a frame 300 bytes
     *          pad(1200, quic_pad_packet);  // make a packet 1200 bytes
     */
    void pad(size_t len, uint32 flags = 0);

   protected:
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    size_t _len;
    uint32 _flags;
};

}  // namespace net
}  // namespace hotplace

#endif
