/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_frame_stream.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Base QUIC STREAM frame codec for stream identifiers, stream data offsets,
 *         payload bytes, and FIN/length/offset flag variants.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAMESTREAM__
#define __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAMESTREAM__

#include <hotplace/sdk/net/tls/quic/frame/quic_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief QUIC STREAM frame.
 * @details Carries application or protocol-stream bytes on a bidirectional or
 *          unidirectional stream. The frame type's low bits indicate whether the offset,
 *          length, and FIN fields are present.
 * @example
 *          quic_frame_stream stream(session);
 *          stream.set(stream_id, 0);
 *          stream.set(payload);
 * @see RFC 9000 §19.8 STREAM Frames
 */
class HOTPLACE_NET_API quic_frame_stream : public quic_frame {
   public:
    quic_frame_stream(tls_session* session, uint8 type = quic_frame_type_stream);
    virtual ~quic_frame_stream();

    /** @brief Return the STREAM frame's wire flags (FIN, LEN, and OFF). */
    uint8 get_flags() const;
    /** @brief Return the QUIC stream identifier. */
    uint64 get_streamid() const;

    /** @brief Set the stream identifier and optional unidirectional stream type. */
    virtual void set(uint64 stream_id, uint8 unitype);
    /** @brief Set the stream data bytes carried by this frame. */
    quic_frame_stream& set(const binary_t& bin);

   protected:
   protected:
    uint64 _stream_id;
    binary_t _stream_data;
};

}  // namespace net
}  // namespace hotplace

#endif
