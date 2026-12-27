/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_frame_http3_stream.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   QUIC STREAM frame specialization that carries a sequence of HTTP/3 frames
 *         on an HTTP/3 request or control stream.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAMEHTTP3STREAM__
#define __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAMEHTTP3STREAM__

#include <hotplace/sdk/net/http/http3/http3_frames.hpp>
#include <hotplace/sdk/net/tls/quic/frame/quic_frame_stream.hpp>
#include <type_traits>

namespace hotplace {
namespace net {

/**
 * @brief QUIC stream frame carrying HTTP/3 frame payloads.
 * @details Extends the generic QUIC STREAM frame with an HTTP/3 frame collection. Received
 *          payload bytes are stored at their absolute QUIC stream offsets, including the
 *          variable-length unidirectional stream-type prefix. FIN records the final size;
 *          parsing uses only the contiguous prefix and destructive consumption waits for
 *          FIN plus complete coverage of the final byte range.
 * @example
 *          quic_frame_http3_stream stream(session, quic_frame_type_stream);
 *          stream.set(stream_id, h3_control_stream);
 *          stream.get_frames().add(h3_frame_t::settings, session);
 */
class HOTPLACE_NET_API quic_frame_http3_stream : public quic_frame_stream {
   public:
    quic_frame_http3_stream(tls_session* session, uint8 type);
    virtual ~quic_frame_http3_stream();

    using quic_frame_stream::set;

    /** @brief Set the QUIC stream identifier and HTTP/3 unidirectional stream type. */
    void set(uint64 stream_id, uint64 unitype);
    void set(uint64 stream_id, uint8 unitype) override;

    template <typename T, typename = typename std::enable_if<std::is_integral<T>::value || std::is_enum<T>::value>::type>
    void set(uint64 stream_id, T unitype) {
        set(stream_id, static_cast<uint64>(unitype));
    }

    /** @brief Access the HTTP/3 frames carried in this QUIC stream payload. */
    http3_frames& get_frames();

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);
    virtual return_t do_write_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t pos, size_t len, binary_t& bin);

   private:
    http3_frames _frames;
    uint64 _unitype;
};

}  // namespace net
}  // namespace hotplace

#endif
