/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_frame_data.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/2 DATA frame carrying application data for a stream, with optional
 *         padding represented in the frame payload.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2FRAMEDATA__
#define __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2FRAMEDATA__

#include <hotplace/sdk/net/http/http2/http2_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   HTTP/2 DATA frame.
 * @details The frame is associated with a nonzero stream identifier. set_data() supplies
 *          the application bytes; padding and END_STREAM are represented by frame flags
 *          and payload metadata handled by the concrete frame implementation.
 * @example
 *          http2_frame_data frame;
 *          frame.set_stream_id(stream_id);
 *          frame.set_data(payload);
 *          binary_t wire;
 *          frame.write(wire);
 * @see
 *          RFC 7540 6.1. DATA
 *          RFC 7540 Figure 6: DATA Frame Payload
 */
class HOTPLACE_NET_API http2_frame_data : public http2_frame {
   public:
    http2_frame_data();
    http2_frame_data(const http2_frame_data& other);
    virtual ~http2_frame_data();

    virtual void dump(stream_t* s);

    /** @brief Set the application-data payload. */
    void set_data(const binary_t& data);
    /** @brief Set the application-data payload from a byte range. */
    void set_data(const char* data, size_t size);
    /** @brief Set the number of trailing padding octets (0-255). */
    void set_padding(uint8 size);
    const binary_t& get_data() const;

   protected:
    virtual return_t do_read_body(const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(binary_t& body);

   private:
    uint8 _padlen;
    binary_t _data;
};

}  // namespace net
}  // namespace hotplace

#endif
