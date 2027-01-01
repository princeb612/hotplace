/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_frame_rst_stream.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/2 RST_STREAM frame used to terminate one stream with a protocol
 *         error code.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2FRAMERSTSTREAM__
#define __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2FRAMERSTSTREAM__

#include <hotplace/sdk/net/http/http2/http2_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   HTTP/2 RST_STREAM frame.
 * @details The frame is stream-scoped and carries one 32-bit error code. It terminates
 *          the identified stream without closing the entire HTTP/2 connection.
 * @see
 *          RFC 7540 6.4. RST_STREAM
 *          RFC 7540 Figure 9: RST_STREAM Frame Payload
 */
class HOTPLACE_NET_API http2_frame_rst_stream : public http2_frame {
   public:
    http2_frame_rst_stream();
    http2_frame_rst_stream(const http2_frame_rst_stream& other);
    virtual ~http2_frame_rst_stream();

    /** @brief Set the stream error code carried by this RST_STREAM frame. */
    http2_frame_rst_stream& set_errorcode(uint32 errorcode);
    /** @brief Return the decoded stream error code. */
    uint32 get_errorcode() const;
    /** @brief Dump the stream identifier and reset error code. */
    virtual void dump(stream_t* s);

   protected:
    virtual return_t do_read_body(const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(binary_t& body);

   private:
    uint32 _errorcode;
};

}  // namespace net
}  // namespace hotplace

#endif
