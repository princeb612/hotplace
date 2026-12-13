/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_frame_continuation.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/2 CONTINUATION frame carrying the next fragment of a header block.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2FRAMECONTINUATION__
#define __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2FRAMECONTINUATION__

#include <hotplace/sdk/net/http/http2/http2_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   HTTP/2 CONTINUATION frame.
 * @details A CONTINUATION frame belongs to the header block started by a HEADERS or
 *          PUSH_PROMISE frame on the same stream. The END_HEADERS flag marks the final
 *          fragment in that sequence.
 * @example
 *          http2_frame_continuation frame;
 *          frame.set_stream_id(stream_id);
 *          frame.set_fragment(header_block_tail);
 * @see
 *          RFC 7540 6.10. CONTINUATION
 */
class HOTPLACE_NET_API http2_frame_continuation : public http2_frame {
   public:
    http2_frame_continuation();
    http2_frame_continuation(const http2_frame_continuation& other);
    virtual ~http2_frame_continuation();

    virtual void dump(stream_t* s);

    /** @brief Set the header-block fragment carried by this frame. */
    void set_fragment(const binary_t& fragment);
    const binary_t& get_fragment() const;

   protected:
    virtual return_t do_read_body(const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(binary_t& body);

   private:
    binary_t _fragment;
};

}  // namespace net
}  // namespace hotplace

#endif
