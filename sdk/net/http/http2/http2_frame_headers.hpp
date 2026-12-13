/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_frame_headers.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/2 HEADERS frame carrying a stream's compressed header block and
 *         optional padding or priority information.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2FRAMEHEADERS__
#define __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2FRAMEHEADERS__

#include <hotplace/sdk/net/http/http2/http2_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   HTTP/2 HEADERS frame.
 * @details The payload contains a fragment of an HPACK header block. Priority fields
 *          are present only when the corresponding PRIORITY flag is set; additional
 *          fragments are carried by CONTINUATION frames until END_HEADERS.
 * @example
 *          http2_frame_headers frame;
 *          frame.set_stream_id(stream_id);
 *          frame.set_fragment(encoded_header_block);
 * @see
 *          RFC 7540 6.2 HEADERS
 */
class HOTPLACE_NET_API http2_frame_headers : public http2_frame {
   public:
    http2_frame_headers();
    http2_frame_headers(const http2_frame_headers& other);
    virtual ~http2_frame_headers();

    virtual void dump(stream_t* s);

    /** @brief Set the compressed header-block fragment for this stream. */
    void set_fragment(const binary_t& fragment);
    const binary_t& get_fragment() const;

   protected:
    virtual return_t do_read_body(const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(binary_t& body);

   private:
    uint8 _padlen;
    bool _exclusive;
    uint32 _dependency;
    uint8 _weight;
    binary_t _fragment;
};

}  // namespace net
}  // namespace hotplace

#endif
