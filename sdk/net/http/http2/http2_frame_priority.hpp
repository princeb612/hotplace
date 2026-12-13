/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_frame_priority.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/2 PRIORITY frame carrying the dependency, exclusive bit, and weight
 *         for a stream's legacy priority information.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2FRAMEPRIORITY__
#define __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2FRAMEPRIORITY__

#include <hotplace/sdk/net/http/http2/http2_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   HTTP/2 PRIORITY frame.
 * @details The payload identifies a dependency stream, whether that dependency is
 *          exclusive, and the stream weight. The frame applies to the stream identified
 *          by the common frame header.
 * @see
 *          RFC 7540 6.3. PRIORITY
 *          RFC 7540 Figure 8: PRIORITY Frame Payload
 */
class HOTPLACE_NET_API http2_frame_priority : public http2_frame {
   public:
    http2_frame_priority();
    http2_frame_priority(const http2_frame_priority& other);
    virtual ~http2_frame_priority();

    /** @brief Dump the stream dependency and weight fields. */
    virtual void dump(stream_t* s);

   protected:
    virtual return_t do_read_body(const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(binary_t& body);

   private:
    bool _exclusive;
    uint32 _dependency;
    uint8 _weight;
};

}  // namespace net
}  // namespace hotplace

#endif
