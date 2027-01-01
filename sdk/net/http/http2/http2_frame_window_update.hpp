/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_frame_window_update.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/2 WINDOW_UPDATE frame carrying the flow-control window increment
 *         for a connection or individual stream.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2FRAMEWINDOWUPDATE__
#define __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2FRAMEWINDOWUPDATE__

#include <hotplace/sdk/net/http/http2/http2_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   HTTP/2 WINDOW_UPDATE frame.
 * @details A stream identifier of zero updates the connection-level window; a nonzero
 *          identifier updates that stream's window. The payload contains a 31-bit
 *          increment, which must be nonzero according to RFC 9113.
 * @see
 *          RFC 9113 6.9. WINDOW_UPDATE
 */
class HOTPLACE_NET_API http2_frame_window_update : public http2_frame {
   public:
    http2_frame_window_update();
    http2_frame_window_update(const http2_frame_window_update& other);
    virtual ~http2_frame_window_update();

    /** Set the 31-bit flow-control increment. Zero is reserved for peer-error tests. */
    http2_frame_window_update& set_increment(uint32 increment);
    /** Return the decoded 31-bit flow-control increment. */
    uint32 get_increment() const;

    /** @brief Dump the target stream and flow-control increment. */
    virtual void dump(stream_t* s);

   protected:
    virtual return_t do_read_body(const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(binary_t& body);

   private:
    uint32 _increment;
};

}  // namespace net
}  // namespace hotplace

#endif
