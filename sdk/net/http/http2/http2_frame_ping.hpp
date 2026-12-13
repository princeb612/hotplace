/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_frame_ping.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/2 PING frame used to test connection liveness or acknowledge a
 *         previously received PING payload.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2FRAMEPING__
#define __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2FRAMEPING__

#include <hotplace/sdk/net/http/http2/http2_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   HTTP/2 PING frame.
 * @details Carries an opaque 8-byte payload. The ACK flag distinguishes a response
 *          from a PING request; PING is connection-scoped and uses stream identifier 0.
 * @see
 *          RFC 7540 6.7. PING
 */
class HOTPLACE_NET_API http2_frame_ping : public http2_frame {
   public:
    http2_frame_ping();
    http2_frame_ping(const http2_frame_ping& other);
    virtual ~http2_frame_ping();

    /** @brief Dump the frame header and opaque PING payload for diagnostics. */
    virtual void dump(stream_t* s);

   protected:
    virtual return_t do_read_body(const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(binary_t& body);

   private:
    uint64 _opaque;
};

}  // namespace net
}  // namespace hotplace

#endif
