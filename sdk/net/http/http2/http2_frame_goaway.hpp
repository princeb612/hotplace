/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_frame_goaway.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/2 GOAWAY frame carrying the last accepted stream identifier, an
 *         error code, and optional diagnostic data.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2FRAMEGOAWAY__
#define __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2FRAMEGOAWAY__

#include <hotplace/sdk/net/http/http2/http2_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   HTTP/2 GOAWAY frame.
 * @details GOAWAY communicates that the endpoint is shutting down or will not accept
 *          additional streams. The payload reports the last stream identifier processed,
 *          the protocol error code, and optional debug bytes.
 * @example
 *          http2_frame_goaway frame;
 *          frame.set_errorcode(0);  // NO_ERROR
 *          frame.set_debug(diagnostic_bytes);
 * @see
 *          RFC 7540 6.8. GOAWAY
 */
class HOTPLACE_NET_API http2_frame_goaway : public http2_frame {
   public:
    http2_frame_goaway();
    http2_frame_goaway(const http2_frame_goaway& other);
    virtual ~http2_frame_goaway();

    virtual void dump(stream_t* s);

    /**
     * @brief   set error code
     * @param[in] errorcode - (uint32) see h2_errorcodes_t
     */
    /** @brief Set the last processed stream identifier (31-bit value) in the GOAWAY payload. */
    http2_frame_goaway& set_last_id(uint32 last_id);
    http2_frame_goaway& set_errorcode(uint32 errorcode);

    /** @brief Set optional diagnostic bytes carried after the error code. */
    void set_debug(const binary_t& debug);
    const binary_t& get_debug() const;

   protected:
    virtual return_t do_read_body(const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(binary_t& body);

   private:
    uint32 _last_id;
    uint32 _errorcode;
    binary_t _debug;
};

}  // namespace net
}  // namespace hotplace

#endif
