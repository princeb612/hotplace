/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http3_frame_data.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/3 DATA frame carrying the content bytes of an HTTP request or response.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMEDATA__
#define __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMEDATA__

#include <hotplace/sdk/net/http/http3/http3_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief HTTP/3 DATA frame.
 * @details The payload is the application content for its enclosing QUIC stream.
 *          HTTP/3 frame boundaries do not replace the stream's QUIC flow control.
 * @example
 *          http3_frame_data frame;
 *          frame.set_contents("response body");
 *          binary_t wire;
 *          frame.write(wire);

 */
class HOTPLACE_NET_API http3_frame_data : public http3_frame {
   public:
    http3_frame_data();

    /** @brief Set the DATA payload from a string. */
    return_t set_contents(const std::string& contents);
    /** @brief Return the decoded DATA payload. */
    std::string get_contents() const;

   protected:
    virtual return_t do_read_payload(const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write(binary_t& bin);
};

}  // namespace net
}  // namespace hotplace

#endif
