/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http3_frame_origin.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/3 ORIGIN extension frame carrying origin information for connection
 *         reuse and authority coalescing.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMEORIGIN__
#define __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMEORIGIN__

#include <hotplace/sdk/net/http/http3/http3_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief HTTP/3 ORIGIN extension frame.
 * @details Represents the ORIGIN extension frame defined by RFC 9412. The current
 *          declaration exposes the frame type and inherited wire read/write interface.
 * @see RFC 9412 The ORIGIN Extension in HTTP/3
 */
class HOTPLACE_NET_API http3_frame_origin : public http3_frame {
   public:
    http3_frame_origin();
};

}  // namespace net
}  // namespace hotplace

#endif
