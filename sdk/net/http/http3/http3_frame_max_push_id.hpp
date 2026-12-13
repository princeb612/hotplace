/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http3_frame_max_push_id.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/3 MAX_PUSH_ID control frame advertising the largest push identifier
 *         the client is willing to accept from the server.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMEMAXPUSHID__
#define __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMEMAXPUSHID__

#include <hotplace/sdk/net/http/http3/http3_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief HTTP/3 MAX_PUSH_ID frame.
 * @details Represents the client-to-server control-stream frame defined by RFC 9114
 *          §7.2.7. The current declaration exposes the frame type and inherited wire
 *          read/write operations.
 */
class HOTPLACE_NET_API http3_frame_max_push_id : public http3_frame {
   public:
    http3_frame_max_push_id();
};

}  // namespace net
}  // namespace hotplace

#endif
