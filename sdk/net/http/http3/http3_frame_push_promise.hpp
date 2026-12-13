/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http3_frame_push_promise.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/3 PUSH_PROMISE frame declaration for associating a push identifier
 *         with a promised request field section.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMEPUSHPROMISE__
#define __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMEPUSHPROMISE__

#include <hotplace/sdk/net/http/http3/http3_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief HTTP/3 PUSH_PROMISE frame.
 * @details Represents a server-push promise on a request stream. The current header
 *          exposes the frame type and inherited wire read/write operations.
 * @see RFC 9114 §7.2.5 PUSH_PROMISE
 */
class HOTPLACE_NET_API http3_frame_push_promise : public http3_frame {
   public:
    http3_frame_push_promise();
};

}  // namespace net
}  // namespace hotplace

#endif
