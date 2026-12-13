/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http3_frame_cancel_push.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/3 CANCEL_PUSH control frame used by a client to cancel a server push
 *         identified by its push ID.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMECANCELPUSH__
#define __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMECANCELPUSH__

#include <hotplace/sdk/net/http/http3/http3_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief HTTP/3 CANCEL_PUSH frame.
 * @details Represents the HTTP/3 control-stream frame defined by RFC 9114 §7.2.3.
 *          This declaration exposes the frame type and inherited wire read/write API;
 *          it does not add a separate push-ID accessor.
 */
class HOTPLACE_NET_API http3_frame_cancel_push : public http3_frame {
   public:
    http3_frame_cancel_push();
};

}  // namespace net
}  // namespace hotplace

#endif
