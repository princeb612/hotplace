/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http3_frame_priority_update.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/3 PRIORITY_UPDATE extension frame declaration for carrying priority
 *         updates for a request or push stream.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMEPRIORITYUPDATE__
#define __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMEPRIORITYUPDATE__

#include <hotplace/sdk/net/http/http3/http3_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief HTTP/3 PRIORITY_UPDATE frame base specialization.
 * @details The constructor accepts the concrete priority-update frame type. The
 *          payload is handled by the inherited HTTP/3 frame interface.
 * @see RFC 9218 Extensible Prioritization Scheme for HTTP
 */
class HOTPLACE_NET_API http3_frame_priority_update : public http3_frame {
   public:
    http3_frame_priority_update(h3_frame_t type);
};

}  // namespace net
}  // namespace hotplace

#endif
