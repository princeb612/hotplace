/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http3_frame_metadata.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Draft HTTP/3 METADATA frame declaration retained for the corresponding
 *         draft extension; this is not part of the RFC 9114 core frame set.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMEMETADATA__
#define __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMEMETADATA__

#include <hotplace/sdk/net/http/http3/http3_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Draft HTTP/3 METADATA frame placeholder.
 * @details The declaration currently exposes only the frame constructor and inherited
 *          base-frame operations. Treat the format as draft-scoped rather than as a
 *          finalized RFC 9114 frame.
 */
class HOTPLACE_NET_API http3_frame_metadata : public http3_frame {
   public:
    http3_frame_metadata();
};

}  // namespace net
}  // namespace hotplace

#endif
