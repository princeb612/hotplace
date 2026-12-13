/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http3_frame_unknown.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Fallback HTTP/3 frame class used when the frame type has no dedicated
 *         concrete frame implementation.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMEUNKNOWN__
#define __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMEUNKNOWN__

#include <hotplace/sdk/net/http/http3/http3_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Fallback representation for an unrecognized HTTP/3 frame type.
 * @details Retains the numeric frame type for generic frame handling. It does not add
 *          a frame-specific payload parser or semantic accessor; use a concrete frame
 *          class when the type has a dedicated implementation.
 */
class HOTPLACE_NET_API http3_frame_unknown : public http3_frame {
   public:
    http3_frame_unknown(uint64 type);
};

}  // namespace net
}  // namespace hotplace

#endif
