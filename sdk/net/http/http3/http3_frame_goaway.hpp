/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http3_frame_goaway.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/3 GOAWAY control frame used to communicate the stream or push-ID
 *         boundary beyond which the endpoint will not accept new work.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMEGOAWAY__
#define __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMEGOAWAY__

#include <hotplace/sdk/net/http/http3/http3_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief HTTP/3 GOAWAY frame.
 * @details Represents the GOAWAY control-stream frame defined by RFC 9114 §7.2.6.
 *          The identifier's meaning depends on whether the sender is a client or server.
 */
class HOTPLACE_NET_API http3_frame_goaway : public http3_frame {
   public:
    http3_frame_goaway();
};

}  // namespace net
}  // namespace hotplace

#endif
