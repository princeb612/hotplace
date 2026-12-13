/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http3_frame_builder.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Factory for constructing the concrete HTTP/3 frame associated with a
 *         frame type and optional TLS/QUIC session context.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMEBUILDER__
#define __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMEBUILDER__

#include <hotplace/sdk/net/http/http3/http3_frame.hpp>
#include <hotplace/sdk/net/tls/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Builder for concrete HTTP/3 frame objects.
 * @details Select the frame type and, for session-dependent frames, attach the
 *          associated TLS session before calling build().
 */
class HOTPLACE_NET_API http3_frame_builder {
   public:
    http3_frame_builder();

    /** @brief Select the HTTP/3 frame type. */
    http3_frame_builder& set(h3_frame_t type);
    /** @brief Associate the TLS session used by session-dependent frame types. */
    http3_frame_builder& set(tls_session* session);
    /** @brief Construct and return the selected reference-counted frame. */
    http3_frame* build();

    h3_frame_t get_type() const;

   private:
    h3_frame_t _type;
    tls_session* _session;
};

}  // namespace net
}  // namespace hotplace

#endif
