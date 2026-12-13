/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http3_frames.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Ordered collection of HTTP/3 frames with session-aware parsing and
 *         serialization for a QUIC/TLS connection.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMES__
#define __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMES__

#include <hotplace/sdk/net/http/http3/http3_frame.hpp>
#include <hotplace/sdk/net/tls/tls_container.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Collection of HTTP/3 frame objects.
 * @details read() parses frames from a stream using the supplied TLS session; write()
 *          serializes the queued frames with the same session context. add() accepts an
 *          existing frame, while the type-based overload constructs a frame and optionally
 *          invokes a caller configuration callback.
 */
class HOTPLACE_NET_API http3_frames {
   public:
    http3_frames();

    /** @brief Parse and append frames from the input stream. */
    return_t read(tls_session* session, const byte_t* stream, size_t size, size_t& pos);
    /** @brief Serialize the queued frames into the output buffer. */
    return_t write(tls_session* session, binary_t& bin);

    /** @brief Add an existing frame; upref controls whether the collection acquires an additional reference. */
    return_t add(http3_frame* frame, bool upref = false);
    http3_frames& add(h3_frame_t type, tls_session* session, std::function<return_t(http3_frame*)> func = nullptr, bool upref = false);
    /** @brief Append a frame using the collection's default reference-handling behavior. */
    http3_frames& operator<<(http3_frame* frame);
    return_t for_each(std::function<return_t(http3_frame*)> func);
    http3_frame* getat(size_t index, bool upref = false);
    bool empty() const;
    size_t size() const;
    void clear();

   protected:
    t_tls_container<http3_frame*, uint8> _frames;
};

}  // namespace net
}  // namespace hotplace

#endif
