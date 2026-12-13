/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http3_frame_headers.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/3 HEADERS frame carrying a QPACK-encoded header field section
 *         associated with the enclosing QUIC request stream.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMEHEADERS__
#define __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMEHEADERS__

#include <hotplace/sdk/net/http/http3/http3_frame.hpp>
#include <hotplace/sdk/net/tls/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief HTTP/3 HEADERS frame.
 * @details The frame encodes the supplied name/value fields using the QPACK state
 *          associated with the TLS/QUIC session. Keep the session alive while the
 *          frame is serialized or parsed.
 * @example
 *          http3_frame_headers headers(session);
 *          headers.add(":status", "200").add("content-type", "text/plain");
 *          binary_t wire;
 *          headers.write(wire);

 */
class HOTPLACE_NET_API http3_frame_headers : public http3_frame {
   public:
    http3_frame_headers(tls_session* session);

    /** @brief Append a header field to the QPACK field section. */
    http3_frame_headers& add(const std::string& name, const std::string& value);

   protected:
    virtual return_t do_read_payload(const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write(binary_t& bin);

   private:
    tls_session* _session;
    std::list<std::pair<std::string, std::string>> _kv;
};

}  // namespace net
}  // namespace hotplace

#endif
