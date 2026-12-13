/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_frame_alt_svc.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/2 ALTSVC frame payload containing the origin and Alt-Svc field value.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2FRAMEALTSVC__
#define __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2FRAMEALTSVC__

#include <hotplace/sdk/net/http/http2/http2_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   HTTP/2 ALTSVC frame.
 * @details Carries an origin identifier and the Alt-Svc field value as opaque byte
 *          sequences. The frame payload is encoded by the inherited write() operation.
 * @example
 *          http2_frame_alt_svc frame;
 *          frame.set_origin(origin_bytes);
 *          frame.set_altsvc(altsvc_bytes);
 * @see
 *          RFC 7838 4.  The ALTSVC HTTP/2 Frame
 */
class HOTPLACE_NET_API http2_frame_alt_svc : public http2_frame {
   public:
    http2_frame_alt_svc();
    http2_frame_alt_svc(const http2_frame_alt_svc& other);
    virtual ~http2_frame_alt_svc();

    virtual void dump(stream_t* s);

    /** @brief Set the origin field carried by the ALTSVC payload. */
    void set_origin(const binary_t& origin);
    /** @brief Set the Alt-Svc field-value bytes. */
    void set_altsvc(const binary_t& altsvc);
    const binary_t& get_origin() const;
    const binary_t& get_altsvc() const;

   protected:
    virtual return_t do_read_body(const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(binary_t& body);

   private:
    binary_t _origin;  // Origin
    binary_t _altsvc;  // Alt-Svc-Field-Value
};

}  // namespace net
}  // namespace hotplace

#endif
