/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_frame_settings.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/2 SETTINGS frame containing connection-level identifier/value pairs.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2FRAMESETTINGS__
#define __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2FRAMESETTINGS__

#include <hotplace/sdk/net/http/http2/http2_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   HTTP/2 SETTINGS frame.
 * @details SETTINGS applies to the connection and therefore uses stream identifier 0.
 *          add() records a setting identifier/value pair; the ACK flag is handled by
 *          the common frame flags.
 * @example
 *          http2_frame_settings settings;
 *          settings.add(0x4, 65535);  // SETTINGS_INITIAL_WINDOW_SIZE
 *          binary_t wire;
 *          settings.write(wire);
 * @see
 *          RFC 7540 6.5. SETTINGS
 */
class HOTPLACE_NET_API http2_frame_settings : public http2_frame {
   public:
    http2_frame_settings();
    http2_frame_settings(const http2_frame_settings& other);
    virtual ~http2_frame_settings();

    /** @brief Add or replace a SETTINGS identifier/value pair. */
    http2_frame_settings& add(uint16 id, uint32 value);
    /** @brief Find a setting value by identifier. */
    return_t find(uint16 id, uint32& value) const;

    virtual void dump(stream_t* s);

   protected:
    virtual return_t do_read_body(const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(binary_t& body);

   private:
    typedef std::map<uint16, uint32> h2_setting_map_t;
    h2_setting_map_t _settings;
};

}  // namespace net
}  // namespace hotplace

#endif
