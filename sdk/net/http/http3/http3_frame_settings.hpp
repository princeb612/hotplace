/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http3_frame_settings.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/3 SETTINGS frame containing identifier/value parameters that configure
 *         the HTTP/3 connection and its QPACK behavior.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMESETTINGS__
#define __HOTPLACE_SDK_NET_HTTP_HTTP3_HTTP3FRAMESETTINGS__

#include <hotplace/sdk/net/http/http3/http3_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief HTTP/3 SETTINGS frame.
 * @details Carries the settings advertised by an endpoint on its control stream. Values
 *          may be represented as integers or opaque binary values by the overloads below.
 * @example
 *          http3_frame_settings settings;
 *          settings.set(setting_id, setting_value);
 *          binary_t wire;
 *          settings.write(wire);
 * @see RFC 9114 §7.2.4 SETTINGS
 */
class HOTPLACE_NET_API http3_frame_settings : public http3_frame {
   public:
    http3_frame_settings();

    /**
     * @brief Set an integer-valued HTTP/3 setting.
     * @param[in] id - (uint16) see h3_settings_param_t
     * @param[in] value - (uint64)
     */
    http3_frame_settings& set(uint16 id, uint64 value);
    /**
     * @brief Set a binary-valued HTTP/3 setting.
     * @param[in] id - (uint16) see h3_settings_param_t
     * @param[in] value - (const binary_t&)
     */
    http3_frame_settings& set(uint16 id, const binary_t& value);

   protected:
    virtual return_t do_read_payload(const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write(binary_t& bin);

   private:
    critical_section _lock;
    std::list<std::pair<uint16, variant>> _params;
};

}  // namespace net
}  // namespace hotplace

#endif
