/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_ec_point_formats.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Legacy EC point-format extension codec for the point-format vector
 *         defined by RFC 8422.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONECPOINTFORMATS__
#define __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONECPOINTFORMATS__

#include <hotplace/sdk/base/nostd/binary.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Legacy EC point-format list extension (RFC 8422).
 *
 * Parses the peer's one-byte format vector and adds its values to the
 * protection context. Serialization follows the current policy of emitting
 * only the uncompressed point format when it was configured.
 */
class HOTPLACE_NET_API tls_extension_ec_point_formats : public tls_extension {
   public:
    tls_extension_ec_point_formats(tls_handshake* handshake);
    virtual ~tls_extension_ec_point_formats();

    /**
     *  add("uncompressed") or add(0)
     */
    /** @brief Add a point-format registry value. */
    tls_extension_ec_point_formats& add(uint8 code);
    /** @brief Add a point format by its registry name. */
    tls_extension_ec_point_formats& add(const std::string& name);

    /** @brief Clear the configured point-format list. */
    void clear();

   protected:
    virtual return_t do_postprocess(tls_direction_t dir);
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    std::list<uint8> _ec_point_formats;
};

}  // namespace net
}  // namespace hotplace

#endif
