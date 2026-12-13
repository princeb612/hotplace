/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_compress_certificate.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   RFC 8879 Certificate Compression extension codec for the ordered list
 *         of certificate-compression algorithms offered by an endpoint.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONCOMPRESSCERTIFICATE__
#define __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONCOMPRESSCERTIFICATE__

#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>

namespace hotplace {
namespace net {

/**
 * @brief compress_certificate extension and supported compression algorithms.
 *
 * Maintains the ordered list of 16-bit algorithm identifiers offered for
 * Certificate message compression. Numeric add() values are serialized as
 * the one-byte-length-prefixed algorithm vector; clear() removes the offer.
 * @example
 *          tls_extension_compress_certificate extension(handshake);
 *          extension.add("zlib").add("brotli");
 */
class HOTPLACE_NET_API tls_extension_compress_certificate : public tls_extension {
   public:
    tls_extension_compress_certificate(tls_handshake* handshake);
    virtual ~tls_extension_compress_certificate();

    /** @brief Append an algorithm using its numeric registry identifier. */
    tls_extension_compress_certificate& add(uint16 code);
    /** @brief Append an algorithm using its registered name. */
    tls_extension_compress_certificate& add(const std::string& name);

    /** @brief Remove all configured compression algorithms. */
    void clear();

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    std::list<uint16> _algorithms;
};

}  // namespace net
}  // namespace hotplace

#endif
