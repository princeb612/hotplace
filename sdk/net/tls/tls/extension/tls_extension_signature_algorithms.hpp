/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_signature_algorithms.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS signature_algorithms extension codec for peer SignatureScheme offers
 *         and CertificateRequest signature constraints.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONSIGNATUREALGORITHMS__
#define __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONSIGNATUREALGORITHMS__

#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>

namespace hotplace {
namespace net {

/**
 * @brief SignatureScheme vector used to constrain handshake signatures.
 *
 * Parses and serializes the two-byte algorithm vector and transfers the
 * received values into the protection context. The context is selected by
 * the parent message: ClientHello updates peer signature capabilities, while
 * CertificateRequest records the algorithms requested for that response.
 * @remarks
 *          RFC 5246 7.4.1.4.1. Signature Algorithms
 * @example
 *          tls_extension_signature_algorithms algorithms(handshake);
 *          algorithms.add(signature_scheme);
 */
class HOTPLACE_NET_API tls_extension_signature_algorithms : public tls_extension {
   public:
    tls_extension_signature_algorithms(tls_handshake* handshake);
    virtual ~tls_extension_signature_algorithms();

    /** @brief Append a SignatureScheme registry value. */
    tls_extension_signature_algorithms& add(tls_sigscheme_t code);
    /** @brief Append a SignatureScheme by its registered name. */
    tls_extension_signature_algorithms& add(const std::string& name);

    /** @brief Clear the configured SignatureScheme list. */
    void clear();
    /** @brief Return the currently configured or parsed SignatureScheme values. */
    const std::list<tls_sigscheme_t>& get_algorithms() const;

   protected:
    virtual return_t do_postprocess(tls_direction_t dir);
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    std::list<tls_sigscheme_t> _algorithms;
};

}  // namespace net
}  // namespace hotplace

#endif
