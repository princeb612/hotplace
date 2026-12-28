/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_signature_algorithms_cert.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS signature_algorithms_cert extension codec for certificate-chain signatures.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONSIGNATUREALGORITHMSCERT__
#define __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONSIGNATUREALGORITHMSCERT__

#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>

namespace hotplace {
namespace net {

/**
 * @brief SignatureScheme vector used to constrain certificate-chain signatures.
 *
 * This list is distinct from signature_algorithms, which constrains CertificateVerify.
 * When the extension is absent, protection_context applies the RFC-defined fallback
 * to the corresponding signature_algorithms offer.
 */
class HOTPLACE_NET_API tls_extension_signature_algorithms_cert : public tls_extension {
   public:
    tls_extension_signature_algorithms_cert(tls_handshake* handshake);
    virtual ~tls_extension_signature_algorithms_cert();

    /** @brief Append a certificate SignatureScheme registry value. */
    tls_extension_signature_algorithms_cert& add(tls_sigscheme_t code);
    /** @brief Append a certificate SignatureScheme by its registered name. */
    tls_extension_signature_algorithms_cert& add(const std::string& name);

    /** @brief Clear the configured or parsed certificate SignatureScheme list. */
    void clear();
    /** @brief Return the currently configured or parsed certificate SignatureScheme values. */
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
