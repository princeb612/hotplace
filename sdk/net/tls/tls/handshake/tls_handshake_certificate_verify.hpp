/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_certificate_verify.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS CertificateVerify handshake-message codec for signing or verifying
 *         the transcript with the identity selected for the peer.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKECERTIFICATEVERIFY__
#define __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKECERTIFICATEVERIFY__

#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>

namespace hotplace {
namespace net {

/**
 * @brief CertificateVerify handshake authentication message.
 *
 * Signs or verifies the handshake transcript using the private key or public
 * key associated with the peer certificate. TLS 1.3 applies the role-specific
 * CertificateVerify context string and validates the selected scheme against
 * the applicable signature-algorithm offer, including the active PHA request.
 * @remarks
 *          RFC 5246 7.4.8.  Certificate Verify
 * @example
 *          tls_record_application_data record(session);  // TLS 1.3 protected handshake content
 *          auto handshake = new tls_handshake_certificate_verify(session);
 *
 *          record.get_handshakes().add(handshake);
 *          binary_t bin;
 *          record.write(from_server, bin);
 */
class HOTPLACE_NET_API tls_handshake_certificate_verify : public tls_handshake {
   public:
    tls_handshake_certificate_verify(tls_session* session);
    virtual ~tls_handshake_certificate_verify();

   protected:
    virtual return_t do_preprocess(tls_direction_t dir, tls_io_operation_t opdir);
    virtual return_t do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size);
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

    return_t sign_certverify(const EVP_PKEY* pkey, tls_direction_t dir, tls_sigscheme_t& scheme, binary_t& signature);
    return_t verify_certverify(const EVP_PKEY* pkey, tls_direction_t dir, tls_sigscheme_t scheme, const binary_t& signature);
};

}  // namespace net
}  // namespace hotplace

#endif
