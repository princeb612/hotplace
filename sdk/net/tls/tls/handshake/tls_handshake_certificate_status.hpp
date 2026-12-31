/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_certificate_status.hpp
 * @desc   TLS 1.2 CertificateStatus handshake-message codec.
 */
#ifndef __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_CERTIFICATESTATUS__
#define __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_CERTIFICATESTATUS__

#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>

namespace hotplace {
namespace net {

/**
 * @brief TLS 1.2 OCSP CertificateStatus message carrying one opaque DER response.
 * @details The application validator owns OCSP semantic validation on receipt.
 */
class HOTPLACE_NET_API tls_handshake_certificate_status : public tls_handshake {
   public:
    explicit tls_handshake_certificate_status(tls_session* session);
    virtual ~tls_handshake_certificate_status();

   protected:
    virtual return_t do_preprocess(tls_direction_t dir, tls_io_operation_t opdir);
    virtual return_t do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size);
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);
};

}  // namespace net
}  // namespace hotplace
#endif
