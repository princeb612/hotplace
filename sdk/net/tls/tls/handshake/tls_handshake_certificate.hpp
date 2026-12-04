/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_certificate.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKECERTIFICATE__
#define __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKECERTIFICATE__

#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>

namespace hotplace {
namespace net {

/**
 * @brief TLS Certificate handshake message for server or client identity.
 *
 * Encodes and consumes the certificate list using the TLS-version-specific
 * body layout. TLS 1.3 additionally carries request_context and per-certificate
 * extensions; the explicit empty-certificate option is restricted to a
 * client's post-handshake-authentication response.
 * @remarks
 *          RFC 5246 7.4.2.  Server Certificate
 *          RFC 5246 7.4.6.  Client Certificate
 * @example
 *          tls_record_handshake record(session);
 *          auto handshake = new tls_handshake_certificate(session);
 *          handshake->set(from_server, certfile, keyfile);
 *
 *          record.get_handshakes().add(handshake);
 *          record.write(from_server, packet);
 */
class HOTPLACE_NET_API tls_handshake_certificate : public tls_handshake {
   public:
    tls_handshake_certificate(tls_session* session);
    virtual ~tls_handshake_certificate();

    const binary_t& get_request_context() const;
    void set_request_context(const binary_t& context);

    // Explicitly encode an empty client Certificate for TLS 1.3 PHA decline.
    void set_empty_certificate(bool empty = true);

   protected:
    virtual return_t do_preprocess(tls_direction_t dir, tls_io_operation_t opdir);
    virtual return_t do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size);
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    binary_t _request_context;
    bool _certificate_present = false;
    bool _empty_certificate = false;
};

}  // namespace net
}  // namespace hotplace

#endif
