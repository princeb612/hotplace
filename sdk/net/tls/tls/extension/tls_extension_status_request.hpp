/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_status_request.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Parser for the ClientHello status_request extension used to request
 *         certificate-status information such as OCSP stapling.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONSTATUSREQUEST__
#define __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONSTATUSREQUEST__

#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>

namespace hotplace {
namespace net {

/**
 * @brief CertificateStatusRequest (OCSP stapling) extension parser.
 *
 * Exposes the certificate status type, responder-ID list bytes, and request
 * extension bytes from the ClientHello request. TLS 1.2 uses the RFC 6066
 * ServerHello acknowledgement and CertificateStatus message; TLS 1.3 carries
 * the stapled response in the leaf CertificateEntry extension.
 * @example
 *          uint8 status_type = request.get_cert_status_type();
 *          const binary_t& responders = request.get_responderid_info();
 */
class HOTPLACE_NET_API tls_extension_status_request : public tls_extension {
   public:
    tls_extension_status_request(tls_handshake* handshake);
    virtual ~tls_extension_status_request();

    /** @brief Return the certificate-status type identifier from the request. */
    uint8 get_cert_status_type() const;
    /** @brief Set the opaque responder-ID list bytes retained by the parser. */
    void set_responderid_info(const binary_t& info);
    /** @brief Return the encoded responder-ID list bytes. */
    const binary_t& get_responderid_info() const;
    /** @brief Set the opaque request-extension bytes. */
    void set_request_ext_info(const binary_t& info);
    /** @brief Return the encoded request-extension bytes. */
    const binary_t& get_request_ext_info() const;

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    uint8 _cert_status_type;
    binary_t _responderid_info;
    binary_t _request_ext_info;
};

}  // namespace net
}  // namespace hotplace

#endif
