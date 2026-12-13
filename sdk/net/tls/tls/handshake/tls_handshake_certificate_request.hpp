/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_certificate_request.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS 1.3 CertificateRequest handshake-message codec for requesting
 *         client authentication during the main handshake or post-handshake.
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKECERTIFICATEREQUEST__
#define __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKECERTIFICATEREQUEST__

#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>

namespace hotplace {
namespace net {

/**
 * @brief TLS 1.3 CertificateRequest handshake message.
 *
 * Carries a request context and extension vector, including the required
 * signature_algorithms extension. The context is empty in the main handshake;
 * post-handshake requests are correlated with their Certificate response by
 * the connection's request-context state.
 * @example
 *          binary_t random_request_context, packet;  // caller supplies a unique random PHA context
 *          auto request = new tls_handshake_certificate_request(session);
 *          request->set_request_context(random_request_context);
 *          auto algorithms = new tls_extension_signature_algorithms(request);
 *          algorithms->add("rsa_pss_rsae_sha256");
 *          request->get_extensions().add(algorithms);
 *          tls_record_application_data record(session);  // TLS 1.3 protected handshake content
 *          binary_t packet;
 *          record.get_handshakes().add(request);
 *          record.write(from_server, packet);
 */
class HOTPLACE_NET_API tls_handshake_certificate_request : public tls_handshake {
   public:
    tls_handshake_certificate_request(tls_session* session);
    virtual ~tls_handshake_certificate_request();

    /** @brief Return the request context used to correlate the peer's Certificate response. */
    const binary_t& get_request_context() const;
    /**
     * Set the TLS 1.3 CertificateRequest context.
     *
     * The main-handshake context MUST be empty. For post-handshake
     * authentication, the context MUST be unique within the connection and
     * the server SHOULD make it unpredictable to the client (RFC 8446
     * Section 4.3.2 / RFC 9846 Section 4.4.2). The caller should therefore
     * supply cryptographically random bytes and retain the value to correlate
     * the peer's Certificate response. Empty post-handshake contexts remain
     * accepted for protocol interoperability; they do not satisfy the
     * unpredictability recommendation.
     */
    void set_request_context(const binary_t& context);

   protected:
    virtual return_t do_preprocess(tls_direction_t dir, tls_io_operation_t opdir);
    virtual return_t do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size);
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    binary_t _request_context;
};

}  // namespace net
}  // namespace hotplace

#endif
