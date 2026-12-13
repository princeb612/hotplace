/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_hello_verify_request.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   DTLS HelloVerifyRequest message codec for stateless cookie-based peer
 *         address validation before allocating full handshake state.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKEHELLOVERIFYREQUEST__
#define __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKEHELLOVERIFYREQUEST__

#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>

namespace hotplace {
namespace net {

/**
 * @brief DTLS HelloVerifyRequest message.
 *
 * Carries the server cookie used to validate return reachability before
 * proceeding with a DTLS handshake. The cookie is reflected in the client's
 * subsequent ClientHello; this message is distinct from TLS 1.3
 * HelloRetryRequest.
 * @example
 *          tls_record_handshake record(session);
 *          binary_t packet;
 *          auto verify = new tls_handshake_hello_verify_request(session);
 *          verify->set_cookie(cookie);
 *          record.get_handshakes().add(verify);
 *          record.write(from_server, packet);
 */
class HOTPLACE_NET_API tls_handshake_hello_verify_request : public tls_handshake {
   public:
    tls_handshake_hello_verify_request(tls_session* session);
    virtual ~tls_handshake_hello_verify_request();

    /** @brief Set the cookie returned to the client for its next ClientHello. */
    void set_cookie(const binary_t& cookie);
    /** @brief Move cookie bytes into the HelloVerifyRequest. */
    void set_cookie(binary_t&& cookie);
    /** @brief Return the cookie carried by this message. */
    const binary_t& get_cookie();

   protected:
    virtual return_t do_preprocess(tls_direction_t dir, tls_io_operation_t opdir);
    virtual return_t do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size);
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    binary_t _cookie;
};

}  // namespace net
}  // namespace hotplace

#endif
