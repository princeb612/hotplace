/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   trial_tls_client_socket.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Trial TLS stream client with ticket resumption, serialized send/close,
 *         and explicit TLS 1.3 post-handshake authentication helpers.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_TRIAL_TRIALTLSCLIENTSOCKET__
#define __HOTPLACE_SDK_NET_BASIC_TRIAL_TRIALTLSCLIENTSOCKET__

#include <hotplace/sdk/net/basic/trial/secure_client_socket.hpp>
#include <memory>

namespace hotplace {
namespace net {

/**
 * @brief TLS stream client with ticket resumption and post-handshake helpers.
 *
 * Owns the client-side send serialization and TLS 1.2 ticket store, and can
 * initialize a fresh connection from a source session's resumption state.
 * The explicit PHA methods send either an authenticated Certificate response
 * or an empty Certificate decline; close() serializes shutdown with sends.
 * @example
 *          trial_tls_client_socket client(tls1_3);
 *          char buffer[4096] = {};
 *          size_t sent = 0, received = 0;
 *          return_t ret = client.connect(host, port, timeout);
 *          if (errorcode_t::success == ret) {
 *              ret = client.send(message, message_size, &sent);
 *              if (errorcode_t::success == ret) {
 *                  ret = client.read(buffer, sizeof(buffer), &received);
 *                  while (errorcode_t::more_data == ret) {
 *                      // consume(buffer, received);
 *                      ret = client.more(buffer, sizeof(buffer), &received);
 *                  }
 *              }
 *              client.close();
 *          }
 */
class HOTPLACE_NET_API trial_tls_client_socket : public secure_client_socket {
   public:
    trial_tls_client_socket(tls_version_t spec = tls1_3);
    // Start a new TLS connection with only the source session's resumption-ticket cache.
    trial_tls_client_socket(const tls_session& resumption_source, tls_version_t spec = tls1_3);
    virtual ~trial_tls_client_socket();

    /** @brief Serialize application sends with TLS record protection. */
    virtual return_t send(const char* ptr_data, size_t size_data, size_t* cbsent);
    // Send a protected TLS 1.3 authenticated post-handshake Certificate response.
    /** @brief Send a protected TLS 1.3 authenticated PHA Certificate response. */
    return_t authenticate_post_handshake_auth(const binary_t& request_context);
    // Send an empty TLS 1.3 PHA Certificate response when declining client authentication.
    /** @brief Send an empty TLS 1.3 PHA Certificate response to decline authentication. */
    return_t decline_post_handshake_auth(const binary_t& request_context);
    /** @brief Serialize transport shutdown with pending sends and close the session. */
    virtual return_t close() override;

    virtual int socket_type() const;

    virtual uint32 get_scheme() const;

   protected:
    virtual return_t do_send(binary_t& bin);

   private:
    return_t retire_transport();

    critical_section _send_lock;
    std::shared_ptr<tls12_resumption_ticket_store> _tls12_ticket_store;
};

}  // namespace net
}  // namespace hotplace

#endif
