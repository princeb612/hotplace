/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   trial_tls_server_socket.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_TRIAL_TRIALTLSSERVERSOCKET__
#define __HOTPLACE_SDK_NET_BASIC_TRIAL_TRIALTLSSERVERSOCKET__

#include <functional>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/net/basic/naive/naive_tcp_server_socket.hpp>  // naive_tcp_server_socket
#include <hotplace/sdk/net/basic/trial/secure_prosumer.hpp>
#include <hotplace/sdk/net/basic/trial/types.hpp>
#include <hotplace/sdk/net/tls/tls/types.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

class tls_handshake_certificate_request;

/**
 * @brief TLS stream server with per-connection secure-prosumer state.
 *
 * Creates TLS sessions for accepted sockets, configures version bounds and
 * handshake status callbacks, and routes received records and application
 * data through secure_prosumer. It also exposes protected TLS 1.3 ticket
 * issuance and post-handshake client-authentication requests.
 */
class HOTPLACE_NET_API trial_tls_server_socket : public naive_tcp_server_socket {
   public:
    trial_tls_server_socket(tls_version_t minspec = tls1_2, tls_version_t maxspec = tls1_3);
    virtual ~trial_tls_server_socket();

    /** Select whether accepted sessions discard key-schedule intermediates after Finished. */
    void set_lightweight_session(bool enabled);

    /**
     * @brief   tls accept
     * @param   socket_context_t** handle [out]
     * @param   socket_t cli_socket [in]
     */
    virtual return_t tls_accept(socket_context_t** handle, socket_t cli_socket);
    virtual return_t tls_accept_fails(socket_t socket);
    /**
     * @brief   tls_stop_accept
     */
    virtual return_t tls_stop_accept();
    /**
     * @brief   read
     * @param   socket_context_t* handle [in]
     * @param   int mode [in]
     * @param   char* ptr_data [out]
     * @param   size_t size_data [in]
     * @param   size_t* cbread [out]
     */
    virtual return_t read(socket_context_t* handle, int mode, char* ptr_data, size_t size_data, size_t* cbread);
    /**
     * @brief   send
     * @param   socket_context_t* handle [in]
     * @param   const char* ptr_data [out]
     * @param   size_t size_data [in]
     * @param   size_t* cbsent [out]
     */
    virtual return_t send(socket_context_t* handle, const char* ptr_data, size_t size_data, size_t* cbsent);

    // Issue and send a protected TLS 1.3 NewSessionTicket after the handshake completes.
    return_t issue_new_session_ticket(socket_context_t* handle);

    // Send a protected TLS 1.3 post-handshake CertificateRequest over this connection.
    return_t request_post_handshake_auth(socket_context_t* handle, const binary_t& request_context,
                                         std::function<return_t(tls_handshake_certificate_request*)> configure);

    /**
     * @override
     * @return  return true
     */
    virtual bool support_tls() const;

    uint32 get_wto() const;
    secure_prosumer* get_secure_prosumer();

    virtual uint32 get_scheme() const;

   protected:
   private:
    secure_prosumer _secure;
    tls_version_t _minspec;
    tls_version_t _maxspec;
    std::shared_ptr<tls13_resumption_ticket_store> _tls13_ticket_store;
    std::shared_ptr<tls12_resumption_ticket_store> _tls12_ticket_store;
    bool _lightweight_session;
    return_t retire_transport(socket_context_t* handle);
};

}  // namespace net
}  // namespace hotplace

#endif
