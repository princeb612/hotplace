/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   trial_tls_server_socket.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Trial TLS stream server implementation built on the shared TCP server
 *         socket and the Trial secure-prosumer/session pipeline.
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
     * @brief   Create a per-connection TLS session and run its server handshake.
     * @param[out] handle - (socket_context_t**)
     * @param[in] cli_socket - (socket_t)
     */
    virtual return_t tls_accept(socket_context_t** handle, socket_t cli_socket);
    virtual return_t tls_accept_fails(socket_t socket);
    /**
     * @brief   Stop or cancel a pending TLS accept operation.
     */
    virtual return_t tls_stop_accept();
    /**
     * @brief   Read decrypted application bytes from the per-connection secure prosumer.
     * @param[in] handle - (socket_context_t*)
     * @param[in] mode - (int)
     * @param[out] ptr_data - (char*)
     * @param[in] size_data - (size_t)
     * @param[out] cbread - (size_t*)
     */
    virtual return_t read(socket_context_t* handle, int mode, char* ptr_data, size_t size_data, size_t* cbread);
    /**
     * @brief   Protect and send application bytes through the Trial TLS session.
     * @param[in] handle - (socket_context_t*)
     * @param[in] ptr_data - (const char*)
     * @param[in] size_data - (size_t)
     * @param[out] cbsent - (size_t*)
     */
    virtual return_t send(socket_context_t* handle, const char* ptr_data, size_t size_data, size_t* cbsent);
    virtual return_t prepare_send(socket_context_t* handle, const char* ptr_data, size_t size_data, size_t* cbprepared);
    virtual return_t flush_send(socket_context_t* handle, bool* drained);

    // Issue and send a protected TLS 1.3 NewSessionTicket after the handshake completes.
    /** @brief Issue and send a protected TLS 1.3 NewSessionTicket after handshake completion. */
    return_t issue_new_session_ticket(socket_context_t* handle);

    // Send a protected TLS 1.3 post-handshake CertificateRequest over this connection.
    /** @brief Send a protected TLS 1.3 post-handshake CertificateRequest on this connection. */
    return_t request_post_handshake_auth(socket_context_t* handle, const binary_t& request_context,
                                         std::function<return_t(tls_handshake_certificate_request*)> configure);

    /**
     * @override
     * @return True; this server socket supports TLS.
     */
    virtual bool support_tls() const;

    /** @brief Return the configured transport wait timeout in milliseconds. */
    uint32 get_wto() const;
    /** @brief Access the secure-prosumer that bridges socket I/O and TLS records. */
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
    return_t send_wire_data(socket_context_t* handle, const binary_t& wire);
    return_t send_application_data(socket_context_t* handle, const char* ptr_data, size_t size_data, size_t* cbaccepted, bool prepare_only);
};

}  // namespace net
}  // namespace hotplace

#endif
