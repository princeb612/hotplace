/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   secure_client_socket.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Shared client-side base for Trial secure transports, owning the TLS session
 *         and connecting transport events to secure record processing.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_TRIAL_SECURECLIENTSOCKET__
#define __HOTPLACE_SDK_NET_BASIC_TRIAL_SECURECLIENTSOCKET__

#include <hotplace/sdk/net/basic/trial/client_socket_prosumer.hpp>
#include <hotplace/sdk/net/basic/trial/secure_prosumer.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>
#include <memory>

namespace hotplace {
namespace net {

struct tls_session_releaser {
    void operator()(tls_session* session) const {
        if (nullptr != session) {
            session->release();
        }
    }
};

using tls_session_ptr = std::unique_ptr<tls_session, tls_session_releaser>;

/**
 * @brief Client-side secure transport base used by the trial TLS sockets.
 *
 * Owns a TLS session and secure_prosumer, drives the client handshake through
 * tls_composer, and routes received transport bytes into TLS record processing.
 * Derived socket types provide the actual wire send operation and transport
 * kind; the session-taking constructor adopts a fresh session.
 */
class HOTPLACE_NET_API secure_client_socket : public client_socket_prosumer {
   public:
    virtual ~secure_client_socket();

    /** @brief Access the TLS/DTLS session owned by this secure client socket. */
    tls_session* get_session();
    /** @brief Return the configured TLS/DTLS protocol version. */
    tls_version_t get_version();
    virtual bool support_tls() const;
    /** @brief Access the secure-prosumer that queues decrypted application data. */
    secure_prosumer* get_secure_prosumer();

   protected:
    secure_client_socket(tls_version_t spec = tls1_2);
    // Takes ownership of a fresh session supplied by a derived client constructor.
    secure_client_socket(tls_version_t spec, tls_session_ptr session);

    virtual return_t do_handshake();
    virtual return_t do_read(char* ptr_data, size_t size_data, size_t* cbread, struct sockaddr* addr, socklen_t* addrlen);
    virtual return_t do_secure();
    virtual return_t do_shutdown();
    virtual return_t do_transport_disconnect();
    virtual return_t do_send(binary_t& bin);

    tls_session_ptr _session;
    tls_version_t _spec;

    secure_prosumer _secure;
};

}  // namespace net
}  // namespace hotplace

#endif
