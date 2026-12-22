/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   openssl_tls_server_socket.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TCP server socket implementation that performs TLS handshakes and
 *         protects application reads and writes through the OpenSSL backend.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_OPENSSL_OPENSSLTLSSERVERSOCKET__
#define __HOTPLACE_SDK_NET_BASIC_OPENSSL_OPENSSLTLSSERVERSOCKET__

#include <hotplace/sdk/net/basic/naive/naive_tcp_server_socket.hpp>  // naive_tcp_server_socket
#include <hotplace/sdk/net/basic/openssl/openssl_tls.hpp>
#include <hotplace/sdk/net/basic/openssl/openssl_tls_context.hpp>

namespace hotplace {
namespace net {

/**
 * @brief OpenSSL-backed TLS server socket.
 * @details Extends the plain TCP server socket with TLS accept, record processing,
 *          and protected application I/O. The server_socket_adapter selects and
 *          manages this implementation when the OpenSSL backend is requested.
 * @example
 *          server_socket_builder builder;
 *          server_socket* socket = builder.set(socket_scheme_tls | socket_scheme_openssl)
 *                                        .set_certificate("server.crt", "server.key")
 *                                        .build();
 */
class HOTPLACE_NET_API openssl_tls_server_socket : public naive_tcp_server_socket {
   public:
    openssl_tls_server_socket(openssl_tls* tls);
    virtual ~openssl_tls_server_socket();

    /**
     * @brief   Create the TLS context and complete the server handshake for an accepted TCP socket.
     * @param[out] handle - (socket_context_t**)
     * @param[in] cli_socket - (socket_t)
     */
    virtual return_t tls_accept(socket_context_t** handle, socket_t cli_socket);
    virtual return_t tls_accept_fails(socket_t socket);
    /**
     * @brief   Interrupt or stop a pending TLS accept operation.
     */
    virtual return_t tls_stop_accept();
    /**
     * @brief   Read decrypted application data from the TLS connection.
     * @param[in] handle - (socket_context_t*)
     * @param[in] mode - (int)
     * @param[out] ptr_data - (char*)
     * @param[in] size_data - (size_t)
     * @param[out] cbread - (size_t*)
     */
    virtual return_t read(socket_context_t* handle, int mode, char* ptr_data, size_t size_data, size_t* cbread);
    /**
     * @brief   Encrypt and send application data on the TLS connection.
     * @param[in] handle - (socket_context_t*)
     * @param[in] ptr_data - (const char*)
     * @param[in] size_data - (size_t)
     * @param[out] cbsent - (size_t*)
     */
    virtual return_t send(socket_context_t* handle, const char* ptr_data, size_t size_data, size_t* cbsent);
    virtual return_t prepare_send(socket_context_t* handle, const char* ptr_data, size_t size_data, size_t* cbprepared);
    virtual return_t flush_send(socket_context_t* handle, bool* drained);

    /**
     * @override
     * @return True; this server socket supports TLS.
     */
    virtual bool support_tls() const;

    /** @brief Access the OpenSSL TLS context/engine associated with this socket. */
    openssl_tls* get_openssl_tls();

    virtual int addref();
    virtual int release();

    virtual uint32 get_scheme() const;

   protected:
   private:
    openssl_tls* _tls;
};

}  // namespace net
}  // namespace hotplace

#endif
