/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   openssl_tls.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   OpenSSL TLS/DTLS engine that creates per-socket contexts, performs
 *         handshakes, and moves application data through OpenSSL BIO/SSL I/O.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_OPENSSL_OPENSSLTLS__
#define __HOTPLACE_SDK_NET_BASIC_OPENSSL_OPENSSLTLS__

#include <hotplace/sdk/base/system/shared_instance.hpp>
#include <hotplace/sdk/net/basic/openssl/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief OpenSSL TLS/DTLS engine.
 * @details This class owns or references an SSL_CTX and creates socket_context_t
 *          objects for individual connections. The higher-level openssl_tls_client_socket
 *          and openssl_tls_server_socket classes adapt this engine to the Net socket API.
 * @example
 *      // Use the socket wrapper when application code needs the client_socket interface.
 *      openssl_tls_context context(tlscontext_flag_tls);
 *      openssl_tls tls(&context);
 *      openssl_tls_client_socket client(&tls);
 *      char buffer[4096] = {};
 *      size_t sent = 0, received = 0;
 *      return_t ret = client.connect(host, port, timeout);
 *      if (errorcode_t::success == ret) {
 *          ret = client.send(message, message_size, &sent);
 *          if (errorcode_t::success == ret) {
 *              ret = client.read(buffer, sizeof(buffer), &received);
 *              while (errorcode_t::more_data == ret) {
 *                  // consume(buffer, received);
 *                  ret = client.more(buffer, sizeof(buffer), &received);
 *              }
 *          }
 *          client.close();
 *      }
 */
class HOTPLACE_NET_API openssl_tls {
   public:
    openssl_tls(SSL_CTX* sslctx);
    openssl_tls(openssl_tls_context* cert);
    ~openssl_tls();

    /**
     * @brief   Create a TLS socket context for an existing socket.
     * @param[out] handle - (socket_context_t**)
     * @param[in] sock - (socket_t)
     * @param[in] flags - (uint32 optional) see socket_context_flag_t
     * @return  error code (see error.hpp)
     */
    return_t tls_open(socket_context_t** handle, socket_t sock, uint32 flags = 0);
    /**
     * @brief   Create a DTLS socket context for an existing datagram socket.
     * @param[out] handle - (socket_context_t**)
     * @param[in] sock - (socket_t) listen socket
     * @param[in] flags - (uint32 optional) see socket_context_flag_t
     * @return  error code (see error.hpp)
     */
    return_t dtls_open(socket_context_t** handle, socket_t sock, uint32 flags = 0);
    /**
     * @brief   Complete TLS/DTLS shutdown and release the socket context.
     * @param[in] handle - (socket_context_t*)
     * @return  error code (see error.hpp)
     */
    return_t close(socket_context_t* handle);

    /**
     * @brief   Create a TCP socket, connect to the remote endpoint, and initialize its TLS context.
     * @param[out] handle - (socket_context_t**)
     * @param[in] type - (int)
     * @param[in] addr - (const char*)
     * @param[in] port - (uint16)
     * @param[in] wtoseconds - (uint32 optional) seconds
     * @return  error code (see error.hpp)
     * @remarks set closesocket_ondestroy flag
     */
    return_t connect(socket_context_t** handle, int type, const char* addr, uint16 port, uint32 wtoseconds = NET_DEFAULT_TIMEOUT);
    /**
     * @brief   Initialize a TLS client context on a caller-owned connected socket using a host and port.
     * @param[out] handle - (socket_context_t**)
     * @param[in] sock - (socket_t)
     * @param[in] address - (const char*)
     * @param[in] port - (uint16)
     * @param[in] wtoseconds - (uint32 optional) seconds
     * @return  error code (see error.hpp)
     * @remarks do not set closesocket_ondestroy flag
     */
    return_t connectto(socket_context_t** handle, socket_t sock, const char* address, uint16 port, uint32 wtoseconds = NET_DEFAULT_TIMEOUT);
    /**
     * @brief   Initialize a TLS client context on a caller-owned connected socket using a sockaddr.
     * @param[out] handle - (socket_context_t**)
     * @param[in] sock - (socket_t)
     * @param[in] addr - (const sockaddr*)
     * @param[in] addrlen - (socklen_t)
     * @param[in] wtoseconds - (uint32 optional) seconds
     * @return  error code (see error.hpp)
     * @remarks do not set closesocket_ondestroy flag
     */
    return_t connectto(socket_context_t** handle, socket_t sock, const sockaddr* addr, socklen_t addrlen, uint32 wtoseconds = NET_DEFAULT_TIMEOUT);
    /**
     * @brief   Accept an already-connected TCP socket and complete the TLS server handshake.
     * @param[out] handle - (socket_context_t**)
     * @param[in] sock - (socket_t) Socket accepted for the TLS handshake.
     * @return  error code (see error.hpp)
     * @remarks 연결된 소켓에 대해 handshake 를 진행한다.
     *
     *          cli_socket = accept (...);
     *          // RFC 8446 The Transport Layer Security (TLS) Protocol Version 1.3
     *          // RFC 5246 The Transport Layer Security (TLS) Protocol Version 1.2
     *          // RFC 4346 The Transport Layer Security (TLS) Protocol Version 1.1
     *          ret = ssl->tls_handshake (handle, cli_socket); // handshake
     */
    return_t tls_handshake(socket_context_t** handle, socket_t sock);

    /**
     * @brief   Complete a server TLS handshake while preserving the raw accepted socket on failure.
     * @param[out] handle - (socket_context_t**)
     * @param[in] sock - (socket_t) Socket accepted for the TLS handshake.
     * @param[in] preserve_socket_on_failure - (bool) leave the raw descriptor open for the server adapter's tls_accept_fails() callback.
     * @return  error code (see error.hpp)
     */
    return_t tls_handshake(socket_context_t** handle, socket_t sock, bool preserve_socket_on_failure);
    /**
     * @brief   Complete the DTLS server handshake for a peer address.
     * @param[in] handle - (socket_context_t*)
     * @param[in] addr - (sockaddr* optional)
     * @param[in] addrlen - (socklen_t)
     * @return  error code (see error.hpp)
     * @remarks
     *
     *          // RFC 9147 The Datagram Transport Layer Security (DTLS) Protocol Version 1.3
     *          // RFC 6347 Datagram Transport Layer Security Version 1.2
     *          // RFC 4347 Datagram Transport Layer Security
     *
     *          // handshake with cookie
     *          SSL_CTX_set_cookie_generate_cb(sslctx, set_cookie_generate_callback_routine);
     *          SSL_CTX_set_cookie_verify_cb(sslctx, set_cookie_verify_callback_routine);
     *          BIO_ADDR* bio_addr = BIO_ADDR_new();
     *          DTLSv1_listen(ssl, bio_addr);
     *          BIO_ADDR_free(bio_addr);
     *
     *          // cf. without SSL_CTX_set_cookie_generate_cb, SSL_CTX_set_cookie_verify_cb
     *			SSL_set_accept_state(ssl);
     *			SSL_do_handshake(ssl);
     *
     */
    return_t dtls_handshake(socket_context_t* handle, sockaddr* addr, socklen_t addrlen);

    /**
     * @brief   Attach the appropriate memory or datagram BIO pair to a socket context.
     * @param[in] handle - (socket_context_t*)
     * @param[in] type - (int) 0 BIO_s_mem, 1 BIO_s_datagram
     * @return  error code (see error.hpp)
     */
    return_t set_tls_io(socket_context_t* handle, int type);

    /**
     * @brief   Read TLS application data or advance the selected BIO/socket receive stage.
     * @param[in] handle - (socket_context_t*)
     * @param[in] mode - (int) see tls_io_flag_t (2 recv 1 BIO_write 0 SSL_read)
     * @param[in] buffer - (void*)
     * @param[in] buffer_size - (size_t)
     * @param[out] size_read - (size_t*)
     * @return  error code (see error.hpp)
     */
    return_t read(socket_context_t* handle, int mode, void* buffer, size_t buffer_size, size_t* size_read);
    /**
     * @brief   Receive and decrypt one DTLS datagram while preserving the peer address.
     * @param[in] handle - (socket_context_t*)
     * @param[in] mode - (int)
     * @param[in] buffer - (void*)
     * @param[in] buffer_size - (size_t)
     * @param[out] size_read - (size_t*)
     * @param[out] addr - (struct sockaddr*)
     * @param[in] addrlen - (socklen_t*)
     * @return  error code (see error.hpp)
     */
    return_t recvfrom(socket_context_t* handle, int mode, void* buffer, size_t buffer_size, size_t* size_read, struct sockaddr* addr, socklen_t* addrlen);

    /**
     * @brief   Send application data through the selected SSL/BIO/socket pipeline.
     * @param[in] handle - (socket_context_t*)
     * @param[in] data - (const char*)
     * @param[in] size_data - (size_t)
     * @param[out] size_sent - (size_t*)
     * @return  error code (see error.hpp)
     */
    return_t send(socket_context_t* handle, int mode, const char* data, size_t size_data, size_t* size_sent);
    /**
     * @brief Encrypt application bytes and retain generated ciphertext in the socket context FIFO.
     * @param[out] size_sent Number of plaintext bytes accepted by SSL_write().
     */
    return_t send_buffered(socket_context_t* handle, const char* data, size_t size_data, size_t* size_sent);
    /** Flush ciphertext previously retained by send_buffered(). */
    return_t flush_output(socket_context_t* handle, bool* drained);
    /**
     * @brief   Protect and send one datagram to the specified peer address.
     * @param[in] handle - (socket_context_t*)
     * @param[in] mode - (int)
     * @param[in] data - (const char*)
     * @param[in] size_data - (size_t)
     * @param[out] size_sent - (size_t*)
     * @param[in] addr - (const struct sockaddr*)
     * @param[in] addrlen - (socklen_t)
     * @return  error code (see error.hpp)
     */
    return_t sendto(socket_context_t* handle, int mode, const char* data, size_t size_data, size_t* size_sent, const struct sockaddr* addr, socklen_t addrlen);
    /**
     * @brief   Return the native socket associated with a socket context.
     * @param[in] handle - (socket_context_t*)
     */
    socket_t get_socket(socket_context_t* handle) const;

    int addref();
    int release();

    SSL_CTX* get();

   protected:
    /**
     * @brief   SSL_connect
     * @param[in] handle - (socket_context_t*)
     * @param[in] wto - (uint32)
     * @return  error code (see error.hpp)
     */
    return_t do_connect(socket_context_t* handle, uint32 wto);
    /**
     * @brief   dtls_handshake
     * @param[in] handle - (socket_context_t*)
     * @param[out] addr - (sockaddr*)
     * @param[in] addrlen - (socklen_t)
     * @return  error code (see error.hpp)
     */
    return_t do_dtls_listen(socket_context_t* handle, sockaddr* addr, socklen_t addrlen);
    /**
     * @brief   SSL_accept
     * @param[in] handle - (socket_context_t*)
     * @return  error code (see error.hpp)
     */
    return_t do_accept(socket_context_t* handle);

   private:
    SSL_CTX* _ctx;
    t_shared_reference<openssl_tls> _shared;
};

}  // namespace net
}  // namespace hotplace

#endif
