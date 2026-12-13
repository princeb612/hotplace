/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   openssl_tls_client_socket.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TCP client socket implementation that establishes TLS and exposes
 *         decrypted application reads and encrypted application writes.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_OPENSSL_OPENSSLTLSCLIENTSOCKET__
#define __HOTPLACE_SDK_NET_BASIC_OPENSSL_OPENSSLTLSCLIENTSOCKET__

#include <hotplace/sdk/net/basic/naive/naive_tcp_client_socket.hpp>  // naive_tcp_client_socket
#include <hotplace/sdk/net/basic/openssl/openssl_tls.hpp>
#include <hotplace/sdk/net/basic/openssl/openssl_tls_context.hpp>

namespace hotplace {
namespace net {

/**
 * @brief OpenSSL-backed TLS client socket.
 * @details Uses an openssl_tls engine supplied by the caller. connect() establishes
 *          the TCP transport and TLS session; read()/more() return application bytes,
 *          while send() protects and transmits them.
 * @example
 *          openssl_tls_client_socket client(tls);
 *          return_t ret = client.connect(host, port, timeout);
 *          if (errorcode_t::success == ret) {
 *              ret = client.send(message, message_size, &sent);
 *              client.close();
 *          }
 */
class HOTPLACE_NET_API openssl_tls_client_socket : public client_socket {
   public:
    openssl_tls_client_socket(openssl_tls* tls);
    virtual ~openssl_tls_client_socket();

    /** @brief Establish the TCP connection and complete the TLS client handshake. */
    virtual return_t connect(const char* address, uint16 port, uint32 timeout);
    virtual return_t close();

    /** @brief Read decrypted application bytes from the TLS session. */
    virtual return_t read(char* ptr_data, size_t size_data, size_t* cbread);
    /** @brief Continue reading a response reported as more_data by read(). */
    virtual return_t more(char* ptr_data, size_t size_data, size_t* cbread);
    /** @brief Encrypt and send application bytes through the TLS session. */
    virtual return_t send(const char* ptr_data, size_t size_data, size_t* cbsent);

    virtual bool support_tls() const;
    virtual int socket_type() const;
    virtual socket_t get_socket() const;

    virtual uint32 get_scheme() const;

   protected:
   private:
    openssl_tls* _tls;
    socket_context_t* _handle;
};

}  // namespace net
}  // namespace hotplace

#endif
