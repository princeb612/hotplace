/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   naive_tcp_client_socket.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Plain TCP client socket using the platform stream-socket API.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_NAIVE_NAIVETCPCLIENTSOCKET__
#define __HOTPLACE_SDK_NET_BASIC_NAIVE_NAIVETCPCLIENTSOCKET__

#include <hotplace/sdk/net/basic/client_socket.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   Plain TCP client socket.
 * @details Provides a connected SOCK_STREAM transport without TLS record protection.
 *          Use send() and read()/more() for application data, then close the socket.
 * @example
 *          auto cli = new naive_tcp_client_socket;
 *          char buffer[4096] = {};
 *          size_t cbsent = 0, cbread = 0;
 *          return_t ret = cli->connect(host, port, 1);
 *          if (errorcode_t::success == ret) {
 *              ret = cli->send(message, message_size, &cbsent);
 *              if (errorcode_t::success == ret) {
 *                  ret = cli->read(buffer, sizeof(buffer), &cbread);
 *                  // Process each returned chunk. Continue only while more_data is reported.
 *                  while ((errorcode_t::success == ret) || (errorcode_t::more_data == ret)) {
 *                      // consume(buffer, cbread);
 *                      if (errorcode_t::more_data != ret) break;
 *                      ret = cli->more(buffer, sizeof(buffer), &cbread);
 *                  }
 *              }
 *              cli->close();
 *          }
 *          cli->release();
 */
class HOTPLACE_NET_API naive_tcp_client_socket : public client_socket {
   public:
    naive_tcp_client_socket();
    virtual ~naive_tcp_client_socket();

    /**
     * @brief Connect to an IPv4 or IPv6 TCP endpoint.
     */
    virtual return_t connect(const char* address, uint16 port, uint32 timeout);
    /**
     * @brief Close the connected TCP socket.
     */
    virtual return_t close();

    virtual return_t read(char* ptr_data, size_t size_data, size_t* cbread);
    virtual return_t more(char* ptr_data, size_t size_data, size_t* cbread);
    virtual return_t send(const char* ptr_data, size_t size_data, size_t* cbsent);

    virtual int socket_type() const;
    virtual socket_t get_socket() const;

    virtual uint32 get_scheme() const;

   protected:
   private:
    socket_t _fd;
};

}  // namespace net
}  // namespace hotplace

#endif
