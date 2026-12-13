/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   naive_udp_client_socket.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Plain UDP client socket using the platform datagram-socket API.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_NAIVE_NAIVEUDPCLIENTSOCKET__
#define __HOTPLACE_SDK_NET_BASIC_NAIVE_NAIVEUDPCLIENTSOCKET__

#include <hotplace/sdk/net/basic/client_socket.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   Plain UDP client socket.
 * @details Opens a datagram endpoint and exchanges individual packets with explicit
 *          peer addresses. UDP does not provide a connection-oriented byte stream.
 * @example
 *          auto cli = new naive_udp_client_socket;
 *          sockaddr_storage_t peer = {};
 *          char buffer[2048] = {};
 *          size_t cbsent = 0, cbread = 0;
 *          socklen_t peer_size = sizeof(peer);
 *          return_t ret = cli->open(&peer, host, port);
 *          if (errorcode_t::success == ret) {
 *              ret = cli->sendto(message, message_size, &cbsent,
 *                                reinterpret_cast<const sockaddr*>(&peer), peer_size);
 *              if (errorcode_t::success == ret) {
 *                  ret = cli->recvfrom(buffer, sizeof(buffer), &cbread,
 *                                      reinterpret_cast<sockaddr*>(&peer), &peer_size);
 *                  if (errorcode_t::success == ret) {
 *                      // consume_datagram(buffer, cbread);
 *                  }
 *              }
 *              cli->close();
 *          }
 *          cli->release();
 */
class HOTPLACE_NET_API naive_udp_client_socket : public client_socket {
   public:
    naive_udp_client_socket();
    virtual ~naive_udp_client_socket();

    /** @brief Resolve and store the remote UDP endpoint for subsequent datagram I/O. */
    virtual return_t open(sockaddr_storage_t* sa, const char* address, uint16 port);
    virtual return_t close();

    /** @brief Receive one datagram and report its source address. */
    virtual return_t recvfrom(char* ptr_data, size_t size_data, size_t* cbread, struct sockaddr* addr, socklen_t* addrlen);
    /** @brief Send one datagram to the specified destination address. */
    virtual return_t sendto(const char* ptr_data, size_t size_data, size_t* cbsent, const struct sockaddr* addr, socklen_t addrlen);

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
