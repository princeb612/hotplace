/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   naive_udp_server_socket.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Plain UDP listening socket implementation for receiving and sending datagrams.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_NAIVE_NAIVEUDPSERVERSOCKET__
#define __HOTPLACE_SDK_NET_BASIC_NAIVE_NAIVEUDPSERVERSOCKET__

#include <hotplace/sdk/net/basic/server_socket.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   Plain UDP server socket.
 * @details Opens a SOCK_DGRAM endpoint. Unlike TCP, it does not accept per-client
 *          stream sockets; recvfrom()/sendto() carry peer addresses for each packet.
 * @sa      openssl_dtls_server_socket
 */
class HOTPLACE_NET_API naive_udp_server_socket : public server_socket {
   public:
    naive_udp_server_socket();
    virtual ~naive_udp_server_socket();

    /**
     * @brief   Create and bind the UDP listening endpoint.
     * @param[out] handle - (socket_context_t**)
     * @param[in] family - (unsigned int)
     * @param[in] port - (uint16)
     */
    virtual return_t open(socket_context_t** handle, unsigned int family, uint16 port);
    /**
     * @brief   Receive one datagram from the listening endpoint.
     * @param[in] handle - (socket_context_t*)
     * @param[in] mode - (int)
     * @param[out] ptr_data - (char*)
     * @param[in] size_data - (size_t)
     * @param[out] cbread - (size_t*)
     * @param[out] addr - (struct sockaddr*) receives the datagram peer address
     * @param[in,out] addrlen - (socklen_t*)
     */
    virtual return_t recvfrom(socket_context_t* handle, int mode, char* ptr_data, size_t size_data, size_t* cbread, struct sockaddr* addr, socklen_t* addrlen);
    /**
     * @brief   Send one datagram to the supplied peer address.
     * @param[in] handle - (socket_context_t*)
     * @param[in] ptr_data - (const char*)
     * @param[in] size_data - (size_t)
     * @param[out] cbsent - (size_t*)
     * @param[in] addr - (const struct sockaddr*)
     * @param[in] addrlen - (socklen_t)
     */
    virtual return_t sendto(socket_context_t* handle, const char* ptr_data, size_t size_data, size_t* cbsent, const struct sockaddr* addr, socklen_t addrlen);

    /**
     * @override
     * @return SOCK_DGRAM, identifying this socket as a UDP datagram socket.
     */
    virtual int socket_type() const;

    virtual uint32 get_scheme() const;
};

}  // namespace net
}  // namespace hotplace

#endif
