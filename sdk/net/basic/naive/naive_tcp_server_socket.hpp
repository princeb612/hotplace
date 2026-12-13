/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   naive_tcp_server_socket.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Plain TCP listening socket implementation using the platform stream-socket API.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_NAIVE_NAIVETCPSERVERSOCKET__
#define __HOTPLACE_SDK_NET_BASIC_NAIVE_NAIVETCPSERVERSOCKET__

#include <hotplace/sdk/net/basic/server_socket.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   Plain TCP server socket.
 * @details Opens a SOCK_STREAM listening endpoint, accepts connected client sockets,
 *          and provides unencrypted read/send operations for each accepted context.
 * @sa      openssl_tls_server_socket, trial_tls_server_socket
 */
class HOTPLACE_NET_API naive_tcp_server_socket : public server_socket {
   public:
    naive_tcp_server_socket();
    virtual ~naive_tcp_server_socket();

    /**
     * @brief   Create, bind, and listen on the requested TCP address family and port.
     * @param[out] handle - (socket_context_t**)
     * @param[in] family - (unsigned int)
     * @param[in] port - (uint16)
     */
    virtual return_t open(socket_context_t** handle, unsigned int family, uint16 port);

    /**
     * @brief   Accept a client connection from the listening socket.
     * @param[out] client_socket - (socket_t*)
     * @param[in] listen_socket - (socket_t)
     * @param[out] addr - (struct sockaddr*)
     * @param[in,out] addrlen - (socklen_t*)
     */
    virtual return_t accept(socket_t* client_socket, socket_t listen_socket, struct sockaddr* addr, socklen_t* addrlen);
    /**
     * @brief   Read bytes from an accepted TCP client context.
     * @param[in] handle - (socket_context_t*)
     * @param[in] mode - (int)
     * @param[out] ptr_data - (char*)
     * @param[in] size_data - (size_t)
     * @param[out] cbread - (size_t*)
     */
    virtual return_t read(socket_context_t* handle, int mode, char* ptr_data, size_t size_data, size_t* cbread);
    /**
     * @brief   Send bytes to an accepted TCP client context.
     * @param[in] handle - (socket_context_t*)
     * @param[in] ptr_data - (const char*)
     * @param[in] size_data - (size_t)
     * @param[out] cbsent - (size_t*)
     */
    virtual return_t send(socket_context_t* handle, const char* ptr_data, size_t size_data, size_t* cbsent);

    /**
     * @override
     * @return SOCK_STREAM, identifying this socket as a TCP stream socket.
     */
    virtual int socket_type() const;

    virtual uint32 get_scheme() const;

   protected:
};

}  // namespace net
}  // namespace hotplace

#endif
