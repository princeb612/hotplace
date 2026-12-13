/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   client_socket.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Common client-side socket operations shared by TCP, UDP, TLS, and DTLS clients.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_CLIENTSOCKET__
#define __HOTPLACE_SDK_NET_BASIC_CLIENTSOCKET__

#include <hotplace/sdk/net/basic/basic_socket.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   Common client-side socket interface.
 * @details Concrete client classes provide the transport and backend implementation.
 *          Use connect()/read()/send() for stream transports and open()/recvfrom()/sendto()
 *          for datagram transports. The returned byte counts are written through the
 *          corresponding output parameters.
 * @sa
 *          TCP - naive_tcp_client_socket
 *          UDP - naive_udp_client_socket
 *          TLS - openssl_tls_client_socket, trial_tls_client_socket
 *          DTLS - openssl_dtls_client_socket, trial_dtls_client_socket
 */
class HOTPLACE_NET_API client_socket : public basic_socket {
   public:
    virtual ~client_socket();

    /**
     * @brief   Establish a connection to a remote endpoint.
     * @details Used by connection-oriented client implementations such as TCP and TLS.
     * @param[in] address - (const char*)
     * @param[in] port - (uint16)
     * @param[in] timeout - (uint32)
     */
    virtual return_t connect(const char* address, uint16 port, uint32 timeout);
    /**
     * @brief   Prepare a remote endpoint for datagram communication.
     * @details Resolves the address and fills the caller-provided socket address structure.
     * @param[out] sa - (sockaddr_storage_t*)
     * @param[in] address - (const char*)
     * @param[in] port - (uint16)
     */
    virtual return_t open(sockaddr_storage_t* sa, const char* address, uint16 port);
    /**
     * @brief   close
     */
    virtual return_t close();

    /**
     * @brief   Read data from a connected stream socket.
     * @details The implementation may return more_data when additional bytes remain;
     *          call more() to continue reading that pending data.
     * @param[out] ptr_data - (char*)
     * @param[in] size_data - (size_t)
     * @param[out] cbread - (size_t*)
     */
    virtual return_t read(char* ptr_data, size_t size_data, size_t* cbread);
    /**
     * @brief   Continue reading data reported by read() as more_data.
     * @param[out] ptr_data - (char*)
     * @param[in] size_data - (size_t)
     * @param[out] cbread - (size_t*)
     */
    virtual return_t more(char* ptr_data, size_t size_data, size_t* cbread);
    /**
     * @brief   Send data on a connected stream socket.
     * @param[in] ptr_data - (const char*)
     * @param[in] size_data - (size_t)
     * @param[out] cbsent - (size_t*)
     */
    virtual return_t send(const char* ptr_data, size_t size_data, size_t* cbsent);

    /**
     * @brief   Receive one datagram and report its source address.
     * @param[out] ptr_data - (char*)
     * @param[in] size_data - (size_t)
     * @param[out] cbread - (size_t*)
     * @param[out] addr - (struct sockaddr*)
     * @param[in,out] addrlen - (socklen_t*)
     */
    virtual return_t recvfrom(char* ptr_data, size_t size_data, size_t* cbread, struct sockaddr* addr, socklen_t* addrlen);
    /**
     * @brief   Send one datagram to the specified destination address.
     * @param[in] ptr_data - (const char*)
     * @param[in] size_data - (size_t)
     * @param[out] cbsent - (size_t*)
     * @param[in] addr - (const struct sockaddr*)
     * @param[in] addrlen - (socklen_t)
     */
    virtual return_t sendto(const char* ptr_data, size_t size_data, size_t* cbsent, const struct sockaddr* addr, socklen_t addrlen);

    /** @brief Return the native socket descriptor/handle, or the implementation's invalid value when closed. */
    virtual socket_t get_socket() const;
    /** @brief Set the wait timeout in milliseconds used by client I/O operations. */
    void set_wto(uint32 milliseconds);
    /** @brief Return the configured client I/O wait timeout in milliseconds. */
    uint32 get_wto() const;

   protected:
    client_socket();

   private:
    uint32 _wto;
};

}  // namespace net
}  // namespace hotplace

#endif
