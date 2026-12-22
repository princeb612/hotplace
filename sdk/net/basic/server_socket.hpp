/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   server_socket.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Common server-side socket operations for listening, accepting clients,
 *         and performing stream or datagram I/O.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_SERVERSOCKET__
#define __HOTPLACE_SDK_NET_BASIC_SERVERSOCKET__

#include <hotplace/sdk/net/basic/basic_socket.hpp>

namespace hotplace {
namespace net {

class netstream_data;
class network_stream;

/**
 * @brief   Common server-side socket interface.
 * @details Concrete implementations provide the transport/backend. Stream servers
 *          open a listening endpoint and accept client sockets; datagram servers
 *          receive and send packets on the listening endpoint. TLS/DTLS implementations
 *          additionally expose handshake and secure I/O operations.
 * @sa
 *          naive_tcp_server_socket
 *          naive_udp_server_socket
 */
class HOTPLACE_NET_API server_socket : public basic_socket {
   public:
    virtual ~server_socket();

    /**
     * @brief   Open and bind a listening endpoint for the requested address family and port.
     * @param[out] handle - (socket_context_t**)
     * @param[in] family - (unsigned int)
     * @param[in] port - (uint16)
     */
    virtual return_t open(socket_context_t** handle, unsigned int family, uint16 port);
    /**
     * @brief   close
     * @param[in] handle - (socket_context_t*)
     */
    virtual return_t close(socket_context_t* handle);

    /**
     * @brief   Accept a stream client from the listening socket.
     * @param[out] client_socket - (socket_t*)
     * @param[in] listen_socket - (socket_t)
     * @param[out] addr - (struct sockaddr*)
     * @param[in,out] addrlen - (socklen_t*)
     */
    virtual return_t accept(socket_t* client_socket, socket_t listen_socket, struct sockaddr* addr, socklen_t* addrlen);
    /**
     * @brief   Create a DTLS session context over an existing datagram listening socket.
     * @param[out] handle - (socket_context_t**)
     * @param[in] listen_sock - (socket_t)
     */
    virtual return_t dtls_open(socket_context_t** handle, socket_t listen_sock);
    /**
     * @brief   Perform the DTLS handshake for the peer address.
     * @param[in] handle - (socket_context_t*)
     * @param[in] addr - (sockaddr*) peer address for the DTLS handshake
     * @param[in] addrlen - (socklen_t)
     */
    virtual return_t dtls_handshake(socket_context_t* handle, sockaddr* addr, socklen_t addrlen);
    virtual return_t dtls_handshake(netsession_t* sess);
    /**
     * @brief   Accept a TCP client and establish its TLS session.
     * @param[out] handle - (socket_context_t**)
     * @param[in] listen_socket - (socket_t)
     */
    virtual return_t tls_accept(socket_context_t** handle, socket_t listen_socket);
    /**
     * @brief   Close a socket after TLS accept failure or queued shutdown cancellation.
     * @param[in] socket - (socket_t) Raw accepted socket to close.
     * @remarks
     *          The server calls tls_accept_fails() exactly once for a failed
     *          tls_accept() or a queued TLS socket discarded during shutdown.
     *          The adapter must leave the raw accepted socket open until that
     *          callback, then close it there. This gives shutdown one stable
     *          owner while it interrupts an in-flight TLS accept with shutdown()
     *          and waits for the worker to finish.
     */
    virtual return_t tls_accept_fails(socket_t socket);
    /**
     * @brief   Stop or cancel a pending TLS accept operation.
     */
    virtual return_t tls_stop_accept();
    /**
     * @brief   Read application data from an accepted client context.
     * @param[in] handle - (socket_context_t*)
     * @param[in] mode - (int) see tls_io_flag_t
     * @param[out] ptr_data - (char*)
     * @param[in] size_data - (size_t)
     * @param[out] cbread - (size_t*)
     */
    virtual return_t read(socket_context_t* handle, int mode, char* ptr_data, size_t size_data, size_t* cbread);
    /** Feed received wire bytes into the selected Adapter. */
    virtual return_t read_wire(socket_context_t* handle, char* wire_data, size_t wire_size);
    /** Read cleartext produced by the selected TLS adapter after wire input has been fed. */
    virtual return_t read_cleartext(socket_context_t* handle, char* ptr_data, size_t size_data, size_t* cbread);
    /** Consume queued wire nodes and transfer Adapter-produced cleartext to Network Read. */
    return_t transfer_wire_read(socket_context_t* handle, netstream_data* wire_data, network_stream* target, char* cleartext_buffer, size_t cleartext_capacity,
                                bool* data_ready);
    /**
     * @brief   Receive a datagram and report the peer address.
     * @param[in] handle - (socket_context_t*)
     * @param[in] mode - (int) see tls_io_flag_t
     * @param[out] ptr_data - (char*)
     * @param[in] size_data - (size_t)
     * @param[out] cbread - (size_t*)
     * @param[out] addr - (struct sockaddr*) receives the datagram peer address
     * @param[in,out] addrlen - (socklen_t*)
     */
    virtual return_t recvfrom(socket_context_t* handle, int mode, char* ptr_data, size_t size_data, size_t* cbread, struct sockaddr* addr, socklen_t* addrlen);
    /**
     * @brief   Send application data through an accepted client context.
     * @param[in] handle - (socket_context_t*)
     * @param[in] ptr_data - (const char*)
     * @param[in] size_data - (size_t)
     * @param[out] cbsent - (size_t*)
     */
    virtual return_t send(socket_context_t* handle, const char* ptr_data, size_t size_data, size_t* cbsent);
    /**
     * @brief Prepare application bytes for native transport Send without socket I/O.
     * @details Secure adapters override this to produce their wire representation.
     *          Plain TCP sockets queue the bytes unchanged in the wire FIFO.
     */
    /** Prepare application bytes for native transport Send without socket I/O. */
    virtual return_t prepare_send(socket_context_t* handle, const char* ptr_data, size_t size_data, size_t* cbprepared);
    /**
     * @brief Flush serialized transport bytes retained in the socket's wire FIFO.
     * @param[in] handle - (socket_context_t*)
     * @param[out] drained - true when no wire bytes remain queued
     * @remarks Secure adapters flush ciphertext; plain TCP flushes unchanged payload bytes.
     */
    /** Flush serialized transport bytes retained in the socket's Wire FIFO. */
    virtual return_t flush_send(socket_context_t* handle, bool* drained);
    /**
     * @brief   Send a datagram to the specified peer address.
     * @param[in] handle - (socket_context_t*)
     * @param[in] ptr_data - (const char*)
     * @param[in] size_data - (size_t)
     * @param[out] cbsent - (size_t*)
     * @param[in] addr - (const struct sockaddr*)
     * @param[in] addrlen - (socklen_t)
     */
    virtual return_t sendto(socket_context_t* handle, const char* ptr_data, size_t size_data, size_t* cbsent, const struct sockaddr* addr, socklen_t addrlen);

   protected:
    server_socket();
};

}  // namespace net
}  // namespace hotplace

#endif
