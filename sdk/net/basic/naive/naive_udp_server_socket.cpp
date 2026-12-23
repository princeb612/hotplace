/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   naive_udp_server_socket.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/net/basic/naive/naive_udp_server_socket.hpp>
#if defined __linux__
#include <errno.h>
#endif

namespace hotplace {
namespace net {

naive_udp_server_socket::naive_udp_server_socket() : server_socket() {}

naive_udp_server_socket::~naive_udp_server_socket() {}

return_t naive_udp_server_socket::open(socket_context_t** handle, unsigned int family, uint16 port) {
    return_t ret = errorcode_t::success;
    socket_context_t* context = nullptr;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        socket_t sock = INVALID_SOCKET;
        ret = create_listener(1, &family, &sock, IPPROTO_UDP, port);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        // The listener owns the native socket; Datagram Session wrappers only borrow its descriptor.
        context = new socket_context_t(sock, closesocket_ondestroy);
        *handle = context;
    }
    __finally2 {}
    return ret;
}

return_t naive_udp_server_socket::recvfrom(socket_context_t* handle, int mode, char* ptr_data, size_t size_data, size_t* cbread, struct sockaddr* addr,
                                           socklen_t* addrlen) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto sock = handle->fd;

        uint32 flags = 0;
        if (peek_msg & mode) {
            flags |= MSG_PEEK;
        }
#if defined __linux__
        /*
         * epoll may deliver the same level-triggered UDP readiness to more
         * than one Producer. A later callback can therefore observe a stale
         * readiness after another Producer has consumed the datagram.
         * Never let that callback block while holding the Session/admission
         * locks: an empty nonblocking receive is simply no work to dispatch.
         */
        flags |= MSG_DONTWAIT;
        int ret_recv = ::recvfrom(sock, ptr_data, size_data, flags, addr, addrlen);
#elif defined _WIN32 || defined _WIN64
        int ret_recv = ::recvfrom(sock, ptr_data, (int)size_data, flags, addr, addrlen);
#endif
        if (-1 == ret_recv) {
#if defined __linux__
            int error = errno;
            if ((EAGAIN == error) || (EWOULDBLOCK == error)) {
                ret = errorcode_t::empty;
            } else {
                ret = get_lasterror(error);
            }
#else
            ret = get_lasterror(ret_recv);
#endif
        }
        /*
         * recvfrom() returning zero is a valid zero-length UDP Datagram.
         * Unlike a stream recv(), it does not mean the peer has closed.
         */
        if (nullptr != cbread) {
            *cbread = (errorcode_t::success == ret) ? ret_recv : 0;
        }
    }
    __finally2 {
        // do something
    }
    return ret;
}

return_t naive_udp_server_socket::sendto(socket_context_t* handle, const char* ptr_data, size_t size_data, size_t* cbsent, const struct sockaddr* addr,
                                         socklen_t addrlen) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto sock = handle->fd;

#if defined __linux__
        int ret_send = ::sendto(sock, ptr_data, size_data, 0, addr, addrlen);
#elif defined _WIN32 || defined _WIN64
        int ret_send = ::sendto(sock, ptr_data, (int)size_data, 0, addr, addrlen);
#endif
        if (-1 == ret_send) {
            ret = get_lasterror(ret_send);
        } else if (0 == ret_send) {
            //
        }
    }
    __finally2 {
        // do something
    }
    return ret;
}

int naive_udp_server_socket::socket_type() const { return SOCK_DGRAM; }

uint32 naive_udp_server_socket::get_scheme() const { return socket_scheme_udp | socket_scheme_server; }

}  // namespace net
}  // namespace hotplace
