/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   openssl_tls_server_socket.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/nostd/exception.hpp>
#include <hotplace/sdk/crypto/basic/openssl_sdk.hpp>
#include <hotplace/sdk/net/basic/openssl/openssl_tls_server_socket.hpp>

namespace hotplace {
namespace net {

openssl_tls_server_socket::openssl_tls_server_socket(openssl_tls* tls) : naive_tcp_server_socket(), _tls(tls) {
    if (nullptr == tls) {
        throw exception(errorcode_t::not_specified);
    }
    tls->addref();
}

openssl_tls_server_socket::~openssl_tls_server_socket() { _tls->release(); }

return_t openssl_tls_server_socket::tls_accept(socket_context_t** handle, socket_t cli_socket) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        ret = _tls->tls_handshake(handle, cli_socket, true); /* server owns raw-socket close after failure */
        if (errorcode_t::success != ret) {
            __leave2;
        }
    }
    __finally2 {}
    return ret;
}

return_t openssl_tls_server_socket::tls_accept_fails(socket_t socket) { return close_socket(socket, true, 0); }

return_t openssl_tls_server_socket::tls_stop_accept() {
    return_t ret = errorcode_t::success;
    openssl_thread_end();  // ssl23_accept memory leak, call for each thread
    return ret;
}

return_t openssl_tls_server_socket::read(socket_context_t* handle, int mode, char* ptr_data, size_t size_data, size_t* cbread) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == _tls) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        ret = _tls->read(handle, mode, ptr_data, size_data, cbread);
    }
    __finally2 {}
    return ret;
}

return_t openssl_tls_server_socket::send(socket_context_t* handle, const char* ptr_data, size_t size_data, size_t* cbsent) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == _tls) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        ret = _tls->send_buffered(handle, ptr_data, size_data, cbsent);
        if ((errorcode_t::success != ret) && (nullptr != cbsent) && (0 != *cbsent) && (nullptr != handle) && (INVALID_SOCKET != handle->fd)) {
#if defined __linux__
            ::shutdown(handle->fd, SHUT_RDWR);
#elif defined _WIN32 || defined _WIN64
            ::shutdown(handle->fd, SD_BOTH);
#endif
        }
    }
    __finally2 {}
    return ret;
}

return_t openssl_tls_server_socket::prepare_send(socket_context_t* handle, const char* ptr_data, size_t size_data, size_t* cbprepared) {
    if (nullptr != cbprepared) {
        *cbprepared = 0;
    }
    if ((nullptr == handle) || (nullptr == ptr_data && 0 != size_data)) {
        return errorcode_t::invalid_parameter;
    }
    if (nullptr == _tls) {
        return errorcode_t::invalid_context;
    }

    // send_buffered() commits TLS record state and appends ciphertext to the
    // adapter-owned wire FIFO; unlike flush_send(), it performs no socket I/O.
    return_t ret = _tls->send_buffered(handle, ptr_data, size_data, cbprepared);
    if ((errorcode_t::success != ret) && (nullptr != cbprepared) && (0 != *cbprepared) && (INVALID_SOCKET != handle->fd)) {
#if defined __linux__
        ::shutdown(handle->fd, SHUT_RDWR);
#elif defined _WIN32 || defined _WIN64
        ::shutdown(handle->fd, SD_BOTH);
#endif
    }
    return ret;
}

return_t openssl_tls_server_socket::flush_send(socket_context_t* handle, bool* drained) {
    if (nullptr == _tls) {
        return errorcode_t::invalid_context;
    }
    return_t ret = _tls->flush_output(handle, drained);
    if ((errorcode_t::success != ret) && (nullptr != handle) && (INVALID_SOCKET != handle->fd)) {
#if defined __linux__
        ::shutdown(handle->fd, SHUT_RDWR);
#elif defined _WIN32 || defined _WIN64
        ::shutdown(handle->fd, SD_BOTH);
#endif
    }
    return ret;
}

bool openssl_tls_server_socket::support_tls() const { return true; }

openssl_tls* openssl_tls_server_socket::get_openssl_tls() { return _tls; }

int openssl_tls_server_socket::addref() { return basic_socket::addref(); }

int openssl_tls_server_socket::release() { return basic_socket::release(); }

uint32 openssl_tls_server_socket::get_scheme() const { return socket_scheme_tls | socket_scheme_openssl | socket_scheme_server; }

}  // namespace net
}  // namespace hotplace
