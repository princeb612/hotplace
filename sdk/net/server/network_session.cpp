/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   network_session.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/net/basic/openssl/types.hpp>
#include <hotplace/sdk/net/basic/server_socket.hpp>
#include <hotplace/sdk/net/server/network_server.hpp>
#include <hotplace/sdk/net/server/network_session.hpp>
#include <hotplace/sdk/net/tls/tls_protection.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

network_session::network_session(server_socket* serversocket, const sockaddr_storage_t* addr) : _http2_session(nullptr), _retiring(false), _io_pending_count(0) {
    _shared.make_share(this);
    if (addr) {
        memcpy(&_session.netsock.cli_addr, addr, sizeof(sockaddr_storage_t));
    }
    serversocket->addref();
    _session.svr_socket = serversocket;
}

network_session::~network_session() {
    if (_http2_session) {
        delete _http2_session;
    }
    if (_session.netsock.event_handle) {
        get_server_socket()->close(_session.netsock.event_handle);
        _session.netsock.event_handle = nullptr;
    }
    get_server_socket()->release();
}

return_t network_session::connected(handle_t event_socket, sockaddr_storage_t* sockaddr, socket_context_t* socket_handle) {
    return_t ret = errorcode_t::success;

    _session.netsock.event_handle = socket_handle;
    memcpy(&(_session.netsock.cli_addr), sockaddr, sizeof(sockaddr_storage_t));
    return ret;
}

return_t network_session::udp_session_open(handle_t listen_sock) {
    return_t ret = errorcode_t::success;
    if (false == get_server_socket()->support_tls()) {
        _session.netsock.event_handle = new socket_context_t((socket_t)listen_sock, 0);
    }
    return ret;
}

return_t network_session::dtls_session_open(handle_t listen_sock) {
    return_t ret = errorcode_t::success;

    // memset(&(_session.netsock.cli_addr), 0, sizeof(sockaddr_storage_t));

    auto& event_handle = _session.netsock.event_handle;
    if (event_handle) {
        get_server_socket()->close(event_handle);
        event_handle = nullptr;
    }

    get_server_socket()->dtls_open(&_session.netsock.event_handle, (socket_t)listen_sock);

    return ret;
}

return_t network_session::dtls_session_open(handle_t listen_sock, const binary_t& cookie) {
    return_t ret = errorcode_t::success;

    ret = dtls_session_open(listen_sock);

    auto& event_handle = _session.netsock.event_handle;
    if (0 == (tls_using_openssl & event_handle->flags)) {
        // DTLS cookie (see tls_handshake_hello_verify_request)
        auto session = event_handle->handle.session;
        session->get_tls_protection().get_secrets().assign(tls_secret_t::dtls_cookie, cookie);
    }

    return ret;
}

return_t network_session::dtls_session_handshake() {
    return_t ret = errorcode_t::success;
    get_server_socket()->dtls_handshake(&_session);
    return ret;
}

return_t network_session::ready_to_read() {
    return_t ret = errorcode_t::success;

#if defined _WIN32 || defined _WIN64
    bool release_operation = false;
    {
        /* Serialize reuse of the Session's single embedded OVERLAPPED and buffer. */
        critical_section_guard guard(_lock);
        socket_context_t* socket_handle = _session.netsock.event_handle;
        if (_retiring || (nullptr == socket_handle) || (INVALID_SOCKET == socket_handle->fd)) {
            ret = errorcode_t::invalid_context;
        } else {
            /*
             * The IOCP completion key is a non-owning pointer. Pin the Session before
             * submission; the completion path releases this reference exactly once.
             */
            addref();
            ++_io_pending_count;

            int type = get_server_socket()->socket_type();
            socket_t sock = socket_handle->fd;
            WSABUF& wsabuf = _session.buf.wsabuf;
            OVERLAPPED& ov = _session.buf.overlapped;
            DWORD& flags = _session.buf.flags;
            int& addrlen = _session.buf.addrlen;

            memset(&ov, 0, sizeof(OVERLAPPED));
            flags = 0;
            addrlen = sizeof(sockaddr_storage_t);

            if (SOCK_STREAM == type) {
                if (SOCKET_ERROR == WSARecv(sock, &wsabuf, 1, nullptr, &flags, &ov, nullptr)) {
                    int error = WSAGetLastError();
                    if (WSA_IO_PENDING != error) {
                        ret = error;
                        --_io_pending_count;
                        release_operation = true;
                    }
                }
            } else if (SOCK_DGRAM == type) {
                if (get_server_socket()->support_tls()) {
                    /*
                     * DTLS first peeks the peer address. The flags and address length
                     * are members of netbuffer_t and remain valid until completion.
                     */
                    flags = MSG_PEEK;
                }
                if (SOCKET_ERROR == WSARecvFrom(sock, &wsabuf, 1, nullptr, &flags, (sockaddr*)&socket_info()->cli_addr, &addrlen, &ov, nullptr)) {
                    int error = WSAGetLastError();
                    if (WSA_IO_PENDING != error) {
                        ret = error;
                        --_io_pending_count;
                        release_operation = true;
                    }
                }
            } else {
                ret = errorcode_t::not_supported;
                --_io_pending_count;
                release_operation = true;
            }
        }
    }

    /* A synchronous submission failure has no completion packet to release the pin. */
    if (release_operation) {
        release();
    }
#endif
    return ret;
}

handle_t network_session::get_event_socket() {
    critical_section_guard guard(_lock);
    socket_context_t* socket_handle = _session.netsock.event_handle;
    return (nullptr == socket_handle) ? (handle_t)INVALID_SOCKET : (handle_t)socket_handle->fd;
}

void network_session::retire_socket_context(bool close_native_socket) {
    socket_context_t* retired_context = nullptr;
    {
        critical_section_guard guard(_lock);
        socket_context_t* socket_handle = _session.netsock.event_handle;
        if (socket_handle) {
            if (close_native_socket) {
#if defined _WIN32 || defined _WIN64
                /* Cancel pending receives on an accepted stream descriptor. */
                socket_handle->close_fd(true);
#endif
            } else {
                /*
                 * Datagram Session wrappers borrow the listener descriptor,
                 * which the listener owner has already closed. Invalidate the
                 * wrapper on every platform before adapter teardown so an
                 * OpenSSL DTLS context cannot SSL_shutdown() a stale,
                 * potentially reused descriptor.
                 */
                socket_handle->fd = INVALID_SOCKET;
            }
            if (0 == _io_pending_count) {
                retired_context = socket_handle;
                _session.netsock.event_handle = nullptr;
            }
        }
    }
    if (retired_context) {
        get_server_socket()->close(retired_context);
    }
}

void network_session::complete_io_operation() {
    socket_context_t* retired_context = nullptr;
    {
        critical_section_guard guard(_lock);
        if (_io_pending_count > 0) {
            --_io_pending_count;
        }
        if (_retiring && (0 == _io_pending_count) && _session.netsock.event_handle) {
            retired_context = _session.netsock.event_handle;
            _session.netsock.event_handle = nullptr;
        }
    }
    if (retired_context) {
        get_server_socket()->close(retired_context);
    }
    release();
}

return_t network_session::send(const char* data_ptr, size_t size_data) {
    return_t ret = errorcode_t::success;

    __try2 {
        critical_section_guard guard(_lock);
        if (_retiring || (nullptr == _session.netsock.event_handle) || (INVALID_SOCKET == _session.netsock.event_handle->fd)) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }
        if (nullptr == data_ptr) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        size_t cbsent = 0;
        ret = get_server_socket()->send(_session.netsock.event_handle, data_ptr, size_data, &cbsent);
    }
    __finally2 {}
    return ret;
}

return_t network_session::send(const byte_t* data_ptr, size_t size_data) { return send((char*)data_ptr, size_data); }

return_t network_session::sendto(const char* data_ptr, size_t size_data, sockaddr_storage_t* addr) {
    return_t ret = errorcode_t::success;

    __try2 {
        critical_section_guard guard(_lock);
        if (_retiring || (nullptr == _session.netsock.event_handle) || (INVALID_SOCKET == _session.netsock.event_handle->fd)) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }
        if (nullptr == data_ptr) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        size_t cbsent = 0;
        ret = get_server_socket()->sendto(_session.netsock.event_handle, data_ptr, size_data, &cbsent, (sockaddr*)addr, sizeof(sockaddr_storage_t));
    }
    __finally2 {}
    return ret;
}

return_t network_session::sendto(const byte_t* data_ptr, size_t size_data, sockaddr_storage_t* addr) { return sendto((char*)data_ptr, size_data, addr); }

netsocket_t* network_session::socket_info() { return _session.socket_info(); }

netbuffer_t* network_session::get_buffer() { return &_session.buf; }

#if defined _WIN32 || defined _WIN64
WSABUF* network_session::wsabuf_read() { return &_session.buf.wsabuf; }
#endif

network_stream* network_session::getstream() { return &_stream; }

network_stream* network_session::getrequest() { return &_request; }

int network_session::get_priority() const { return _session.priority; }

void network_session::set_priority(int priority) { _session.priority = priority; }

bool network_session::begin_retirement(bool close_native_socket) {
    critical_section_guard guard(_lock);
    if (_retiring) {
        return false;
    }
    _retiring = true;
    if (false == close_native_socket && _session.netsock.event_handle) {
        /*
         * Datagram Sessions borrow the listener descriptor. Invalidate the
         * wrapper at the retirement transition so an already-delivered IOCP
         * completion cannot destroy an OpenSSL DTLS context through a stale fd
         * before retire_socket_context() runs.
         */
        _session.netsock.event_handle->fd = INVALID_SOCKET;
    }
    return true;
}

int network_session::addref() { return _shared.addref(); }

int network_session::release() { return _shared.delref(); }

return_t network_session::produce(t_mlfq<network_session>* q, byte_t* buf_read, size_t size_buf_read, const sockaddr_storage_t* addr) {
    // const sockaddr_storage_t* addr
    // (epoll) nullptr
    // (iocp)  valid
    return_t ret = errorcode_t::success;
    critical_section_guard guard(_lock);

    __try2 {
        if (nullptr == q) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (_retiring) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

#if defined __linux__
        // read
        size_buf_read = _session.buf.buflen;
        buf_read = (byte_t*)_session.buf.buffer;
#elif defined _WIN32 || defined _WIN64
        // buf_read, size_buf_read transmitted
#endif

        int socktype = get_server_socket()->socket_type();
        bool is_stream = (SOCK_STREAM == socktype);
        if (is_stream) {
            ret = produce_stream(q, buf_read, size_buf_read, addr);
        } else {
            ret = produce_dgram(q, buf_read, size_buf_read, addr);
        }
    }
    __finally2 {}
    return ret;
}

return_t network_session::produce_stream(t_mlfq<network_session>* q, byte_t* buf_read, size_t size_buf_read, const sockaddr_storage_t* addr) {
    // const sockaddr_storage_t* addr
    // (epoll) nullptr
    // (iocp)  valid
    return_t ret = errorcode_t::success;
    critical_section_guard guard(_lock);

    __try2 {
        if (nullptr == q) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

#if defined __linux__
        // read
        size_buf_read = _session.buf.buflen;
        buf_read = (byte_t*)_session.buf.buffer;
#elif defined _WIN32 || defined _WIN64
        // buf_read, size_buf_read transmitted
#endif

        return_t result = errorcode_t::success;

        if (get_server_socket()->support_tls()) { /* TLS */
            size_t cbread = 0;
            bool data_ready = false;
            int mode = 0;
#if defined __linux__
            mode = tls_io_flag_t::read_epoll;
            ret = get_server_socket()->read(_session.netsock.event_handle, mode, (char*)buf_read, size_buf_read, &cbread);
#elif defined _WIN32 || defined _WIN64
            mode = tls_io_flag_t::read_iocp;
            ret = get_server_socket()->read(_session.netsock.event_handle, mode, (char*)buf_read, size_buf_read, nullptr);
#endif
            if (errorcode_t::success != ret) {
                __leave2;
            }

            while (true) {
                result = get_server_socket()->read(_session.netsock.event_handle, tls_io_flag_t::read_ssl_read, (char*)buf_read, size_buf_read, &cbread); /*SSL_read */
                if (errorcode_t::success == result || errorcode_t::more_data == result) {
                    getstream()->produce(buf_read, cbread);

                    data_ready = true;

#if defined DEBUG
                    if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
                        trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_produce, [&](basic_stream& dbs) -> void {
                            dbs << "[ns] read " << (socket_t)_session.netsock.get_event_socket() << "\n";
                            dump_memory(buf_read, cbread, &dbs, 16, 2, 0, dump_notrunc);
                        });
                    }
#endif
                } else {
                    break;
                }
            }

            if (data_ready) {
                q->push(get_priority(), this);
            }
        } else { /* wo TLS */
            size_t cbread = 0;
#if defined __linux__
            ret = get_server_socket()->read(_session.netsock.event_handle, 0, (char*)buf_read, size_buf_read, &cbread);
            if (errorcode_t::success == ret) {
                getstream()->produce(buf_read, cbread);
                q->push(get_priority(), this);
            }
#elif defined _WIN32 || defined _WIN64
            // udp client address
            cbread = size_buf_read;
            getstream()->produce(buf_read, size_buf_read);
            q->push(get_priority(), this);
#endif

#if defined DEBUG
            if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug) && (errorcode_t::success == ret)) {
                trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_produce, [&](basic_stream& dbs) -> void {
                    dbs << "[ns] read " << _session.netsock.get_event_socket() << "\n";
                    dump_memory(buf_read, cbread, &dbs, 16, 2, 0, dump_notrunc);
                });
            }
#endif
        }
    }
    __finally2 {}
    return ret;
}

return_t network_session::produce_dgram(t_mlfq<network_session>* q, byte_t* buf_read, size_t size_buf_read, const sockaddr_storage_t* addr) {
    // const sockaddr_storage_t* addr
    // (epoll) nullptr
    // (iocp)  valid
    return_t ret = errorcode_t::success;
    critical_section_guard guard(_lock);

    __try2 {
        if (nullptr == q) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

#if defined __linux__
        // read
        size_buf_read = _session.buf.buflen;
        buf_read = (byte_t*)_session.buf.buffer;
#elif defined _WIN32 || defined _WIN64
        // buf_read, size_buf_read transmitted
#endif
        auto event_handle = _session.netsock.event_handle;

        return_t result = errorcode_t::success;

        if (get_server_socket()->support_tls()) { /* TLS */
            __try2 {
                size_t cbread = 0;
                bool data_ready = false;

                sockaddr* sa = nullptr;
                socklen_t salen = sizeof(sockaddr_storage_t);
                // #if defined __linux__
                //                 sockaddr_storage_t sockstorage;
                //                 sa = (sockaddr*)&sockstorage;
                // #elif defined _WIN32 || defined _WIN64
                sa = (sockaddr*)addr;  // ready_to_read MSG_PEEK
                                       // #endif

                int mode = 0;
                if (tls_using_openssl & event_handle->flags) {
                    // openssl_dtls_server_socket
                    mode = tls_io_flag_t::read_ssl_read;
                } else {
                    // trial_dtls_server_socket
                    mode = read_bio_write | read_ssl_read | read_socket_recv;
                }
                result = get_server_socket()->recvfrom(event_handle, mode, (char*)buf_read, size_buf_read, &cbread, sa, &salen);
                if (errorcode_t::success == result || errorcode_t::more_data == result) {
                    getstream()->produce(buf_read, cbread, addr);

                    data_ready = true;

#if defined DEBUG
                    if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
                        trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_produce, [&](basic_stream& dbs) -> void {
                            dbs << "[ns] read " << (socket_t)_session.netsock.get_event_socket() << "\n";
                            dump_memory(buf_read, cbread, &dbs, 16, 2, 0, dump_notrunc);
                        });
                    }
#endif
                }

                if (data_ready) {
                    q->push(get_priority(), this);
                }
            }
            __finally2 {
                //
            }
        } else { /* wo TLS */
            size_t cbread = 0;
#if defined __linux__
            sockaddr_storage_t sa;
            socklen_t sa_size = sizeof(sa);
            ret = get_server_socket()->recvfrom(event_handle, 0, (char*)buf_read, size_buf_read, &cbread, (sockaddr*)&sa, &sa_size);
            if (errorcode_t::success == ret) {
                getstream()->produce(buf_read, cbread, &sa);
                q->push(get_priority(), this);
            }
#elif defined _WIN32 || defined _WIN64
            // udp client address
            cbread = size_buf_read;
            getstream()->produce(buf_read, size_buf_read, addr);
            q->push(get_priority(), this);
#endif

#if defined DEBUG
            if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug) && (errorcode_t::success == ret)) {
                trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_produce, [&](basic_stream& dbs) -> void {
                    dbs << "[ns] read " << (socket_t)_session.netsock.get_event_socket() << "\n";
                    dump_memory(buf_read, cbread, &dbs, 16, 2, 0, dump_notrunc);
                });
            }
#endif
        }
    }
    __finally2 {}
    return ret;
}

return_t network_session::consume(network_protocol_group* protocol_group, network_stream_data** ptr_network_stream_buffer) {
    return_t ret = errorcode_t::success;

    _request.read(protocol_group, &_stream);
    ret = _request.consume(ptr_network_stream_buffer);
    return ret;
}

server_socket* network_session::get_server_socket() { return _session.svr_socket; }

network_session_data* network_session::get_session_data() { return &_session_data; }

http2_session* network_session::get_http2_session() {
    if (nullptr == _http2_session) {
        critical_section_guard guard(_lock);
        if (nullptr == _http2_session) {
            _http2_session = new http2_session;
        }
    }
    return _http2_session;
}

return_t network_session::dgram_get_sockaddr(sockaddr_storage_t* addr) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == addr) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        socklen_t addrlen = sizeof(sockaddr_storage_t);
        size_t cbread = _session.buf.bin.size();
        int mode = read_socket_recv | peek_msg;
        ret = get_server_socket()->recvfrom(_session.netsock.event_handle, mode, _session.buf.bin.data(), _session.buf.bin.size(), &cbread, (sockaddr*)addr, &addrlen);
    }
    __finally2 {}
    return ret;
}

}  // namespace net
}  // namespace hotplace
