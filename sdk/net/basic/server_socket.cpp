/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   server_socket.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/net/basic/server_socket.hpp>
#include <hotplace/sdk/net/server/network_stream.hpp>
#include <hotplace/sdk/net/server/network_wire_stream.hpp>
#include <new>
#include <utility>

namespace hotplace {
namespace net {

server_socket::server_socket() {}

server_socket::~server_socket() {}

return_t server_socket::open(socket_context_t** handle, unsigned int family, uint16 port) { return errorcode_t::do_nothing; }

return_t server_socket::close(socket_context_t* handle) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        delete handle;
    }
    __finally2 {}
    return ret;
}

return_t server_socket::accept(socket_t* client_socket, socket_t listen_socket, struct sockaddr* addr, socklen_t* addrlen) { return errorcode_t::do_nothing; }

return_t server_socket::dtls_open(socket_context_t** handle, socket_t listen_socket) { return errorcode_t::do_nothing; }

return_t server_socket::dtls_handshake(socket_context_t* handle, sockaddr* addr, socklen_t addrlen) { return errorcode_t::do_nothing; }

return_t server_socket::dtls_handshake(netsession_t* sess) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == sess) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        auto event_handle = sess->netsock.event_handle;
        auto& addr = sess->netsock.cli_addr;
        ret = dtls_handshake(event_handle, (sockaddr*)&addr, sizeof(addr));
    }
    __finally2 {}
    return ret;
}

return_t server_socket::tls_accept(socket_context_t** handle, socket_t listen_socket) { return errorcode_t::do_nothing; }

return_t server_socket::tls_accept_fails(socket_t socket) { return close_socket(socket, true, 0); }

return_t server_socket::tls_stop_accept() { return errorcode_t::do_nothing; }

return_t server_socket::read(socket_context_t* handle, int mode, char* ptr_data, size_t size_data, size_t* cbread) { return errorcode_t::do_nothing; }

return_t server_socket::read_wire(socket_context_t* handle, char* wire_data, size_t wire_size) {
    if ((nullptr == handle) || (nullptr == wire_data && 0 != wire_size)) {
        return errorcode_t::invalid_parameter;
    }
    if (false == support_tls()) {
        return errorcode_t::invalid_context;
    }
    /* Trial consumes the supplied length through cbread; OpenSSL ignores it for BIO input. */
    size_t cbfed = wire_size;
    return read(handle, tls_io_flag_t::read_bio_write, wire_data, wire_size, &cbfed);
}

return_t server_socket::transfer_wire_read(socket_context_t* handle, netstream_data* wire_data, network_stream* target, char* cleartext_buffer, size_t cleartext_capacity,
                                           bool* data_ready) {
    if ((nullptr == target) || (nullptr == data_ready)) {
        return errorcode_t::invalid_parameter;
    }
    if (support_tls() && (nullptr == handle)) {
        return errorcode_t::invalid_parameter;
    }
    if (support_tls() && (nullptr == cleartext_buffer || 0 == cleartext_capacity)) {
        return errorcode_t::invalid_parameter;
    }
    *data_ready = false;
    return_t ret = errorcode_t::success;
    while (nullptr != wire_data) {
        netstream_data* current = wire_data;
        wire_data = wire_data->next();
        if (support_tls()) {
#if defined DEBUG
            if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
                trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_consume, [&](basic_stream& dbs) -> void {
                    dbs << "[tls] wire input " << (socket_t)handle->fd << " size=" << current->size() << "\n";
                    dump_memory(current->content(), current->size(), &dbs, 16, 2, 0, dump_notrunc);
                });
            }
#endif
            ret = read_wire(handle, (char*)current->content(), current->size());
            if (errorcode_t::success == ret) {
                while (true) {
                    size_t cbread = 0;
                    return_t read_ret = read_cleartext(handle, cleartext_buffer, cleartext_capacity, &cbread);
#if defined DEBUG
                    if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
                        trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_consume, [&](basic_stream& dbs) -> void {
                            dbs << "[tls] cleartext read " << (socket_t)handle->fd << " result=" << (int)read_ret << " size=" << cbread << "\n";
                            if (cbread > 0) {
                                dump_memory((const byte_t*)cleartext_buffer, cbread, &dbs, 16, 2, 0, dump_notrunc);
                            }
                        });
                    }
#endif
                    if ((errorcode_t::success == read_ret || errorcode_t::more_data == read_ret) && cbread > 0) {
                        ret = target->get_read_queue().produce((byte_t*)cleartext_buffer, cbread);
                        if (errorcode_t::success != ret) break;
                        *data_ready = true;
#if defined DEBUG
                        if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
                            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_consume, [&](basic_stream& dbs) -> void {
                                dbs << "[ns] network input queued " << (socket_t)handle->fd << " size=" << cbread << "\n";
                                dump_memory((const byte_t*)cleartext_buffer, cbread, &dbs, 16, 2, 0, dump_notrunc);
                            });
                        }
#endif
                    } else if ((errorcode_t::empty == read_ret) || (errorcode_t::pending == read_ret) || (errorcode_t::timeout == read_ret)) {
                        /*
                         * The current Wire batch may contain only handshake/control
                         * records, or the Adapter may have exhausted its currently
                         * available plaintext. Trial reports an empty nonblocking
                         * Prosumer read as timeout; OpenSSL reports WANT_READ/WRITE
                         * as pending. Neither condition is a failed Wire transfer.
                         */
                        break;
                    } else if (errorcode_t::success == read_ret || errorcode_t::more_data == read_ret) {
                        if (0 == cbread) {
                            break;
                        }
                    } else {
                        ret = read_ret;
                        break;
                    }
                }
            }
        } else {
            ret = target->get_read_queue().produce(current->content(), current->size(), current->get_sockaddr());
            if (errorcode_t::success == ret) {
                *data_ready = true;
#if defined DEBUG
                if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
                    trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_consume, [&](basic_stream& dbs) -> void {
                        dbs << "[ns] network input queued " << (handle ? (socket_t)handle->fd : (socket_t)INVALID_SOCKET) << " size=" << current->size() << "\n";
                        dump_memory(current->content(), current->size(), &dbs, 16, 2, 0, dump_notrunc);
                    });
                }
#endif
            }
        }
        current->release();
        if (errorcode_t::success != ret) {
            while (nullptr != wire_data) {
                current = wire_data;
                wire_data = wire_data->next();
                current->release();
            }
            break;
        }
    }
    return ret;
}

return_t server_socket::read_cleartext(socket_context_t* handle, char* ptr_data, size_t size_data, size_t* cbread) {
    if ((nullptr == handle) || (nullptr == ptr_data) || (0 == size_data) || (nullptr == cbread)) {
        return errorcode_t::invalid_parameter;
    }
    *cbread = 0;
    if (false == support_tls()) {
        return errorcode_t::invalid_context;
    }
    return read(handle, tls_io_flag_t::read_ssl_read, ptr_data, size_data, cbread);
}

return_t server_socket::recvfrom(socket_context_t* handle, int mode, char* ptr_data, size_t size_data, size_t* cbread, struct sockaddr* addr, socklen_t* addrlen) {
    return errorcode_t::do_nothing;
}

return_t server_socket::send(socket_context_t* handle, const char* ptr_data, size_t size_data, size_t* cbsent) { return errorcode_t::do_nothing; }

return_t server_socket::prepare_send(socket_context_t* handle, const char* ptr_data, size_t size_data, size_t* cbprepared) {
    if (nullptr != cbprepared) {
        *cbprepared = 0;
    }
    if ((nullptr == handle) || (nullptr == ptr_data && 0 != size_data)) {
        return errorcode_t::invalid_parameter;
    }
    if (0 == size_data) {
        return errorcode_t::success;
    }

    network_wire_stream* wire_stream = nullptr;
    return_t ret = handle->ensure_wire_stream(&wire_stream);
    if (errorcode_t::success != ret) {
        return ret;
    }

    try {
        binary_t wire((const byte_t*)ptr_data, (const byte_t*)ptr_data + size_data);
        ret = wire_stream->enqueue_send(std::move(wire));
    } catch (const std::bad_alloc&) {
        ret = errorcode_t::out_of_memory;
    } catch (...) {
        ret = errorcode_t::unexpected;
    }
    if (errorcode_t::success == ret && cbprepared) {
        *cbprepared = size_data;
    }
    return ret;
}

return_t server_socket::flush_send(socket_context_t* handle, bool* drained) {
    if ((nullptr == handle) || (nullptr == drained)) {
        return errorcode_t::invalid_parameter;
    }
    if (nullptr == handle->wire_stream) {
        *drained = true;
        return errorcode_t::success;
    }

    return handle->wire_stream->flush_send(
        [handle](const char* data, size_t size, size_t* sent) -> return_t {
            if (nullptr == sent) {
                return errorcode_t::invalid_parameter;
            }
            int flags = 0;
#if defined __linux__
            flags = MSG_NOSIGNAL;
#endif
            int ret_routine = ::send(handle->fd, data, t_narrow_cast(size), flags);
            if (-1 == ret_routine) {
                return get_lasterror(ret_routine);
            }
            *sent = (size_t)ret_routine;
            return errorcode_t::success;
        },
        drained);
}

return_t server_socket::sendto(socket_context_t* handle, const char* ptr_data, size_t size_data, size_t* cbsent, const struct sockaddr* addr, socklen_t addrlen) {
    return errorcode_t::do_nothing;
}

}  // namespace net
}  // namespace hotplace
