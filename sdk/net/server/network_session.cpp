/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   network_session.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <chrono>
#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/basic/valist.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/io/system/multiplexer.hpp>
#include <hotplace/sdk/net/basic/openssl/types.hpp>
#include <hotplace/sdk/net/basic/server_socket.hpp>
#include <hotplace/sdk/net/server/network_server.hpp>
#include <hotplace/sdk/net/server/network_session.hpp>
#include <hotplace/sdk/net/tls/tls_protection.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>
#include <new>
#include <utility>
#include <vector>

namespace hotplace {
namespace net {

namespace {
return_t make_datagram_peer_key(const sockaddr_storage_t* addr, binary_t& key) {
    if (nullptr == addr) {
        return errorcode_t::invalid_parameter;
    }
    key.clear();
    const sockaddr* socket_address = (const sockaddr*)addr;
    try {
        auto append = [&key](const void* data, size_t size) {
            const byte_t* first = reinterpret_cast<const byte_t*>(data);
            key.insert(key.end(), first, first + size);
        };

        append(&socket_address->sa_family, sizeof(socket_address->sa_family));
        if (AF_INET == socket_address->sa_family) {
            const sockaddr_in* ipv4 = reinterpret_cast<const sockaddr_in*>(socket_address);
            append(&ipv4->sin_port, sizeof(ipv4->sin_port));
            append(&ipv4->sin_addr, sizeof(ipv4->sin_addr));
            return errorcode_t::success;
        }
        if (AF_INET6 == socket_address->sa_family) {
            const sockaddr_in6* ipv6 = reinterpret_cast<const sockaddr_in6*>(socket_address);
            append(&ipv6->sin6_port, sizeof(ipv6->sin6_port));
            append(&ipv6->sin6_scope_id, sizeof(ipv6->sin6_scope_id));
            append(&ipv6->sin6_addr, sizeof(ipv6->sin6_addr));
            return errorcode_t::success;
        }
        return errorcode_t::not_supported;
    } catch (const std::bad_alloc&) {
        key.clear();
        return errorcode_t::out_of_memory;
    } catch (...) {
        key.clear();
        return errorcode_t::unexpected;
    }
}
}  // namespace

network_session::network_session(server_socket* serversocket, const sockaddr_storage_t* addr)
    : _retiring(false),
      _operation_admission_closed(false),
      _socket_context_retirement_requested(false),
#if defined _WIN32 || defined _WIN64
      _server_context(nullptr),
      _send_kick_pending(false),
      _send_kick_again(false),
#endif
#if defined __linux__
      _mplexer_handle(nullptr),
      _server_context(nullptr),
#endif
      _io_pending_count(0) {
    _shared.make_share(this);
    if (addr) {
        memcpy(&_session.netsock.cli_addr, addr, sizeof(sockaddr_storage_t));
    }
    serversocket->addref();
    _session.svr_socket = serversocket;
}

network_session::~network_session() {
    if (_session.netsock.event_handle) {
        _session.netsock.event_handle->owner_session.store(nullptr);
        get_server_socket()->close(_session.netsock.event_handle);
        _session.netsock.event_handle = nullptr;
    }
    get_server_socket()->release();
}

return_t network_session::connected(handle_t event_socket, sockaddr_storage_t* sockaddr, socket_context_t* socket_handle) {
    return_t ret = errorcode_t::success;

    if (socket_handle) {
        ret = _wire_stream.attach_send(socket_handle);
        if (errorcode_t::success != ret) {
            return ret;
        }
    }
    _session.netsock.event_handle = socket_handle;
    if (socket_handle) {
        socket_handle->owner_session.store(this);
        socket_handle->session_attached.store(true);
    }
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

    ret = get_server_socket()->dtls_open(&_session.netsock.event_handle, (socket_t)listen_sock);

    return ret;
}

return_t network_session::dtls_session_open(handle_t listen_sock, const binary_t& cookie) {
    return_t ret = errorcode_t::success;

    ret = dtls_session_open(listen_sock);
    if (errorcode_t::success != ret) {
        return ret;
    }

    auto& event_handle = _session.netsock.event_handle;
    if (nullptr == event_handle) {
        return errorcode_t::invalid_context;
    }
    if (0 == (tls_using_openssl & event_handle->flags)) {
        // DTLS cookie (see tls_handshake_hello_verify_request)
        auto session = event_handle->handle.session;
        if (nullptr == session) {
            return errorcode_t::invalid_context;
        }
        session->get_tls_protection().get_secrets().assign(tls_secret_t::dtls_cookie, cookie);
    }

    return ret;
}

return_t network_session::dtls_session_handshake() {
    critical_section_guard handshake_guard(_dgram_handshake_lock);

    {
        critical_section_guard guard(_lock);
        socket_context_t* socket_handle = _session.netsock.event_handle;
        if (_operation_admission_closed || _retiring || (nullptr == socket_handle) || (INVALID_SOCKET == socket_handle->fd)) {
            return errorcode_t::invalid_context;
        }
        if (_dgram_handshake_failed) {
            return _dgram_handshake_error;
        }
    }

    return_t ret = get_server_socket()->dtls_handshake(&_session);
    if ((errorcode_t::success != ret) && (errorcode_t::more_data != ret)) {
        critical_section_guard guard(_lock);
        _dgram_handshake_failed = true;
        _dgram_handshake_error = ret;
    }
    return (errorcode_t::more_data == ret) ? static_cast<return_t>(errorcode_t::success) : ret;
}

#if defined __linux__
void network_session::set_multiplexer(io::multiplexer_context_t* handle) {
    critical_section_guard guard(_lock);
    _mplexer_handle = handle;
    _server_managed = (nullptr != handle);
}
#endif

handle_t network_session::get_event_socket() {
    critical_section_guard guard(_lock);
    socket_context_t* socket_handle = _session.netsock.event_handle;
    return (nullptr == socket_handle) ? (handle_t)INVALID_SOCKET : (handle_t)socket_handle->fd;
}

void network_session::retire_socket_context(bool close_native_socket) {
    socket_context_t* retired_context = nullptr;
    socket_t retired_fd = INVALID_SOCKET;
    size_t io_pending = 0;
    bool deferred = false;
    {
        critical_section_guard guard(_lock);
        _socket_context_retirement_requested = true;
        io_pending = _io_pending_count;
        socket_context_t* socket_handle = _session.netsock.event_handle;
        if (socket_handle) {
            retired_fd = socket_handle->fd;
            socket_handle->owner_session.store(nullptr);
            if (close_native_socket) {
#if defined _WIN32 || defined _WIN64
                /*
                 * A Send reservation owns an operation pin before Adapter
                 * preparation starts. Keep its descriptor usable until that
                 * reservation either submits or rolls back; the pin prevents
                 * socket-context retirement during this interval.
                 */
                if (false == _send_kick_pending || socket_handle->send_inflight) {
                    socket_handle->close_fd(true);
                }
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
            } else {
                deferred = true;
            }
        }
    }
#if defined DEBUG
    if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
        trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_consume, [&](basic_stream& dbs) -> void {
            dbs << "[ns] retire socket session=";
            valist va;
            va << this;
            dbs.vaprintf("{1:x}", va);
            dbs << " fd=" << (socket_t)retired_fd << " close_native=" << close_native_socket << " io_pending=" << io_pending << " context=";
            va.clear();
            va << retired_context;
            dbs.vaprintf("{1:x}", va);
            dbs << " deferred=" << deferred << "\n";
        });
    }
#endif
    if (retired_context) {
        get_server_socket()->close(retired_context);
    }
}

void network_session::complete_io_operation() {
    socket_context_t* retired_context = nullptr;
    bool notify_io_pending = false;
    {
        critical_section_guard guard(_lock);
        if (_io_pending_count > 0) {
            --_io_pending_count;
        }
        notify_io_pending = (0 == _io_pending_count);
        if (_retiring && _socket_context_retirement_requested && (0 == _io_pending_count) && _session.netsock.event_handle) {
#if defined _WIN32 || defined _WIN64
            /* Every operation/reservation pin has settled; finish native retirement now. */
            _session.netsock.event_handle->close_fd(true);
#endif
            retired_context = _session.netsock.event_handle;
            _session.netsock.event_handle = nullptr;
        }
    }
    if (retired_context) {
        get_server_socket()->close(retired_context);
    }
    if (notify_io_pending) {
        _io_pending_wait.notify_all();
    }
    release();
}

#if defined __linux__
void network_session::wait_for_io_operations() {
    critical_section_guard wait_lock(_lock);
    _io_pending_wait.wait(wait_lock, [this]() -> bool { return 0 == _io_pending_count; });
}
#endif

return_t network_session::queue_control_wire(const binary_t& wire) {
    if (wire.empty()) {
        return errorcode_t::success;
    }

    return_t ret = errorcode_t::success;
#if defined _WIN32 || defined _WIN64
    void* send_context = nullptr;
    bool submit_send = false;
    uint64 send_reservation_generation = 0;
#endif

    {
        critical_section_guard guard(_lock);
        socket_context_t* socket_handle = _session.netsock.event_handle;
        if (_operation_admission_closed || _retiring || (nullptr == socket_handle) || (INVALID_SOCKET == socket_handle->fd)) {
            return errorcode_t::invalid_context;
        }
#if defined __linux__
        if (nullptr == _mplexer_handle) {
            return errorcode_t::not_supported;
        }
#elif defined _WIN32 || defined _WIN64
        if (nullptr == _server_context) {
            return errorcode_t::not_supported;
        }
#endif
        ret = _wire_stream.enqueue_send(wire);
        if (errorcode_t::success != ret) {
            return ret;
        }
        ++_wire_send_generation;

#if defined _WIN32 || defined _WIN64
        if (false == socket_handle->send_inflight) {
            if (_send_kick_pending) {
                /* The reserved preparation may have observed an empty Wire FIFO. */
                _send_kick_again = true;
            } else {
                ret = network_server::pin_session_send(_server_context);
                if (errorcode_t::success == ret) {
                    addref();
                    ++_io_pending_count;
                    _send_kick_pending = true;
                    _send_kick_again = false;
                    ++_send_reservation_generation;
                    if (0 == _send_reservation_generation) {
                        ++_send_reservation_generation;
                    }
                    send_reservation_generation = _send_reservation_generation;
                    send_context = _server_context;
                    submit_send = true;
                }
            }
        }
#endif
    }

    if (errorcode_t::success != ret) {
        notify_wire_send_failed(ret);
        return ret;
    }

#if defined _WIN32 || defined _WIN64
    if (submit_send) {
        ret = network_server::submit_session_send(send_context, this, send_reservation_generation);
    }
#elif defined __linux__
    bool wire_drained = false;
    uint64 completed_generation = 0;
    ret = flush_wire_send_unlocked(&wire_drained, &completed_generation);
    if (errorcode_t::success == ret && wire_drained) {
        notify_wire_send_drained(completed_generation);
    }
#endif

    if (errorcode_t::success != ret) {
        notify_wire_send_failed(ret);
        return ret;
    }

    return errorcode_t::success;
}

return_t network_session::wait_control_wire() {
    uint64 generation = 0;
    {
        critical_section_guard guard(_lock);
        generation = _wire_send_generation;
    }
    if (0 == generation) {
        return errorcode_t::success;
    }

    critical_section_guard wait_lock(_wire_send_wait_lock);
    for (;;) {
        if (_wire_send_completed >= generation) {
            return errorcode_t::success;
        }
        if (errorcode_t::success != _wire_send_error) {
            return _wire_send_error;
        }
        _wire_send_wait.wait_for(wait_lock, std::chrono::milliseconds(1000),
                                 [this, generation]() -> bool { return (_wire_send_completed >= generation) || (errorcode_t::success != _wire_send_error); });
    }
}

bool network_session::is_server_managed() {
    critical_section_guard guard(_lock);
    return _server_managed;
}

void network_session::notify_wire_send_drained(uint64 generation) {
    if (0 == generation) {
        return;
    }
    {
        critical_section_guard guard(_wire_send_wait_lock);
        if (generation > _wire_send_completed) {
            _wire_send_completed = generation;
        }
    }
    _wire_send_wait.notify_all();
}

void network_session::notify_wire_send_failed(return_t error) {
    if (errorcode_t::success == error) {
        error = errorcode_t::disconnect;
    }
    {
        critical_section_guard guard(_wire_send_wait_lock);
        if (errorcode_t::success == _wire_send_error) {
            _wire_send_error = error;
        }
    }
    _wire_send_wait.notify_all();
}

#if defined __linux__
return_t network_session::flush_wire_send_unlocked(bool* drained, uint64* completed_generation) {
    if ((nullptr == drained) || (nullptr == completed_generation)) {
        return errorcode_t::invalid_parameter;
    }
    *drained = false;
    *completed_generation = 0;

    return_t ret = errorcode_t::success;
    bool pinned = false;
    socket_context_t* socket_handle = nullptr;
    io::multiplexer_context_t* write_mplexer = nullptr;
    void* server_context = nullptr;
    handle_t write_socket = (handle_t)INVALID_SOCKET;
    io::multiplexer_operation_lease operation_lease;

    /*
     * Pin before dropping the Session lock. Network Server close waits for
     * these pins before releasing the non-owning Server Context reference.
     */
    {
        critical_section_guard session_guard(_lock);
        if (_operation_admission_closed || _retiring || (nullptr == _session.netsock.event_handle) || (INVALID_SOCKET == _session.netsock.event_handle->fd) ||
            (nullptr == _mplexer_handle)) {
            return errorcode_t::invalid_context;
        }
        socket_handle = _session.netsock.event_handle;
        write_mplexer = _mplexer_handle;
        server_context = _server_context;
        if (server_context) {
            network_server::pin_session_operation_context(server_context);
        }
        write_socket = (handle_t)socket_handle->fd;
        addref();
        ++_io_pending_count;
        pinned = true;
    }

    if (server_context) {
        ret = network_server::acquire_session_operation_lease(server_context, &operation_lease);
        if (errorcode_t::success != ret) {
            complete_io_operation();
            network_server::release_session_operation_context(server_context);
            return ret;
        }
    }

    {
        critical_section_guard send_guard(_send_transfer_lock);
        {
            critical_section_guard session_guard(_lock);
            if (_operation_admission_closed || _retiring || (_session.netsock.event_handle != socket_handle) || (INVALID_SOCKET == socket_handle->fd)) {
                ret = errorcode_t::invalid_context;
            } else {
                ret = network_server::flush_session_wire(this, drained);
                if (errorcode_t::success == ret && *drained) {
                    *completed_generation = _wire_send_generation;
                }
            }
        }

        if (errorcode_t::success == ret) {
            bool still_active = false;
            {
                critical_section_guard session_guard(_lock);
                still_active = (false == _operation_admission_closed) && (false == _retiring) && (_session.netsock.event_handle == socket_handle) &&
                               (INVALID_SOCKET != socket_handle->fd);
            }
            if (still_active) {
                io::multiplexer_epoll mplexer;
                return_t interest = mplexer.set_write_interest(write_mplexer, write_socket, this, !*drained);
                if ((errorcode_t::success != interest) && (errorcode_t::invalid_context != interest)) {
                    ret = interest;
                }
            }
        }
    }

    operation_lease.reset();
    if (errorcode_t::success == ret && *drained) {
        notify_wire_send_drained(*completed_generation);
    } else if (errorcode_t::success != ret) {
        notify_wire_send_failed(ret);
    }
    if (pinned) {
        /* Keep the Server Context alive through deferred socket/Adapter close in completion. */
        complete_io_operation();
        if (server_context) {
            network_server::release_session_operation_context(server_context);
        }
    }
    return ret;
}
#endif

return_t network_session::enqueue_transport_send_locked(const byte_t* data, size_t size) {
    if ((nullptr == data) && (0 != size)) {
        return errorcode_t::invalid_parameter;
    }
    if (0 == size) {
        return errorcode_t::success;
    }
    if (_send_close_requested || _send_abort_requested) {
        return errorcode_t::invalid_context;
    }
    return _network_stream.enqueue_send(data, size);
}

return_t network_session::queue_send(const byte_t* data_ptr, size_t size_data) {
    if (nullptr == data_ptr || 0 == size_data) {
        return errorcode_t::invalid_parameter;
    }
    if ((nullptr == get_server_socket()) || (SOCK_STREAM != get_server_socket()->socket_type())) {
        return errorcode_t::invalid_context;
    }

    critical_section_guard guard(_lock);
    if (_operation_admission_closed || _retiring) {
        return errorcode_t::invalid_context;
    }
    return enqueue_transport_send_locked(data_ptr, size_data);
}

return_t network_session::queue_close_after_flush() {
    if ((nullptr == get_server_socket()) || (SOCK_STREAM != get_server_socket()->socket_type())) {
        return errorcode_t::invalid_context;
    }
    critical_section_guard guard(_lock);
    if (_operation_admission_closed || _retiring) {
        return errorcode_t::invalid_context;
    }
    if (_send_abort_requested || _send_close_requested) {
        return errorcode_t::success;
    }

    send_queue<network_protocol_send_t> staged;
    network_protocol_send_t marker;
    marker.kind = protocol_send_close_after_flush;
    staged.append(std::move(marker));
    return_t ret = _network_stream.enqueue_send_queue(&staged);
    if (errorcode_t::success == ret) {
        _send_close_requested = true;
    }
    return ret;
}

#if defined _WIN32 || defined _WIN64
return_t network_session::begin_async_send(socket_context_t* socket_handle, const char** data, size_t* size, bool* close_session) {
    if ((nullptr == socket_handle) || (nullptr == data) || (nullptr == size) || (nullptr == close_session)) {
        return errorcode_t::invalid_parameter;
    }

    *data = nullptr;
    *size = 0;
    *close_session = false;

    /*
     * Called with the IOCP Send reservation and Session/context lifetime pins
     * held, but with neither admission_lock nor _lock. Adapter/TLS callbacks
     * may therefore re-enter Session APIs without lock recursion.
     */
    auto settle_abort = [&](bool wire_lease) -> return_t {
        network_protocol_send_kind_t disposition = protocol_send_data;
        return_t disposition_ret = _network_stream.peek_disposition(&disposition);
        if (errorcode_t::empty == disposition_ret) {
            return errorcode_t::empty;
        }
        if (errorcode_t::success != disposition_ret) {
            return disposition_ret;
        }
        if (protocol_send_abort != disposition) {
            return errorcode_t::empty;
        }

        if (wire_lease) {
            bool ignored_drained = false;
            return_t rollback = _wire_stream.complete_async(0, false, &ignored_drained);
            if (errorcode_t::success != rollback) {
                return rollback;
            }
        }
        _wire_stream.clear_send();
        return_t take = _network_stream.take_disposition(&disposition);
        if (errorcode_t::success == take) {
            *close_session = true;
        }
        return take;
    };

    auto control_send_pending_locked = [&]() -> bool {
        critical_section_guard wait_guard(_wire_send_wait_lock);
        return (_wire_send_completed < _wire_send_generation) && (errorcode_t::success == _wire_send_error);
    };
    auto settle_abort_if_no_control = [&](bool wire_lease) -> return_t {
        critical_section_guard session_guard(_lock);
        if (control_send_pending_locked()) {
            return errorcode_t::empty;
        }
        return settle_abort(wire_lease);
    };

    return_t ret = settle_abort_if_no_control(false);
    if (errorcode_t::empty != ret) {
        return ret;
    }

    ret = _wire_stream.begin_async(data, size);
    if (errorcode_t::success == ret) {
        return_t abort_ret = settle_abort_if_no_control(true);
        return (errorcode_t::empty == abort_ret) ? static_cast<return_t>(errorcode_t::success) : abort_ret;
    }
    if (errorcode_t::empty != ret) {
        return ret;
    }

    const char* plaintext = nullptr;
    size_t plaintext_size = 0;
    ret = _network_stream.begin_async(&plaintext, &plaintext_size);
    if (errorcode_t::success == ret) {
        size_t prepared = 0;
        return_t prepare_ret = get_server_socket()->prepare_send(socket_handle, plaintext, plaintext_size, &prepared);
        bool plaintext_drained = false;
        return_t settle_ret = _network_stream.complete_async(prepared, (0 != prepared), &plaintext_drained);
        if (errorcode_t::success != settle_ret) {
            ret = settle_ret;
        } else if (errorcode_t::success != prepare_ret) {
            ret = prepare_ret;
        } else if (0 == prepared) {
            ret = errorcode_t::empty;
        } else {
            ret = _wire_stream.begin_async(data, size);
        }
    }

    if (errorcode_t::success == ret) {
        return_t abort_ret = settle_abort_if_no_control(true);
        return (errorcode_t::empty == abort_ret) ? static_cast<return_t>(errorcode_t::success) : abort_ret;
    }

    if (errorcode_t::empty == ret) {
        critical_section_guard session_guard(_lock);
        if (control_send_pending_locked()) {
            /*
             * A control record may have been queued after the first empty Wire
             * snapshot. Recheck it before consuming a close/abort disposition.
             */
            ret = _wire_stream.begin_async(data, size);
            return (errorcode_t::success == ret) ? ret : static_cast<return_t>(errorcode_t::unexpected);
        }

        return_t abort_ret = settle_abort(false);
        if (errorcode_t::empty != abort_ret) {
            return abort_ret;
        }

        network_protocol_send_kind_t disposition = protocol_send_data;
        return_t disposition_ret = _network_stream.peek_disposition(&disposition);
        if (errorcode_t::success == disposition_ret) {
            ret = _network_stream.take_disposition(&disposition);
            if (errorcode_t::success == ret) {
                *close_session = true;
            }
        } else if (errorcode_t::empty == disposition_ret) {
            ret = errorcode_t::empty;
        } else {
            ret = disposition_ret;
        }
    }
    return ret;
}
#endif

return_t network_session::complete_async_send(size_t transferred, bool succeeded, bool* drained, bool* discarded) {
#if defined _WIN32 || defined _WIN64
    /*
     * The caller holds _lock. The Session owns both the wire FIFO lease and
     * the per-socket Send submission metadata until this completion is settled.
     */
    if (discarded) {
        *discarded = false;
    }
    socket_context_t* socket_handle = _session.netsock.event_handle;
    if ((nullptr == socket_handle) || (false == socket_handle->send_inflight)) {
        return errorcode_t::invalid_context;
    }

    return_t ret = errorcode_t::unexpected;
    if (socket_send_source_adapter_wire == socket_handle->send_source) {
        ret = _wire_stream.complete_async(transferred, succeeded, drained, discarded);
    }

    socket_handle->send_inflight = false;
    socket_handle->send_source = socket_send_source_none;
    socket_handle->send_wsabuf.buf = nullptr;
    socket_handle->send_wsabuf.len = 0;
    memset(&socket_handle->send_overlapped, 0, sizeof(socket_handle->send_overlapped));
    return ret;
#else
    return _wire_stream.complete_async(transferred, succeeded, drained, discarded);
#endif
}

return_t network_session::flush_send_locked(bool* drained, bool settle_disposition) {
    bool cleartext_send_drained = false;
    return_t ret = _network_stream.flush_send(get_server_socket(), _session.netsock.event_handle, &cleartext_send_drained, settle_disposition);
    if (errorcode_t::disconnect == ret) {
        return ret;
    }
    if (errorcode_t::success != ret) {
        return ret;
    }

    network_protocol_send_kind_t disposition = protocol_send_data;
    if (errorcode_t::success == _network_stream.peek_disposition(&disposition) && protocol_send_abort == disposition) {
        /* An Abort marker suppresses every not-yet-submitted Wire byte. */
        return errorcode_t::success;
    }

    bool wire_drained = false;
    bool server_managed = false;
#if defined __linux__
    server_managed = (nullptr != _mplexer_handle);
#elif defined _WIN32 || defined _WIN64
    server_managed = (nullptr != _server_context);
#endif
    if (server_managed) {
        ret = network_server::flush_session_wire(this, &wire_drained);
    } else {
        /*
         * Standalone Sessions retain the legacy adapter transport hook for
         * embedders and deterministic queue tests. Managed server Sessions
         * always use network_server's native socket Send path.
         */
        ret = get_server_socket()->flush_send(_session.netsock.event_handle, &wire_drained);
    }
    if (errorcode_t::success != ret) {
        return ret;
    }

    const bool close_after_flush_pending = (errorcode_t::success == _network_stream.peek_disposition(&disposition)) && (protocol_send_close_after_flush == disposition);
    if (settle_disposition && cleartext_send_drained && wire_drained && close_after_flush_pending) {
        ret = _network_stream.take_disposition(&disposition);
        if (errorcode_t::success == ret) {
            if (drained) {
                *drained = true;
            }
            return errorcode_t::disconnect;
        }
    }

    if (drained) {
        *drained = cleartext_send_drained && wire_drained && (false == close_after_flush_pending);
    }
    return errorcode_t::success;
}

#if defined __linux__
/*
 * Run cleartext Adapter preparation without the Session lock. A per-Session
 * operation pin protects the socket context across concurrent retirement.
 * The Send lock covers only native Wire flush and EPOLLOUT settlement; it
 * is never held while invoking Adapter code, which may re-enter Session APIs.
 */
return_t network_session::flush_send_unlocked(bool* drained, bool settle_disposition) {
    if (nullptr != drained) {
        *drained = false;
    }

    return_t ret = errorcode_t::success;
    bool send_drained = false;
    bool pinned = false;
    socket_context_t* socket_handle = nullptr;
    io::multiplexer_context_t* write_mplexer = nullptr;
    void* server_context = nullptr;
    handle_t write_socket = (handle_t)INVALID_SOCKET;
    io::multiplexer_operation_lease operation_lease;

    uint64 pending_control_generation = 0;
    {
        critical_section_guard session_guard(_lock);
        pending_control_generation = _wire_send_generation;
    }
    bool control_send_pending = false;
    {
        critical_section_guard wait_guard(_wire_send_wait_lock);
        control_send_pending = (_wire_send_completed < pending_control_generation) && (errorcode_t::success == _wire_send_error);
    }
    if (control_send_pending) {
        bool control_wire_drained = false;
        uint64 completed_generation = 0;
        ret = flush_wire_send_unlocked(&control_wire_drained, &completed_generation);
        if (errorcode_t::success != ret) {
            return ret;
        }
        if (false == control_wire_drained) {
            if (drained) {
                *drained = false;
            }
            return errorcode_t::success;
        }
    }

    {
        critical_section_guard session_guard(_lock);
        if (_operation_admission_closed || _retiring || (nullptr == _session.netsock.event_handle) || (INVALID_SOCKET == _session.netsock.event_handle->fd) ||
            (_mplexer_handle && (nullptr == _server_context))) {
            return errorcode_t::invalid_context;
        }
        if (SOCK_STREAM != get_server_socket()->socket_type()) {
            return errorcode_t::not_supported;
        }

        socket_handle = _session.netsock.event_handle;
        write_mplexer = _mplexer_handle;
        server_context = _server_context;
        if (server_context) {
            network_server::pin_session_operation_context(server_context);
        }
        write_socket = (handle_t)socket_handle->fd;
        addref();
        ++_io_pending_count;
        pinned = true;
    }

    if (server_context) {
        ret = network_server::acquire_session_operation_lease(server_context, &operation_lease);
        if (errorcode_t::success != ret) {
            complete_io_operation();
            network_server::release_session_operation_context(server_context);
            return ret;
        }
    }

    bool cleartext_send_drained = false;
    if (errorcode_t::success == ret) {
        /* Adapter/TLS execution is outside both Session and server admission locks. */
        ret = _network_stream.flush_send(get_server_socket(), socket_handle, &cleartext_send_drained, settle_disposition);
    }

    if (errorcode_t::success == ret) {
        network_protocol_send_kind_t disposition = protocol_send_data;
        bool abort_pending = (errorcode_t::success == _network_stream.peek_disposition(&disposition)) && (protocol_send_abort == disposition);
        if (false == abort_pending) {
            bool wire_drained = false;
            uint64 completed_generation = 0;
            if (write_mplexer) {
                /*
                 * Serialize the final native Wire flush with EPOLLOUT updates.
                 * Adapter preparation is already complete and no Session lock
                 * is held while entering this Send-order critical section.
                 */
                critical_section_guard send_guard(_send_transfer_lock);
                {
                    critical_section_guard session_guard(_lock);
                    if (_operation_admission_closed || _retiring || (_session.netsock.event_handle != socket_handle) || (INVALID_SOCKET == socket_handle->fd)) {
                        ret = errorcode_t::invalid_context;
                    } else {
                        /* Retirement cannot pass this nonblocking native Send. */
                        ret = network_server::flush_session_wire(this, &wire_drained);
                        if (errorcode_t::success == ret && wire_drained) {
                            completed_generation = _wire_send_generation;
                        }
                    }
                }

                if (errorcode_t::success == ret) {
                    const bool close_after_flush_pending =
                        (errorcode_t::success == _network_stream.peek_disposition(&disposition)) && (protocol_send_close_after_flush == disposition);
                    if (settle_disposition && cleartext_send_drained && wire_drained && close_after_flush_pending) {
                        ret = _network_stream.take_disposition(&disposition);
                        if (errorcode_t::success == ret) {
                            send_drained = true;
                            ret = errorcode_t::disconnect;
                        }
                    } else {
                        send_drained = cleartext_send_drained && wire_drained && (false == close_after_flush_pending);
                    }

                    if (errorcode_t::success == ret) {
                        bool still_active = false;
                        {
                            critical_section_guard session_guard(_lock);
                            still_active = (false == _operation_admission_closed) && (false == _retiring) && (_session.netsock.event_handle == socket_handle) &&
                                           (INVALID_SOCKET != socket_handle->fd);
                        }
                        if (still_active) {
                            io::multiplexer_epoll mplexer;
                            return_t interest = mplexer.set_write_interest(write_mplexer, write_socket, this, !send_drained);
                            if ((errorcode_t::success != interest) && (errorcode_t::invalid_context != interest)) {
                                ret = interest;
                            }
                        }
                    }
                    if (errorcode_t::success == ret && wire_drained) {
                        notify_wire_send_drained(completed_generation);
                    }
                }
            } else {
                {
                    critical_section_guard session_guard(_lock);
                    if (_operation_admission_closed || _retiring || (_session.netsock.event_handle != socket_handle) || (INVALID_SOCKET == socket_handle->fd)) {
                        ret = errorcode_t::invalid_context;
                    }
                }
                if (errorcode_t::success == ret) {
                    /* Preserve the standalone Session adapter fallback. */
                    ret = get_server_socket()->flush_send(socket_handle, &wire_drained);
                }
                if (errorcode_t::success == ret) {
                    const bool close_after_flush_pending =
                        (errorcode_t::success == _network_stream.peek_disposition(&disposition)) && (protocol_send_close_after_flush == disposition);
                    if (settle_disposition && cleartext_send_drained && wire_drained && close_after_flush_pending) {
                        ret = _network_stream.take_disposition(&disposition);
                        if (errorcode_t::success == ret) {
                            send_drained = true;
                            ret = errorcode_t::disconnect;
                        }
                    } else {
                        send_drained = cleartext_send_drained && wire_drained && (false == close_after_flush_pending);
                    }
                }
            }
        }
    }

    operation_lease.reset();
    if (nullptr != drained) {
        *drained = send_drained;
    }
    if (pinned) {
        /* Keep Server Socket/Adapter ownership alive through Session completion settlement. */
        complete_io_operation();
        if (server_context) {
            network_server::release_session_operation_context(server_context);
        }
    }
    return ret;
}
#endif

return_t network_session::queue_abort(bool* send_pending) { return queue_abort(nullptr, 0, send_pending); }

return_t network_session::queue_abort(const char* trailing_data, size_t trailing_size, bool* send_pending) {
    if (send_pending) {
        *send_pending = false;
    }
    if ((nullptr == trailing_data) && (0 != trailing_size)) {
        return errorcode_t::invalid_parameter;
    }
    if ((nullptr == get_server_socket()) || (SOCK_STREAM != get_server_socket()->socket_type())) {
        return errorcode_t::invalid_context;
    }

    critical_section_guard guard(_lock);
    if (_operation_admission_closed || _retiring) {
        return errorcode_t::invalid_context;
    }
#if defined _WIN32 || defined _WIN64
    socket_context_t* socket_handle = _session.netsock.event_handle;
    if (send_pending) {
        /*
         * A completed partial WSASend may already have reserved the next
         * submission. Treat that reservation as pending too: queue_abort()
         * holds the same Session lock, so the next submission cannot pass
         * the abort marker transfer.
         */
        *send_pending = socket_handle && (socket_handle->send_inflight || _send_kick_pending);
    }
#endif
    if (_send_abort_requested) {
        return errorcode_t::success;
    }

    /*
     * Enqueue any final cleartext item and the transport abort marker in one
     * Session-lock transaction. The IOCP completion pump cannot submit that
     * item between its enqueue and the abort transition.
     */
    return_t ret = errorcode_t::success;
    if ((0 != trailing_size) && (false == _send_close_requested)) {
        ret = enqueue_transport_send_locked((const byte_t*)trailing_data, trailing_size);
    }
    if (errorcode_t::success == ret) {
        send_queue<network_protocol_send_t> staged;
        network_protocol_send_t marker;
        marker.kind = protocol_send_abort;
        staged.append(std::move(marker));
        ret = _network_stream.enqueue_send_queue(&staged);
    }
    if (errorcode_t::success == ret) {
        _send_close_requested = true;
        _send_abort_requested = true;
#if defined _WIN32 || defined _WIN64
        _send_kick_again = false;
#endif
    }
    return ret;
}

return_t network_session::send(const char* data_ptr, size_t size_data) { return send_internal(data_ptr, size_data, false); }

return_t network_session::kick_send() { return send_internal("", 0, true); }

return_t network_session::send_internal(const char* data_ptr, size_t size_data, bool transport_send_kick) {
    return_t ret = errorcode_t::success;
    bool send_drained = true;
#if defined __linux__
    bool flush_stream_send = false;
#elif defined _WIN32 || defined _WIN64
    void* send_context = nullptr;
    bool submit_send = false;
    uint64 send_reservation_generation = 0;
#endif

    __try2 {
        critical_section_guard guard(_lock);
        if (_operation_admission_closed || _retiring) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }
        if (nullptr == data_ptr) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        if (SOCK_STREAM == get_server_socket()->socket_type()) {
            if (0 != size_data) {
                if ((nullptr == _session.netsock.event_handle) || (INVALID_SOCKET == _session.netsock.event_handle->fd)) {
                    ret = errorcode_t::invalid_context;
                    __leave2;
                }
                ret = enqueue_transport_send_locked((const byte_t*)data_ptr, size_data);
                if (errorcode_t::success != ret) {
                    __leave2;
                }
            }
            const bool send_kick_required = (false == transport_send_kick) || (false == _network_stream.get_send_queue().empty());
            if (send_kick_required && (nullptr == _session.netsock.event_handle || INVALID_SOCKET == _session.netsock.event_handle->fd)) {
                ret = errorcode_t::invalid_context;
                __leave2;
            }
#if defined _WIN32 || defined _WIN64
            socket_context_t* socket_handle = _session.netsock.event_handle;
            if (_server_context) {
                /*
                 * Pin both lifetimes before dropping the Session lock. The
                 * server pin keeps the completion context alive until the
                 * admission-locked submission either posts WSASend or rolls
                 * this reservation back.
                 */
                if (send_kick_required && false == socket_handle->send_inflight && false == _send_kick_pending) {
                    ret = network_server::pin_session_send(_server_context);
                    if (errorcode_t::success != ret) {
                        __leave2;
                    }
                    addref();
                    ++_io_pending_count;
                    _send_kick_pending = true;
                    _send_kick_again = false;
                    ++_send_reservation_generation;
                    if (0 == _send_reservation_generation) {
                        ++_send_reservation_generation;
                    }
                    send_reservation_generation = _send_reservation_generation;
                    send_context = _server_context;
                    submit_send = true;
                } else if (send_kick_required && false == socket_handle->send_inflight && _send_kick_pending) {
                    /*
                     * A transport control record can arrive while Adapter
                     * preparation owns a reserved Send. Mark the reservation
                     * for another pass even though no application bytes were
                     * appended through this public send call.
                     */
                    _send_kick_again = true;
                }
                ret = errorcode_t::success;
            } else if (send_kick_required) {
                ret = flush_send_locked(&send_drained, false);
            }
#elif defined __linux__
            /* Adapter/TLS preparation is deferred until after _lock is released. */
            flush_stream_send = send_kick_required;
#else
            if (send_kick_required) {
                ret = flush_send_locked(&send_drained, false);
            }
#endif
        } else {
            if ((nullptr == _session.netsock.event_handle) || (INVALID_SOCKET == _session.netsock.event_handle->fd)) {
                ret = errorcode_t::invalid_context;
                __leave2;
            }
            size_t cbsent = 0;
            ret = get_server_socket()->send(_session.netsock.event_handle, data_ptr, size_data, &cbsent);
        }
    }
    __finally2 {}

#if defined _WIN32 || defined _WIN64
    if (submit_send) {
        ret = network_server::submit_session_send(send_context, this, send_reservation_generation);
    }
#endif
#if defined __linux__
    if (flush_stream_send && (errorcode_t::success == ret)) {
        ret = flush_send_unlocked(&send_drained, false);
    }
#endif
    return ret;
}

return_t network_session::flush_send(bool* drained) {
#if defined __linux__
    return flush_send_unlocked(drained, true);
#else
    return_t ret = errorcode_t::success;
    if (nullptr != drained) {
        *drained = false;
    }
    bool send_drained = false;

    __try2 {
        critical_section_guard guard(_lock);
        if (_operation_admission_closed || _retiring || (nullptr == _session.netsock.event_handle) || (INVALID_SOCKET == _session.netsock.event_handle->fd)) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }
        if (SOCK_STREAM != get_server_socket()->socket_type()) {
            ret = errorcode_t::not_supported;
            __leave2;
        }
        if (errorcode_t::success == ret) {
            ret = flush_send_locked(&send_drained, true);
        }
    }
    __finally2 {}
    if (nullptr != drained) {
        *drained = send_drained;
    }
    return ret;
#endif
}

return_t network_session::send(const byte_t* data_ptr, size_t size_data) { return send((char*)data_ptr, size_data); }

return_t network_session::sendto(const char* data_ptr, size_t size_data, sockaddr_storage_t* addr) {
    return_t ret = errorcode_t::success;

    __try2 {
        critical_section_guard guard(_lock);
        if (_operation_admission_closed || _retiring || (nullptr == _session.netsock.event_handle) || (INVALID_SOCKET == _session.netsock.event_handle->fd)) {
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

network_wire_stream* network_session::getwire_stream() { return &_wire_stream; }

network_stream* network_session::getnetwork_stream() { return &_network_stream; }

network_stream* network_session::getcleartext_stream() { return getnetwork_stream(); }

netstream_base* network_session::getstream() { return &_wire_stream; }

protocol_stream* network_session::getprotocol_stream() { return &_protocol_stream; }

netstream_base* network_session::getrequest() { return &_protocol_stream; }

int network_session::get_priority() const { return _session.priority; }

void network_session::set_priority(int priority) { _session.priority = priority; }

void network_session::close_operation_admission() {
#if defined __linux__
    /*
     * Serialize the admission gate with the final synchronous Wire Send and
     * its epoll interest update. Adapter preparation runs outside this lock;
     * after the gate it observes _operation_admission_closed and rolls back.
     */
    critical_section_guard send_guard(_send_transfer_lock);
#endif
    critical_section_guard guard(_lock);
    _operation_admission_closed = true;
}

bool network_session::begin_retirement(bool close_native_socket) {
    critical_section_guard handshake_guard(_dgram_handshake_lock, get_server_socket()->support_tls() && (SOCK_DGRAM == get_server_socket()->socket_type()));

    {
        critical_section_guard guard(_lock);
#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_consume, [&](basic_stream& dbs) -> void {
                dbs << "[ns] retire begin session=";
                valist va;
                va << this;
                dbs.vaprintf("{1:x}", va);
                dbs << " fd=" << (socket_t)_session.netsock.get_event_socket() << " close_native=" << close_native_socket << " retiring=" << _retiring
                    << " admission_closed=" << _operation_admission_closed << " io_pending=" << _io_pending_count << "\n";
            });
        }
#endif
        if (_retiring) {
            return false;
        }
        _operation_admission_closed = true;
        _retiring = true;
        if (_session.netsock.event_handle) {
            _session.netsock.event_handle->owner_session.store(nullptr);
        }
#if defined _WIN32 || defined _WIN64
        _server_context = nullptr;
        /*
         * Keep _send_kick_pending until its pre-retirement reservation settles.
         * It is also the signal that retire_socket_context() must defer closing
         * the native descriptor while Adapter preparation is still running.
         */
        _send_kick_again = false;
#endif
#if defined __linux__
        _server_context = nullptr;
#endif
        if (false == close_native_socket && _session.netsock.event_handle) {
            /*
             * Datagram Sessions borrow the listener descriptor. Invalidate the
             * wrapper at the retirement transition so an already-delivered IOCP
             * completion cannot destroy an OpenSSL DTLS context through a stale fd
             * before retire_socket_context() runs.
             */
            _session.netsock.event_handle->fd = INVALID_SOCKET;
        }
    }
    notify_wire_send_failed(errorcode_t::disconnect);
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
        if (_operation_admission_closed || _retiring) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        int socktype = get_server_socket()->socket_type();
        bool is_stream = (SOCK_STREAM == socktype);
#if defined __linux__
        if (false == is_stream) {
            /* Datagram reception remains owned by the existing Session path. */
            size_buf_read = _session.buf.buflen;
            buf_read = (byte_t*)_session.buf.buffer;
        }
#endif
        if (is_stream) {
            ret = produce_stream(q, buf_read, size_buf_read, addr);
        } else {
            ret = produce_dgram(q, buf_read, size_buf_read, addr);
        }
    }
    __finally2 {}
    return ret;
}

/*
 * Adopt bytes already received by network_server into the wire-stage queue.
 * Native socket I/O is deliberately outside network_session.
 */
return_t network_session::receive_wire_stream(byte_t* buffer, size_t size) {
    if ((nullptr == buffer) && size) {
        return errorcode_t::invalid_parameter;
    }
    critical_section_guard guard(_lock);
    if (_operation_admission_closed || _retiring) {
        return errorcode_t::invalid_context;
    }
    return _wire_stream.get_read_queue().produce(buffer, size);
}

/*
 * Cross the TLS-adapter boundary: consume owned wire nodes and append only
 * adapter-produced cleartext to network_stream. This keeps socket reception,
 * wire buffering, adapter processing, and Protocol framing as distinct steps.
 */
return_t network_session::transfer_wire_to_network_stream(netstream_data* wire_data, bool* data_ready) {
    if (nullptr == data_ready) {
        return errorcode_t::invalid_parameter;
    }

    /*
     * Wire input is processed by a deferred Consumer after Network Server has
     * already re-armed the next socket Receive. Do not reuse netsession_t::buf
     * here: that storage remains owned by the active native Receive operation.
     * Keep TLS cleartext Send data in a separate per-consume scratch buffer.
     */
    std::vector<char> cleartext_buffer;
    size_t cleartext_capacity = 0;
    if (get_server_socket()->support_tls()) {
        cleartext_capacity = _session.buf.bin.size();
        if (0 == cleartext_capacity) {
            while (nullptr != wire_data) {
                netstream_data* current = wire_data;
                wire_data = wire_data->next();
                current->release();
            }
            return errorcode_t::invalid_parameter;
        }
        try {
            cleartext_buffer.resize(cleartext_capacity);
        } catch (const std::bad_alloc&) {
            while (nullptr != wire_data) {
                netstream_data* current = wire_data;
                wire_data = wire_data->next();
                current->release();
            }
            return errorcode_t::out_of_memory;
        } catch (...) {
            while (nullptr != wire_data) {
                netstream_data* current = wire_data;
                wire_data = wire_data->next();
                current->release();
            }
            return errorcode_t::unexpected;
        }
    }

    return get_server_socket()->transfer_wire_read(_session.netsock.event_handle, wire_data, &_network_stream,
                                                   cleartext_buffer.empty() ? nullptr : cleartext_buffer.data(), cleartext_capacity, data_ready);
}

return_t network_session::produce_stream(t_mlfq<network_session>* q, byte_t* buf_read, size_t size_buf_read, const sockaddr_storage_t* addr) {
    // const sockaddr_storage_t* addr
    // (epoll) nullptr
    // (iocp)  valid
    (void)addr;
    return_t ret = errorcode_t::success;
    critical_section_guard guard(_lock);

    __try2 {
        if (nullptr == q) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_produce, [&](basic_stream& dbs) -> void {
                dbs << "[ns] read " << (socket_t)_session.netsock.get_event_socket() << " size=" << size_buf_read << "\n";
                dump_memory(buf_read, size_buf_read, &dbs, 16, 2, 0, dump_notrunc);
            });
        }
#endif
        ret = receive_wire_stream(buf_read, size_buf_read);
        if (errorcode_t::success != ret) {
            __leave2;
        }
        if (0 == size_buf_read) {
            /* Preserve the existing EOF/zero-byte receive retirement path. */
            ret = errorcode_t::empty;
            __leave2;
        }

        /* Defer adapter processing until the queued Session work is consumed. */
        q->push(get_priority(), this);

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug) && (errorcode_t::success == ret)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_produce, [&](basic_stream& dbs) -> void {
                dbs << "[ns] wire input queued " << (socket_t)_session.netsock.get_event_socket() << "\n";
                dump_memory(buf_read, size_buf_read, &dbs, 16, 2, 0, dump_notrunc);
            });
        }
#endif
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
                    _network_stream.get_read_queue().produce(buf_read, cbread, addr);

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
                _network_stream.get_read_queue().produce(buf_read, cbread, &sa);
                q->push(get_priority(), this);
            }
#elif defined _WIN32 || defined _WIN64
            // udp client address
            cbread = size_buf_read;
            _network_stream.get_read_queue().produce(buf_read, size_buf_read, addr);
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

return_t network_session::get_datagram_peer_state(const sockaddr_storage_t* addr, std::shared_ptr<datagram_peer_state_t>* state) {
    if (nullptr == addr || nullptr == state) {
        return errorcode_t::invalid_parameter;
    }
    state->reset();

    binary_t key;
    return_t key_ret = make_datagram_peer_key(addr, key);
    if (errorcode_t::success != key_ret) {
        return key_ret;
    }

    std::vector<std::shared_ptr<datagram_peer_state_t>> retired;
    const auto now = std::chrono::steady_clock::now();
    const auto idle_timeout = std::chrono::seconds(_datagram_peer_options.peer_idle_timeout_seconds);
    {
        critical_section_guard guard(_dgram_peer_lock);

        /* Expire only idle entries that have no caller pin and no active parser. */
        for (auto iter = _dgram_peer_states.begin(); iter != _dgram_peer_states.end();) {
            std::shared_ptr<datagram_peer_state_t>& candidate = iter->second;
            if (candidate.use_count() == 1) {
                critical_section_guard processing_guard(candidate->processing_lock, false);
                if (processing_guard.try_enter() && (idle_timeout.count() > 0) && (now - candidate->last_activity >= idle_timeout)) {
                    try {
                        retired.push_back(candidate);
                    } catch (...) {
                        ++iter;
                        continue;
                    }
                    iter = _dgram_peer_states.erase(iter);
                    continue;
                }
            }
            ++iter;
        }

        auto found = _dgram_peer_states.find(key);
        if (_dgram_peer_states.end() != found) {
            *state = found->second;
            return errorcode_t::success;
        }

        const size_t maximum = _datagram_peer_options.peer_max_entries;
        if (_dgram_peer_states.size() >= maximum) {
            return errorcode_t::busy;
        }

        try {
            *state = std::make_shared<datagram_peer_state_t>();
            (*state)->key = key;
            _dgram_peer_states.emplace(key, *state);
        } catch (const std::bad_alloc&) {
            state->reset();
            return errorcode_t::out_of_memory;
        } catch (...) {
            state->reset();
            return errorcode_t::unexpected;
        }
    }
    return errorcode_t::success;
}

bool network_session::unregister_datagram_peer(const std::shared_ptr<datagram_peer_state_t>& peer) {
    if (nullptr == peer) {
        return false;
    }

    std::deque<netstream_data*> abandoned;
    bool removed = false;
    {
        /*
         * Admission takes these locks in routing -> registry -> peer order.
         * Retire under the same order so no Consumer can append to the old
         * state between pending-FIFO cleanup and exact-entry removal.
         */
        critical_section_guard routing_guard(_dgram_routing_lock);
        critical_section_guard registry_guard(_dgram_peer_lock);
        {
            critical_section_guard peer_guard(peer->processing_lock);
            abandoned.swap(peer->pending_datagrams);
            peer->processing = false;
        }

        auto found = _dgram_peer_states.find(peer->key);
        if ((_dgram_peer_states.end() != found) && (found->second == peer)) {
            _dgram_peer_states.erase(found);
            removed = true;
        }
    }

    for (netstream_data* datagram : abandoned) {
        datagram->release();
    }
    return removed;
}

return_t network_session::enqueue_datagrams(network_protocol_group* protocol_group, netstream_data* datagrams,
                                            std::vector<std::shared_ptr<datagram_peer_state_t>>* drain_peers) {
    if (nullptr == protocol_group || nullptr == drain_peers) {
        while (datagrams) {
            netstream_data* next = datagrams->next();
            datagrams->release();
            datagrams = next;
        }
        return errorcode_t::invalid_parameter;
    }

    while (datagrams) {
        netstream_data* datagram = datagrams;
        datagrams = datagram->next();
        datagram->set_next(nullptr);

        std::shared_ptr<datagram_peer_state_t> peer;
        return_t ret = get_datagram_peer_state(datagram->get_sockaddr(), &peer);
        if (errorcode_t::busy == ret) {
            /* Capacity rejection is local to this new peer; keep the listener alive. */
            datagram->release();
            continue;
        }
        if (errorcode_t::success != ret) {
            datagram->release();
            while (datagrams) {
                netstream_data* next = datagrams->next();
                datagrams->release();
                datagrams = next;
            }
            return ret;
        }

        bool pending_owns_datagram = false;
        try {
            critical_section_guard peer_guard(peer->processing_lock);
            peer->pending_datagrams.push_back(datagram);
            pending_owns_datagram = true;
            peer->last_activity = std::chrono::steady_clock::now();
            if (false == peer->processing) {
                try {
                    drain_peers->push_back(peer);
                } catch (...) {
                    peer->pending_datagrams.pop_back();
                    pending_owns_datagram = false;
                    throw;
                }
                peer->processing = true;
            }
        } catch (const std::bad_alloc&) {
            if (false == pending_owns_datagram) {
                datagram->release();
            }
            while (datagrams) {
                netstream_data* next = datagrams->next();
                datagrams->release();
                datagrams = next;
            }
            return errorcode_t::out_of_memory;
        } catch (...) {
            if (false == pending_owns_datagram) {
                datagram->release();
            }
            while (datagrams) {
                netstream_data* next = datagrams->next();
                datagrams->release();
                datagrams = next;
            }
            return errorcode_t::unexpected;
        }
    }

    return errorcode_t::success;
}

return_t network_session::drain_datagram_peers(network_protocol_group* protocol_group, const std::vector<std::shared_ptr<datagram_peer_state_t>>& drain_peers,
                                               netstream_data** completed) {
    if (nullptr == protocol_group || nullptr == completed) {
        return errorcode_t::invalid_parameter;
    }
    *completed = nullptr;
    netstream_data* completed_tail = nullptr;
    return_t result = errorcode_t::empty;

    auto append_completed = [&](netstream_data* peer_completed) {
        if (nullptr == peer_completed) {
            return;
        }
        if (nullptr == *completed) {
            *completed = peer_completed;
        } else {
            completed_tail->set_next(peer_completed);
        }
        completed_tail = peer_completed;
        while (completed_tail->next()) {
            completed_tail = completed_tail->next();
        }
        result = errorcode_t::success;
    };

    for (const std::shared_ptr<datagram_peer_state_t>& peer : drain_peers) {
        for (;;) {
            netstream_data* current = nullptr;
            {
                critical_section_guard peer_guard(peer->processing_lock);
                if (peer->pending_datagrams.empty()) {
                    peer->processing = false;
                    break;
                }
                current = peer->pending_datagrams.front();
                peer->pending_datagrams.pop_front();
            }

            netstream_data* peer_completed = nullptr;
            return_t ret = peer->stream.get_read_queue().produce(current->content(), current->size(), current->get_sockaddr());
            current->release();
            if (errorcode_t::success == ret) {
                network_protocol_dispatcher dispatcher;
                ret = dispatcher.read(protocol_group, &peer->stream, &peer->protocol_send, peer.get());
                return_t parse_ret = peer->protocol_send.consume(&peer_completed);
                if (errorcode_t::success == parse_ret) {
                    append_completed(peer_completed);
                } else if ((errorcode_t::empty == parse_ret) && (errorcode_t::success != ret) && (errorcode_t::more_data != ret) && (errorcode_t::not_supported != ret)) {
                    parse_ret = ret;
                }
                if (errorcode_t::success != parse_ret && errorcode_t::empty != parse_ret) {
                    ret = parse_ret;
                }
            }

            if ((errorcode_t::success != ret) && (errorcode_t::empty != ret) && (errorcode_t::more_data != ret) && (errorcode_t::not_supported != ret)) {
                /* A fatal peer-local parse/queue error retires only this peer generation. */
                unregister_datagram_peer(peer);
                break;
            }
        }
    }

    /* A malformed or resource-failed peer must not retire the shared UDP listener. */
    return (nullptr != *completed) ? static_cast<return_t>(errorcode_t::success) : result;
}

return_t network_session::consume(network_protocol_group* protocol_group, netstream_data** ptr_network_stream_buffer, network_protocol_parse_result_t* parse_result) {
    if (parse_result) {
        *parse_result = network_protocol_parse_result_t();
    }
    /*
     * The consumer crosses the wire-to-Network boundary. Socket reception only
     * enqueues wire bytes; the selected adapter drains them into Network input.
     *
     * Keep detached Wire batches ordered, but do not hold the Session lock while
     * an adapter processes them. TLS control-Send callbacks may synchronously
     * wait for a pending IOCP Send completion, whose settlement also needs the
     * Session lock. The operation reference keeps the socket context alive until
     * adapter processing has finished.
     */
    netstream_data* wire_data = nullptr;
    bool transfer_pinned = false;
    return_t wire_ret = errorcode_t::success;
    {
        critical_section_guard transfer_guard(_wire_transfer_lock);
        {
            critical_section_guard guard(_lock);
            if (_operation_admission_closed || _retiring) {
                return errorcode_t::invalid_context;
            }
            wire_ret = _wire_stream.consume(&wire_data);
            if (errorcode_t::success == wire_ret && nullptr != wire_data) {
                addref();
                ++_io_pending_count;
                transfer_pinned = true;
            } else if (errorcode_t::empty == wire_ret) {
                wire_ret = errorcode_t::success;
            }
        }

        if (errorcode_t::success == wire_ret && nullptr != wire_data) {
            bool data_ready = false;
            wire_ret = transfer_wire_to_network_stream(wire_data, &data_ready);
        }
    }
    if (transfer_pinned) {
        /* Release the operation pin only after the transfer-order lock is gone. */
        complete_io_operation();
    }
    if (errorcode_t::success != wire_ret) {
        return wire_ret;
    }

    if (SOCK_DGRAM == get_server_socket()->socket_type()) {
        netstream_data* datagrams = nullptr;
        std::vector<std::shared_ptr<datagram_peer_state_t>> drain_peers;
        return_t datagram_ret = errorcode_t::success;
        {
            /*
             * Serialize queue detachment together with peer-FIFO admission.
             * The lock is released before any Protocol parser runs, so distinct
             * peers retain independent drainers and can progress concurrently.
             */
            critical_section_guard routing_guard(_dgram_routing_lock);
            datagram_ret = _network_stream.get_read_queue().consume(&datagrams);
            if (errorcode_t::success == datagram_ret) {
                datagram_ret = enqueue_datagrams(protocol_group, datagrams, &drain_peers);
            }
        }
        if (errorcode_t::empty == datagram_ret) {
            return errorcode_t::empty;
        }
        netstream_data* completed = nullptr;
        return_t drain_ret = drain_datagram_peers(protocol_group, drain_peers, &completed);
        if (errorcode_t::success != datagram_ret) {
            while (completed) {
                netstream_data* next = completed->next();
                completed->release();
                completed = next;
            }
            return datagram_ret;
        }
        if (nullptr != ptr_network_stream_buffer) {
            *ptr_network_stream_buffer = completed;
        } else {
            while (completed) {
                netstream_data* next = completed->next();
                completed->release();
                completed = next;
            }
        }
        return (nullptr == ptr_network_stream_buffer) ? static_cast<return_t>(errorcode_t::invalid_parameter) : drain_ret;
    }

    network_protocol_dispatcher dispatcher;
    /* Classify the current accumulated input for every parse invocation. Deliver one
     * completed request before parsing a pipelined successor so callback and interim
     * response ordering remain deterministic. */
    return_t ret = dispatcher.read_once(protocol_group, &_network_stream, &_protocol_stream, parse_result, this);

    /*
     * Transport Send data may already be staged while input is being consumed.
     * The private kick advances the Network Stream queue through the existing
     * platform-specific send path and observes in-flight IOCP Send reservations.
     */
    return_t parse_ret = kick_send();
    if (errorcode_t::success != parse_ret) {
        return parse_ret;
    }

    return_t consume_ret = _protocol_stream.consume(ptr_network_stream_buffer);
    if (errorcode_t::success == consume_ret) {
        return (errorcode_t::more_data == ret) ? ret : consume_ret;
    }
    if ((errorcode_t::success != ret) && (errorcode_t::empty != ret) && (errorcode_t::more_data != ret)) {
        return ret;
    }
    if (errorcode_t::more_data == ret) {
        return ret;
    }
    return consume_ret;
}

server_socket* network_session::get_server_socket() { return _session.svr_socket; }

network_session_data* network_session::get_session_data() { return &_session_data; }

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
