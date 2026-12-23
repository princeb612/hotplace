/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   trial_tls_server_socket.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/net/basic/trial/tls_composer.hpp>
#include <hotplace/sdk/net/basic/trial/trial_tls_server_socket.hpp>
#include <hotplace/sdk/net/server/network_session.hpp>
#include <hotplace/sdk/net/server/network_wire_stream.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_new_session_ticket.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_alert.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_application_data.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_builder.hpp>
#include <hotplace/sdk/net/tls/tls/tls.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>
#include <utility>

namespace hotplace {
namespace net {

trial_tls_server_socket::trial_tls_server_socket(tls_version_t minspec, tls_version_t maxspec)
    : naive_tcp_server_socket(),
      _minspec(minspec),
      _maxspec(maxspec),
      _tls13_ticket_store(std::make_shared<tls13_resumption_ticket_store>()),
      _tls12_ticket_store(std::make_shared<tls12_resumption_ticket_store>()),
      _lightweight_session(false) {}

trial_tls_server_socket::~trial_tls_server_socket() {}

void trial_tls_server_socket::set_lightweight_session(bool enabled) { _lightweight_session = enabled; }

return_t trial_tls_server_socket::tls_accept(socket_context_t** handle, socket_t cli_socket) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto session = new tls_session(session_type_t::tls);
        if (_lightweight_session) {
            session->get_keyvalue().set(session_conf_lightweight_session, 1);
        }
        session->set_tls13_resumption_ticket_store(_tls13_ticket_store);
        session->set_tls1_2_resumption_ticket_store(_tls12_ticket_store);
        auto context = new socket_context_t(cli_socket);

        context->handle.session = session;
        *handle = context;

        auto composer = session->get_tls_composer();
        composer->set_minver(_minspec);
        composer->set_maxver(_maxspec);

        {
            auto lambda_send = [this](tls_session* sess, binary_t& bin) -> return_t {
                socket_context_t* ctx = (socket_context_t*)(sess->get_hook_param());
#if defined DEBUG
                if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
                    trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
                        dbs.println("send %p %i", ctx, ctx->fd);
                        dump_memory(bin, &dbs, 16, 3, 0, dump_notrunc);
                    });
                }
#endif
                return send_wire_data(ctx, bin);
            };
            auto lambda = [lambda_send](tls_session* sess, uint32 status) -> return_t {
                return sess->get_tls_composer()->session_status_changed(status, from_server, 1000, lambda_send);
            };

            session->set_hook_change_session_status(lambda);
            session->set_hook_param(context);
        }
    }
    __finally2 {}
    return ret;
}

return_t trial_tls_server_socket::tls_accept_fails(socket_t socket) { return close_socket(socket, true, 0); }

return_t trial_tls_server_socket::tls_stop_accept() { return errorcode_t::success; }

return_t trial_tls_server_socket::read(socket_context_t* handle, int mode, char* ptr_data, size_t size_data, size_t* cbread) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == handle || nullptr == ptr_data) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
#if defined __linux
        if (nullptr == cbread) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
#endif

        auto session = handle->handle.session;
        if (nullptr == session) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        const bool tls_stream = (session_type_t::tls == session->get_type());
        const bool tls12_stream = tls_stream && session->get_tls_protection().is_kindof_tls1_2();
        // The initial ClientHello is parsed before the negotiated TLS version
        // is committed to tls_protection. Keep the configured TLS 1.3 ceiling
        // so fatal alerts from early TLS 1.3 parsing failures can still be sent.
        const bool tls13_candidate = tls_stream && (tls1_3 == _maxspec);
        auto read_and_produce = [&]() -> return_t {
            return_t read_ret = errorcode_t::success;
            if (read_socket_recv & mode) {
                // epoll
                read_ret = naive_tcp_server_socket::read(handle, 0, ptr_data, size_data, cbread);
                if (errorcode_t::success != read_ret) {
                    if (tls12_stream) {
                        session->mark_terminal();
                    }
                    return read_ret;
                }
            }

            size_t ptr_size = 0;
#if defined __linux__
            ptr_size = *cbread;
#elif defined _WIN32 || defined _WIN64
            ptr_size = size_data;
#endif
            if (read_bio_write & mode) {
                // iocp & epoll, handshake, alert. The status hook may compose
                // and send the server's next handshake flight synchronously.
                read_ret = session->get_secure_prosumer()->produce(session, from_client, (byte_t*)ptr_data, ptr_size);
                const tls_version_t negotiated_version = session->get_tls_protection().get_tls_version();
                const bool tls13_stream = tls_stream && (tls1_3 == negotiated_version || (tls13_candidate && (tls1_0 == negotiated_version)));
                // A TLS 1.3 parser or protocol-state failure can queue a fatal alert
                // with bad_format/handshake_failure as well as verification_failure.
                // Flush every locally generated fatal alert before retiring the session.
                if ((errorcode_t::success != read_ret) && tls13_stream && (false == session->is_terminal()) && session->has_alert(from_client, tls_alertlevel_t::fatal)) {
                    return_t alert_ret =
                        tls_flush_alerts(session, from_client, from_server, [this, handle](binary_t& wire) -> return_t { return send_wire_data(handle, wire); });
                    session->mark_terminal();
                    session->reset_session_status();
                    if (errorcode_t::success != alert_ret) {
                        read_ret = alert_ret;
                    }
                }
                if ((errorcode_t::success != read_ret) && tls12_stream) {
                    session->mark_terminal();
                }
            }
            return read_ret;
        };

        if (tls_stream) {
            // Serialize TLS stream parsing and alert-record writes against
            // concurrent application-record serialization in both versions.
            {
                critical_section_guard io_guard(session->get_tls_io_lock());
                ret = read_and_produce();
            }
            /*
             * Control ciphertext is queued while the TLS I/O lock is held.
             * Wait only after releasing it: an already-reserved IOCP plaintext
             * preparation may need that lock before it can submit the queued
             * Wire head. The Wire FIFO keeps the control flight ahead of it.
             */
            network_session* owner = handle->owner_session.load();
            if (owner && owner->is_server_managed()) {
                return_t control_ret = owner->wait_control_wire();
                if (errorcode_t::success != control_ret) {
                    ret = control_ret;
                }
            }
        } else {
            ret = read_and_produce();
        }
        if (errorcode_t::success != ret) {
            __leave2;
        }
        if (read_ssl_read & mode) {
            // iocp & epoll, application_data
            ret = session->get_secure_prosumer()->consume(socket_type(), 0, ptr_data, size_data, cbread, nullptr, 0);
        }
    }
    __finally2 {}
    return ret;
}

return_t trial_tls_server_socket::send_wire_data(socket_context_t* handle, const binary_t& wire) {
    if (nullptr == handle) {
        return errorcode_t::invalid_parameter;
    }

    /*
     * Once attached, Network Server owns native Wire progression and its
     * completion lifetime. Keep the direct synchronous path only for the
     * pre-Session bootstrap/standalone adapter case.
     */
    network_session* owner = handle->owner_session.load();
    if (handle->session_attached.load()) {
        if (nullptr == owner) {
            return errorcode_t::invalid_context;
        }
        if (owner->is_server_managed()) {
            return owner->queue_control_wire(wire);
        }
    }

    network_wire_stream* wire_stream = nullptr;
    return_t ret = handle->ensure_wire_stream(&wire_stream);
    if (errorcode_t::success != ret) {
        return ret;
    }
    ret = wire_stream->enqueue_send(wire);
    if (errorcode_t::success != ret) {
        return ret;
    }

    bool drained = false;
    while (false == drained) {
        ret = wire_stream->flush_send(
            [this, handle](const char* data, size_t size, size_t* sent) -> return_t { return naive_tcp_server_socket::send(handle, data, size, sent); }, &drained);
        if (errorcode_t::success != ret) {
            break;
        }
        if (drained) {
            break;
        }
        ret = wait_socket(handle->fd, get_wto(), SOCK_WAIT_WRITABLE);
        if (errorcode_t::success != ret) {
            break;
        }
    }
    return ret;
}

return_t trial_tls_server_socket::flush_send(socket_context_t* handle, bool* drained) {
    if ((nullptr == handle) || (nullptr == drained)) {
        return errorcode_t::invalid_parameter;
    }

    if (nullptr == handle->wire_stream) {
        *drained = true;
        return errorcode_t::success;
    }
    return_t ret = handle->wire_stream->flush_send(
        [this, handle](const char* data, size_t size, size_t* sent) -> return_t { return naive_tcp_server_socket::send(handle, data, size, sent); }, drained);
    if (errorcode_t::success != ret) {
        retire_transport(handle);
    }
    return ret;
}

return_t trial_tls_server_socket::send(socket_context_t* handle, const char* ptr_data, size_t size_data, size_t* cbsent) {
    return send_application_data(handle, ptr_data, size_data, cbsent, false);
}

return_t trial_tls_server_socket::prepare_send(socket_context_t* handle, const char* ptr_data, size_t size_data, size_t* cbprepared) {
    return send_application_data(handle, ptr_data, size_data, cbprepared, true);
}

return_t trial_tls_server_socket::send_application_data(socket_context_t* handle, const char* ptr_data, size_t size_data, size_t* cbsent, bool prepare_only) {
    return_t ret = errorcode_t::success;
    if (nullptr != cbsent) {
        *cbsent = 0;
    }
    __try2 {
        if (nullptr == handle || (nullptr == ptr_data && 0 != size_data)) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto session = handle->handle.session;
        if (nullptr == session) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        auto protection = &session->get_tls_protection();
        const bool tls12_stream = (session_type_t::tls == session->get_type()) && protection->is_kindof_tls1_2();

        auto send_impl = [&]() -> return_t {
            return_t send_ret = errorcode_t::success;
            __try2 {
                if (session->is_terminal()) {
                    send_ret = errorcode_t::disconnect;
                    __leave2;
                }

                auto send_wire = [this, handle](tls_session*, binary_t& wire) -> return_t { return send_wire_data(handle, wire); };

                bool peer_renegotiation_pending = false;
                bool application_transport_attempted = false;
                auto send_record = [&]() -> return_t {
                    network_wire_stream* wire_stream = nullptr;
                    return_t send_ret = handle->ensure_wire_stream(&wire_stream);
                    if (errorcode_t::success != send_ret) {
                        return send_ret;
                    }

                    binary_t bin;
                    tls_record_application_data record(session, (byte_t*)ptr_data, size_data);
                    return_t write_ret = record.write(from_server, bin);
                    if (errorcode_t::success != write_ret) {
                        return write_ret;
                    }

                    application_transport_attempted = true;
                    send_ret = wire_stream->enqueue_send(std::move(bin));
                    if (errorcode_t::success != send_ret) {
                        return send_ret;
                    }

                    if (prepare_only) {
                        // IOCP owns native transport progress. Keep the exact
                        // ciphertext in the adapter FIFO for its async lease.
                        return errorcode_t::success;
                    }

                    // Preserve synchronous callers' one-shot nonblocking
                    // progress attempt and explicit flush continuation.
                    bool drained = false;
                    return wire_stream->flush_send(
                        [this, handle](const char* data, size_t size, size_t* sent) -> return_t { return naive_tcp_server_socket::send(handle, data, size, sent); },
                        &drained);
                };

                auto send_application_data = [&]() -> return_t {
                    peer_renegotiation_pending = false;
                    application_transport_attempted = false;
                    critical_section_guard io_guard(session->get_tls_io_lock());
                    if (session->is_terminal()) {
                        return errorcode_t::disconnect;
                    }
                    // TLS 1.2 may join a peer-initiated renegotiation. TLS 1.3
                    // uses the same lock to serialize traffic-key/record-number
                    // changes with the receive-side alert path.
                    if (tls12_stream && (tls_flow_t::renegotiation == protection->get_flow())) {
                        peer_renegotiation_pending = true;
                        return errorcode_t::success;
                    }
                    return send_record();
                };

                bool renegotiation_attempted = false;
                send_ret = send_application_data();

                if (peer_renegotiation_pending) {
                    // A preparation-only caller cannot synchronously drive a
                    // TLS 1.2 handshake flight. Leave it to the adapter's
                    // synchronous control path rather than mixing it with the
                    // queued application-data completion path.
                    if (prepare_only) {
                        send_ret = errorcode_t::not_supported;
                        __leave2;
                    }
                    // Join a peer-initiated exchange; do not send application
                    // data under the old connection state.
                    renegotiation_attempted = true;
                    tls_composer composer(session);
                    composer.set_minver(tls1_2);
                    composer.set_maxver(tls1_2);
                    send_ret = composer.handshake(from_server, get_wto(), send_wire);
                    if (errorcode_t::success != send_ret) {
                        retire_transport(handle);
                        __leave2;
                    }
                    send_ret = send_application_data();
                    if (peer_renegotiation_pending) {
                        send_ret = errorcode_t::handshake_failure;
                    }
                } else if ((errorcode_t::exceed == send_ret) && tls12_stream) {
                    if (prepare_only) {
                        // Record-number exhaustion requires a synchronous
                        // renegotiation flight; do not start it from IOCP prep.
                        __leave2;
                    }
                    if (session->is_terminal()) {
                        send_ret = errorcode_t::disconnect;
                        retire_transport(handle);
                        __leave2;
                    }

                    constexpr uint64 sequence_max = ~static_cast<uint64>(0);
                    constexpr uint64 sequence_reserve = 65535;
                    constexpr uint64 sequence_reserve_start = sequence_max - (sequence_reserve - 1);
                    const bool reserve_reached = session->get_recordno(from_server) >= sequence_reserve_start;
                    if (true == reserve_reached) {
                        const bool renegotiation_enabled = (0 != session->get_keyvalue().get(session_conf_enable_tls12_renegotiation));
                        const bool secure_renegotiation = (0 != session->get_keyvalue().get(session_tls12_secure_renegotiation));
                        if ((false == renegotiation_enabled) || (false == secure_renegotiation)) {
                            // The application record cannot be sent and the server
                            // is not permitted to start a secure renegotiation.
                            retire_transport(handle);
                            __leave2;
                        }

                        renegotiation_attempted = true;
                        tls_composer composer(session);
                        composer.set_minver(tls1_2);
                        composer.set_maxver(tls1_2);
                        send_ret = composer.handshake(from_server, get_wto(), send_wire);
                        if (errorcode_t::success != send_ret) {
                            retire_transport(handle);
                            __leave2;
                        }

                        // Retry only after both Finished messages and the
                        // receive-side status-hook send callback have completed.
                        send_ret = send_application_data();
                        if (peer_renegotiation_pending) {
                            send_ret = errorcode_t::handshake_failure;
                        }
                    }
                }

                if (errorcode_t::success != send_ret) {
                    if (session->is_terminal() || renegotiation_attempted || application_transport_attempted) {
                        retire_transport(handle);
                    }
                    __leave2;
                }
                if (nullptr != cbsent) {
                    *cbsent = size_data;
                }
            }
            __finally2 {}
            return send_ret;
        };

        if (tls12_stream) {
            // The coordinator serializes the TLS 1.2 renegotiation flight,
            // while the shared I/O lock is released before waiting for Wire
            // completion. This prevents duplicate HelloRequest attempts.
            critical_section_guard application_send_guard(session->get_application_send_lock());
            ret = send_impl();
        } else {
            // Preserve the pre-existing TLS 1.3/DTLS send path.
            ret = send_impl();
        }

        /*
         * A failed TLS 1.2 send may call retire_transport(), waking the
         * Network Server event loop and allowing it to destroy `handle`.
         * Do not inspect the socket context after send_impl() reports failure.
         */
        if (errorcode_t::success == ret) {
            network_session* owner = handle->owner_session.load();
            if (owner && owner->is_server_managed()) {
                return_t control_ret = owner->wait_control_wire();
                if (errorcode_t::success != control_ret) {
                    // The Network Server completion/retirement path reports
                    // this failure and owns socket-context teardown. The
                    // context may already be gone when the wait is released.
                    ret = control_ret;
                }
            }
        }
    }
    __finally2 {}
    return ret;
}

return_t trial_tls_server_socket::issue_new_session_ticket(socket_context_t* handle) {
    return_t ret = errorcode_t::success;
    tls_record* record = nullptr;
    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto session = handle->handle.session;
        if (nullptr == session) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }
        if (INVALID_SOCKET == handle->fd) {
            ret = errorcode_t::not_open;
            __leave2;
        }

        auto& protection = session->get_tls_protection();
        if ((session_type_t::tls != session->get_type()) || (false == protection.is_kindof_tls1_3())) {
            ret = errorcode_t::not_supported;
            __leave2_trace(ret);
        }
        // Serialize the state check, ticket creation, and protected record
        // write against concurrent application-data and handshake I/O.
        critical_section_guard io_guard(session->get_tls_io_lock());

        if (session->is_terminal()) {
            ret = errorcode_t::disconnect;
            __leave2;
        }

        const uint32 finished_status = session_status_server_finished | session_status_client_finished;
        const uint32 current_status = session->get_session_status();
        if ((tls_flow_t::one_rtt != protection.get_flow()) || (finished_status != (current_status & finished_status))) {
            ret = errorcode_t::bad_request;
            __leave2_trace(ret);
        }

        tls_record_builder builder;
        record = builder.set(from_server).construct().set_protected(true).build(tls_content_type_t::handshake, session);
        if (nullptr == record) {
            ret = errorcode_t::internal_error;
            __leave2;
        }
        *record << new tls_handshake_new_session_ticket(session);

        binary_t wire;
        ret = record->write(from_server, wire);
        if (errorcode_t::success != ret) {
            __leave2_trace(ret);
        }
        if (wire.empty()) {
            ret = errorcode_t::internal_error;
            __leave2;
        }

        ret = send_wire_data(handle, wire);
        if (errorcode_t::success != ret) {
            // The ticket and record sequence may already have been committed
            // locally. A failed transport write makes this connection unusable.
            session->mark_terminal();
            retire_transport(handle);
        }
    }
    __finally2 {
        if (record) {
            record->release();
        }
    }
    if (errorcode_t::success == ret) {
        network_session* owner = handle->owner_session.load();
        if (owner && owner->is_server_managed()) {
            // A failed async Wire completion already drives Network Server
            // Session retirement; do not touch the adapter context afterward.
            ret = owner->wait_control_wire();
        }
    }
    return ret;
}

return_t trial_tls_server_socket::request_post_handshake_auth(socket_context_t* handle, const binary_t& request_context,
                                                              std::function<return_t(tls_handshake_certificate_request*)> configure) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto session = handle->handle.session;
        if (nullptr == session) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }
        if (INVALID_SOCKET == handle->fd) {
            ret = errorcode_t::not_open;
            __leave2;
        }

        bool control_send_requested = false;
        bool control_send_wait_failed = false;
        ret = session->get_tls_composer()->request_post_handshake_auth(request_context, configure,
                                                                       [this, handle, &control_send_requested](tls_session*, binary_t& wire) -> return_t {
                                                                           control_send_requested = true;
                                                                           return send_wire_data(handle, wire);
                                                                       });
        if (errorcode_t::success == ret) {
            network_session* owner = handle->owner_session.load();
            if (owner && owner->is_server_managed()) {
                ret = owner->wait_control_wire();
                control_send_wait_failed = (errorcode_t::success != ret);
            }
        }
        // A failed asynchronous control-Wire completion is already handled
        // by Network Server retirement; the adapter context may be destroyed.
        if ((false == control_send_wait_failed) && (errorcode_t::success != ret) && (session->is_terminal() || control_send_requested)) {
            session->mark_terminal();
            retire_transport(handle);
        }
    }
    __finally2 {}
    return ret;
}

return_t trial_tls_server_socket::retire_transport(socket_context_t* handle) {
    if (nullptr == handle) {
        return errorcode_t::invalid_parameter;
    }

    auto session = handle->handle.session;
    if (nullptr != session) {
        session->mark_terminal();
        session->get_secure_prosumer()->notify_transport_closed();
    }

    // The socket context is owned by network_session/the event loop. Request
    // shutdown only; mux_disconnect/read failure is responsible for retirement.
    if (INVALID_SOCKET != handle->fd) {
#if defined __linux__
        ::shutdown(handle->fd, SHUT_RDWR);
#elif defined _WIN32 || defined _WIN64
        ::shutdown(handle->fd, SD_BOTH);
#endif
    }
    return errorcode_t::success;
}

uint32 trial_tls_server_socket::get_wto() const { return 1000; }

bool trial_tls_server_socket::support_tls() const { return true; }

uint32 trial_tls_server_socket::get_scheme() const { return socket_scheme_tls | socket_scheme_trial | socket_scheme_server; }

}  // namespace net
}  // namespace hotplace
