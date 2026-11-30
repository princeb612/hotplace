/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   trial_tls_client_socket.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/nostd/exception.hpp>
#include <hotplace/sdk/net/basic/trial/tls_composer.hpp>
#include <hotplace/sdk/net/basic/trial/trial_tls_client_socket.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_alert.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_application_data.hpp>
#include <hotplace/sdk/net/tls/tls/tls.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>

namespace hotplace {
namespace net {

trial_tls_client_socket::trial_tls_client_socket(tls_version_t spec)
    : secure_client_socket(spec), _tls12_ticket_store(std::make_shared<tls1_2_resumption_ticket_store>()) {
    auto session = get_session();
    session->set_type(session_type_t::tls);
    session->set_tls1_2_resumption_ticket_store(_tls12_ticket_store);
    session->get_keyvalue().set(session_client_session_ticket_offer_enabled, 1);
}

trial_tls_client_socket::trial_tls_client_socket(const tls_session& resumption_source, tls_version_t spec)
    : secure_client_socket(spec, tls_session_ptr(resumption_source.duplicate(tls_session_copy_t::resumption))),
      _tls12_ticket_store(std::make_shared<tls1_2_resumption_ticket_store>()) {
    auto session = get_session();
    if (session_type_t::tls != session->get_type()) {
        throw exception(errorcode_t::bad_request);
    }
    if ((0 != session->get_session_status()) || (tls_handshake_type_t::client_hello != session->get_session_info(from_client).get_status()) ||
        (tls_handshake_type_t::client_hello != session->get_session_info(from_server).get_status())) {
        throw exception(errorcode_t::bad_request);
    }
    session->set_tls1_2_resumption_ticket_store(_tls12_ticket_store);
    session->get_keyvalue().set(session_client_session_ticket_offer_enabled, 1);
}

trial_tls_client_socket::~trial_tls_client_socket() {}

return_t trial_tls_client_socket::send(const char* ptr_data, size_t size_data, size_t* cbsent) {
    return_t ret = errorcode_t::success;
    critical_section_guard send_guard(_send_lock);
    __try2 {
        if (nullptr == ptr_data || nullptr == cbsent) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        *cbsent = 0;

        auto session = get_session();
        auto& protection = session->get_tls_protection();
        const bool tls12_stream = (session_type_t::tls == session->get_type()) && protection.is_kindof_tls1_2();
        const bool tls13_stream = (session_type_t::tls == session->get_type()) && protection.is_kindof_tls1_3();
        const auto flow = protection.get_flow();
        const bool peer_requested_renegotiation = tls12_stream && (tls_flow_t::renegotiation == flow);
        bool renegotiation_attempted = peer_requested_renegotiation;

        // A received HelloRequest has already moved the session into the
        // renegotiation flow. Answer it before attempting application data.
        if (true == peer_requested_renegotiation) {
            tls_composer composer(session);
            composer.set_minver(tls1_2);
            composer.set_maxver(tls1_2);
            ret = composer.handshake(from_client, get_wto(), [this](tls_session*, binary_t& wire) -> return_t { return do_send(wire); });
            if (errorcode_t::success != ret) {
                retire_transport();
                __leave2;
            }
        }

        auto serialize_application_data = [session, ptr_data, size_data](binary_t& wire) -> return_t {
            tls_record_application_data record(session, (byte_t*)ptr_data, size_data);
            return record.write(from_client, wire);
        };

        binary_t bin;
        if (tls13_stream) {
            // Serialize the TLS 1.3 record and its transport write under the
            // same lock used by the receive-side alert/handshake path.
            critical_section_guard io_guard(session->get_tls_io_lock());
            ret = serialize_application_data(bin);
            if (errorcode_t::success != ret) {
                __leave2;
            }
            ret = do_send(bin);
            if (errorcode_t::success != ret) {
                retire_transport();
                __leave2;
            }
            *cbsent = size_data;
            __leave2;
        }

        ret = serialize_application_data(bin);
        if ((errorcode_t::exceed == ret) && (true == tls12_stream) && (false == peer_requested_renegotiation)) {
            constexpr uint64 sequence_max = ~static_cast<uint64>(0);
            constexpr uint64 sequence_reserve = 65535;
            constexpr uint64 sequence_reserve_start = sequence_max - (sequence_reserve - 1);
            const bool reserve_reached = session->get_recordno(from_client) >= sequence_reserve_start;
            const uint32 completed_status = session_status_client_finished | session_status_server_finished;
            const uint32 session_status = session->get_session_status();
            const bool established = (tls_flow_t::one_rtt == flow) && (completed_status == (session_status & completed_status));
            if (true == reserve_reached && true == established) {
                renegotiation_attempted = true;
                tls_composer composer(session);
                composer.set_minver(tls1_2);
                composer.set_maxver(tls1_2);
                ret = composer.handshake(from_client, get_wto(), [this](tls_session*, binary_t& wire) -> return_t { return do_send(wire); });
                if (errorcode_t::success != ret) {
                    retire_transport();
                    __leave2;
                }

                bin.clear();
                ret = serialize_application_data(bin);
                if (errorcode_t::success != ret) {
                    retire_transport();
                    __leave2;
                }
            }
        }

        if (errorcode_t::success != ret) {
            if (session->is_terminal() || renegotiation_attempted) {
                retire_transport();
            }
            __leave2;
        }

        ret = do_send(bin);
        if (errorcode_t::success != ret) {
            retire_transport();
            __leave2;
        }
        *cbsent = size_data;
    }
    __finally2 {}
    return ret;
}

return_t trial_tls_client_socket::authenticate_post_handshake_auth(const binary_t& request_context) {
    return_t ret = errorcode_t::success;
    critical_section_guard send_guard(_send_lock);
    auto session = get_session();
    if (nullptr == session) {
        return errorcode_t::no_session;
    }
    if (INVALID_SOCKET == get_socket()) {
        return errorcode_t::not_open;
    }

    ret = session->get_tls_composer()->authenticate_post_handshake_auth(request_context, [this](tls_session*, binary_t& wire) -> return_t { return do_send(wire); });
    if ((errorcode_t::success != ret) && session->is_terminal()) {
        retire_transport();
    }
    return ret;
}

return_t trial_tls_client_socket::decline_post_handshake_auth(const binary_t& request_context) {
    return_t ret = errorcode_t::success;
    critical_section_guard send_guard(_send_lock);
    auto session = get_session();
    if (nullptr == session) {
        return errorcode_t::no_session;
    }
    if (INVALID_SOCKET == get_socket()) {
        return errorcode_t::not_open;
    }

    ret = session->get_tls_composer()->decline_post_handshake_auth(request_context, [this](tls_session*, binary_t& wire) -> return_t { return do_send(wire); });
    if ((errorcode_t::success != ret) && session->is_terminal()) {
        retire_transport();
    }
    return ret;
}

return_t trial_tls_client_socket::close() {
    critical_section_guard send_guard(_send_lock);
    return client_socket_prosumer::close();
}

return_t trial_tls_client_socket::do_send(binary_t& bin) {
    return_t ret = errorcode_t::success;
    if (bin.empty()) {
        ret = errorcode_t::empty;
    } else {
        size_t sent = 0;
        ret = secure_client_socket::send((char*)bin.data(), bin.size(), &sent);
        if (errorcode_t::success == ret && sent != bin.size()) {
            ret = errorcode_t::send_failure;
        }
        if (errorcode_t::success != ret) {
            get_session()->mark_terminal();
        }
    }
    return ret;
}

return_t trial_tls_client_socket::retire_transport() {
    return_t ret = errorcode_t::success;
    return_t test = errorcode_t::success;
    get_session()->mark_terminal();

    test = do_transport_disconnect();
    if ((errorcode_t::success == ret) && (errorcode_t::success != test)) {
        ret = test;
    }

    test = stop_consumer();
    if ((errorcode_t::success == ret) && (errorcode_t::success != test)) {
        ret = test;
    }

    test = do_close();
    if ((errorcode_t::success == ret) && (errorcode_t::success != test)) {
        ret = test;
    }
    return ret;
}

int trial_tls_client_socket::socket_type() const { return SOCK_STREAM; }

uint32 trial_tls_client_socket::get_scheme() const { return socket_scheme_tls | socket_scheme_trial | socket_scheme_client; }

}  // namespace net
}  // namespace hotplace
