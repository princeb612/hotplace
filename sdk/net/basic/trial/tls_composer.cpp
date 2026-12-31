/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_composer.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/nostd/exception.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/crypto/basic/openssl_prng.hpp>
#include <hotplace/sdk/net/basic/trial/tls_composer.hpp>
#include <hotplace/sdk/net/tls/dtls_record_publisher.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_builder.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_certificate.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_certificate_request.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_certificate_verify.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_finished.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_key_update.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_alert.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_application_data.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_builder.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_records.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_protection.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

namespace {

bool tls13_pha_server_authentication_is_eligible(tls_session* session) {
    if (nullptr == session) {
        return false;
    }

    const uint32 current_status = session->get_session_status();
    const auto& session_values = session->get_keyvalue();
    const uint16 offered_psk_count = session_values.get(session_client_psk_identity_count);
    const uint16 selected_psk_identity = session_values.get(session_server_psk_selected_identity);
    const bool selected_psk = (0 != offered_psk_count) && (selected_psk_identity < offered_psk_count);
    const bool selected_ticket_resumption = (0 != session_values.get(session_server_psk_is_resumption));

    const bool external_psk_certificate_authentication = (0 != session_values.get(session_client_cert_with_extern_psk_negotiated));

    // RFC 9846 permits ticket-resumption PHA. RFC 9973 also permits PHA after
    // external-PSK authentication when the type-33 profile was negotiated.
    if (selected_psk) {
        return (selected_ticket_resumption && (false == external_psk_certificate_authentication)) ||
               ((false == selected_ticket_resumption) && external_psk_certificate_authentication);
    }
    if (selected_ticket_resumption || external_psk_certificate_authentication) {
        return false;
    }

    return (0 != (session_status_server_cert_verified & current_status));
}

}  // namespace

tls_composer::tls_composer(tls_session* session) : _session(session), _minspec(tls1_2), _maxspec(tls1_3) {
    auto session_type = session->get_type();
    switch (session_type) {
        case session_type_t::dtls: {
            auto& publisher = session->get_dtls_record_publisher();
            publisher.set_fragment_size(1024);
            publisher.set_segment_size(1024);
            publisher.set_flags(dtls_record_publisher_multi_handshakes);
        } break;
        case session_type_t::quic:
        case session_type_t::quic2: {
            _minspec = tls1_3;
        } break;
        default:
            break;
    }
}

tls_composer::~tls_composer() {}

return_t tls_composer::set_main_handshake_certificate_request(std::function<return_t(tls_handshake_certificate_request*)> configure) {
    if (nullptr == configure) {
        return errorcode_t::invalid_parameter;
    }
    auto session = get_session();
    if (nullptr == session) {
        return errorcode_t::invalid_context;
    }
    if (session_type_t::tls != session->get_type()) {
        return errorcode_t::not_supported;
    }
    critical_section_guard io_guard(session->get_tls_io_lock());
    if (session->is_terminal()) {
        return errorcode_t::disconnect;
    }
    if (0 != session->get_session_status()) {
        return errorcode_t::bad_request;
    }
    _main_handshake_certificate_request_configure = std::move(configure);
    return errorcode_t::success;
}

return_t tls_composer::set_client_hello_configure(std::function<return_t(tls_handshake*, tls_direction_t)> configure) {
    if (nullptr == configure) {
        return errorcode_t::invalid_parameter;
    }
    auto session = get_session();
    if (nullptr == session) {
        return errorcode_t::invalid_context;
    }
    if (session_type_t::tls != session->get_type()) {
        return errorcode_t::not_supported;
    }
    critical_section_guard io_guard(session->get_tls_io_lock());
    if (session->is_terminal()) {
        return errorcode_t::disconnect;
    }
    if (0 != session->get_session_status()) {
        return errorcode_t::bad_request;
    }
    _client_hello_configure = std::move(configure);
    return errorcode_t::success;
}

return_t tls_composer::handshake(tls_direction_t dir, unsigned wto, std::function<void(tls_session*, binary_t&)> func) {
    if (nullptr == func) {
        return errorcode_t::invalid_parameter;
    }
    auto session = get_session();
    auto session_type = session->get_type();
    if ((session_type_t::tls == session_type || session_type_t::dtls == session_type) && (from_client == dir || from_server == dir)) {
        return handshake(dir, wto, std::function<return_t(tls_session*, binary_t&)>([func](tls_session* session, binary_t& bin) -> return_t {
                             func(session, bin);
                             return errorcode_t::success;
                         }));
    }
    if ((session_type_t::quic == session_type || session_type_t::quic2 == session_type) && (from_client == dir)) {
        return do_quic_client_handshake(wto, func);
    }
    return errorcode_t::not_supported;
}

return_t tls_composer::handshake(tls_direction_t dir, unsigned wto, std::function<return_t(tls_session*, binary_t&)> func) {
    if (nullptr == func) {
        return errorcode_t::invalid_parameter;
    }
    auto session = get_session();
    auto session_type = session->get_type();
    if (session_type_t::tls != session_type && session_type_t::dtls != session_type) {
        return errorcode_t::not_supported;
    }
    if (from_client == dir) {
        return do_tls_client_handshake(wto, func);
    }
    if (from_server == dir) {
        return do_tls_server_handshake(wto, func);
    }
    return errorcode_t::not_supported;
}

return_t tls_composer::request_post_handshake_auth(const binary_t& request_context, std::function<return_t(tls_handshake_certificate_request*)> configure,
                                                   std::function<return_t(tls_session*, binary_t&)> send) {
    return_t ret = errorcode_t::success;
    tls_record* record = nullptr;
    tls_handshake_certificate_request* request = nullptr;
    __try2 {
        auto session = get_session();
        if (nullptr == session || nullptr == configure || nullptr == send) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (request_context.size() > 255) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto& protection = session->get_tls_protection();
        if ((session_type_t::tls != session->get_type()) || (false == protection.is_kindof_tls1_3())) {
            ret = errorcode_t::not_supported;
            __leave2_trace(ret);
        }
        if (session->is_terminal()) {
            ret = errorcode_t::disconnect;
            __leave2;
        }

        critical_section_guard io_guard(session->get_tls_io_lock());

        // Preserve the RFC 9846 ticket-resumption path and permit external-PSK
        // PHA only after successful RFC 9973 type-33 negotiation.
        const auto& session_values = session->get_keyvalue();
        const uint16 offered_psk_count = session_values.get(session_client_psk_identity_count);
        const uint16 selected_psk_identity = session_values.get(session_server_psk_selected_identity);
        const bool selected_psk = (0 != offered_psk_count) && (selected_psk_identity < offered_psk_count);
        const bool selected_ticket_resumption = (0 != session_values.get(session_server_psk_is_resumption));
        const bool external_psk_certificate_authentication = (0 != session_values.get(session_client_cert_with_extern_psk_negotiated));
        const bool psk_authentication_eligible = selected_psk ? ((selected_ticket_resumption && (false == external_psk_certificate_authentication)) ||
                                                                 ((false == selected_ticket_resumption) && external_psk_certificate_authentication))
                                                              : ((false == selected_ticket_resumption) && (false == external_psk_certificate_authentication));
        if (false == psk_authentication_eligible) {
            ret = errorcode_t::not_supported;
            __leave2_trace(ret);
        }

        const uint32 finished_status = session_status_server_finished | session_status_client_finished;
        const uint32 current_status = session->get_session_status();
        if ((tls_flow_t::one_rtt != protection.get_flow()) || (finished_status != (current_status & finished_status)) ||
            (0 == session_values.get(session_client_post_handshake_auth))) {
            ret = errorcode_t::bad_request;
            __leave2_trace(ret);
        }

        tls_record_builder builder;
        record = builder.set(from_server).construct().set_protected(true).build(tls_content_type_t::handshake, session);
        if (nullptr == record) {
            ret = errorcode_t::internal_error;
            __leave2;
        }

        request = new tls_handshake_certificate_request(session);
        request->set_request_context(request_context);
        ret = configure(request);
        if (errorcode_t::success != ret) {
            __leave2_trace(ret);
        }

        *record << request;
        request = nullptr;  // ownership is now held by the record's Handshake collection

        bool send_attempted = false;
        ret = do_tls_compose(record, from_server, [&](tls_session* current, binary_t& wire) -> return_t {
            send_attempted = true;
            return send(current, wire);
        });
        if (errorcode_t::success != ret) {
            if (send_attempted || session->is_terminal()) {
                // A transport failure or a failure after record protection starts
                // makes the PHA request ambiguous; do not reuse this session.
                session->mark_terminal();
            } else {
                // CertificateRequest serialization failed before record
                // protection and before handshake postprocessing changed the
                // transcript. Send a protected TLS 1.3 fatal alert with the
                // still-current write sequence number instead of leaving EOF.
                tls_records alerts;
                tls_record_builder alert_builder;
                alert_builder.set(from_server).construct().add(&alerts, tls_content_type_t::alert, session, [&](tls_record* alert_record) -> return_t {
                    auto protected_record = dynamic_cast<tls_record_application_data*>(alert_record);
                    if (nullptr != protected_record) {
                        *protected_record << new tls_record_alert(session, tls_alertlevel_t::fatal, tls_alertdesc_t::internal_error);
                        return errorcode_t::success;
                    }

                    auto alert = dynamic_cast<tls_record_alert*>(alert_record);
                    if (nullptr == alert) {
                        return errorcode_t::invalid_context;
                    }
                    alert->set(tls_alertlevel_t::fatal, tls_alertdesc_t::internal_error);
                    return errorcode_t::success;
                });
                return_t alert_ret = alert_builder.get_returncode();
                if (errorcode_t::success == alert_ret) {
                    alert_ret = do_tls_compose(&alerts, from_server, [&](tls_session* current, binary_t& wire) -> return_t { return send(current, wire); });
                }
                if (errorcode_t::success != alert_ret) {
                    session->mark_terminal();
                    ret = alert_ret;
                } else {
                    ret = errorcode_t::handshake_failure;
                }
            }
        }
    }
    __finally2 {
        if (request) {
            request->release();
        }
        if (record) {
            record->release();
        }
    }
    return ret;
}

return_t tls_composer::decline_post_handshake_auth(const binary_t& request_context, std::function<return_t(tls_session*, binary_t&)> send) {
    return_t ret = errorcode_t::success;
    tls_record* record = nullptr;
    tls_handshake_certificate* certificate = nullptr;
    tls_handshake_finished* finished = nullptr;
    __try2 {
        auto session = get_session();
        if (nullptr == session || nullptr == send) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (request_context.size() > 255) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto& protection = session->get_tls_protection();
        if ((session_type_t::tls != session->get_type()) || (false == protection.is_kindof_tls1_3())) {
            ret = errorcode_t::not_supported;
            __leave2_trace(ret);
        }
        if (session->is_terminal()) {
            ret = errorcode_t::disconnect;
            __leave2;
        }

        critical_section_guard io_guard(session->get_tls_io_lock());
        const uint32 finished_status = session_status_server_finished | session_status_client_finished;
        const uint32 current_status = session->get_session_status();
        if ((tls_flow_t::one_rtt != protection.get_flow()) || (finished_status != (current_status & finished_status)) ||
            (false == tls13_pha_server_authentication_is_eligible(session)) || (false == session->has_pending_certificate_request_context(request_context))) {
            ret = errorcode_t::bad_request;
            __leave2_trace(ret);
        }

        // This operation explicitly declines authentication. A locally configured
        // identity does not require the client to use it for this request.

        // Arm the expected Certificate -> Finished sequence before the first
        // PHA response message is serialized.
        session->set_pha_certificate_response(request_context, false);

        tls_record_builder builder;
        record = builder.set(from_client).construct().set_protected(true).build(tls_content_type_t::handshake, session);
        if (nullptr == record) {
            ret = errorcode_t::internal_error;
            __leave2;
        }

        certificate = new tls_handshake_certificate(session);
        certificate->set_request_context(request_context);
        certificate->set_empty_certificate();
        *record << certificate;
        certificate = nullptr;

        finished = new tls_handshake_finished(session);
        *record << finished;
        finished = nullptr;

        bool send_attempted = false;
        ret = do_tls_compose(record, from_client, [&](tls_session* current, binary_t& wire) -> return_t {
            send_attempted = true;
            return send(current, wire);
        });
        if ((errorcode_t::success != ret) && (send_attempted || (errorcode_t::invalid_parameter != ret))) {
            // Certificate/Finished serialization changes the transcript and
            // retires the matched request; never reuse a partially composed response.
            session->mark_terminal();
        }
    }
    __finally2 {
        if (certificate) {
            certificate->release();
        }
        if (finished) {
            finished->release();
        }
        if (record) {
            record->release();
        }
    }
    return ret;
}

return_t tls_composer::authenticate_post_handshake_auth(const binary_t& request_context, std::function<return_t(tls_session*, binary_t&)> send) {
    return_t ret = errorcode_t::success;
    tls_record* record = nullptr;
    tls_handshake_certificate* certificate = nullptr;
    tls_handshake_certificate_verify* certificate_verify = nullptr;
    tls_handshake_finished* finished = nullptr;
    __try2 {
        auto session = get_session();
        if (nullptr == session || nullptr == send) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (request_context.size() > 255) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto& protection = session->get_tls_protection();
        if ((session_type_t::tls != session->get_type()) || (false == protection.is_kindof_tls1_3())) {
            ret = errorcode_t::not_supported;
            __leave2_trace(ret);
        }
        if (session->is_terminal()) {
            ret = errorcode_t::disconnect;
            __leave2;
        }

        critical_section_guard io_guard(session->get_tls_io_lock());
        const uint32 finished_status = session_status_server_finished | session_status_client_finished;
        const uint32 current_status = session->get_session_status();
        if ((tls_flow_t::one_rtt != protection.get_flow()) || (finished_status != (current_status & finished_status)) ||
            (false == tls13_pha_server_authentication_is_eligible(session)) || (false == session->has_pending_certificate_request_context(request_context))) {
            ret = errorcode_t::bad_request;
            __leave2_trace(ret);
        }

        std::vector<tls_sigscheme_t> requested_algorithms;
        if ((false == session->get_certificate_request_signature_algorithms(request_context, requested_algorithms)) || requested_algorithms.empty()) {
            ret = errorcode_t::bad_request;
            __leave2_trace(ret);
        }

        // The authenticated response requires both halves of the configured client identity.
        // Resolve them before activating response state or changing the transcript.
        tls_advisor* tlsadvisor = tls_advisor::get_instance();
        if ((nullptr == tlsadvisor->get_cert(session, KID_TLS_CLIENT_CERTIFICATE_PUBLIC)) ||
            (nullptr == tlsadvisor->get_key(session, KID_TLS_CLIENT_CERTIFICATE_PRIVATE))) {
            ret = errorcode_t::bad_request;
            __leave2_trace(ret);
        }

        tls_record_builder builder;
        record = builder.set(from_client).construct().set_protected(true).build(tls_content_type_t::handshake, session);
        if (nullptr == record) {
            ret = errorcode_t::internal_error;
            __leave2;
        }

        // Arm Certificate -> CertificateVerify -> Finished before serialization.
        session->set_pha_certificate_response(request_context, true);

        certificate = new tls_handshake_certificate(session);
        certificate->set_request_context(request_context);
        *record << certificate;
        certificate = nullptr;

        certificate_verify = new tls_handshake_certificate_verify(session);
        *record << certificate_verify;
        certificate_verify = nullptr;

        finished = new tls_handshake_finished(session);
        *record << finished;
        finished = nullptr;

        ret = do_tls_compose(record, from_client, [&](tls_session* current, binary_t& wire) -> return_t { return send(current, wire); });
        if (errorcode_t::success != ret) {
            // Serialization may already have appended Certificate/CV to the transcript.
            // A failed composed response cannot safely be retried on this session.
            session->mark_terminal();
        }
    }
    __finally2 {
        if (certificate) {
            certificate->release();
        }
        if (certificate_verify) {
            certificate_verify->release();
        }
        if (finished) {
            finished->release();
        }
        if (record) {
            record->release();
        }
    }
    return ret;
}

return_t tls_composer::send_key_update_response(tls_direction_t dir, std::function<return_t(tls_session*, binary_t&)> send) {
    return_t ret = errorcode_t::success;
    tls_record* record = nullptr;
    bool send_attempted = false;
    __try2 {
        auto session = get_session();
        if ((nullptr == session) || (nullptr == send)) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        auto& protection = session->get_tls_protection();
        if ((session_type_t::tls != session->get_type()) || (false == protection.is_kindof_tls1_3()) || ((from_client != dir) && (from_server != dir))) {
            ret = errorcode_t::not_supported;
            __leave2_trace(ret);
        }
        if (session->is_terminal()) {
            ret = errorcode_t::disconnect;
            __leave2;
        }

        critical_section_guard io_guard(session->get_tls_io_lock());
        const uint32 finished_status = session_status_client_finished | session_status_server_finished;
        const uint32 current_status = session->get_session_status();
        if ((tls_flow_t::one_rtt != protection.get_flow()) || (finished_status != (current_status & finished_status)) ||
            (false == session->get_session_info(dir).apply_protection()) || (false == session->get_session_info(dir).has_pending_key_update_response())) {
            ret = errorcode_t::bad_request;
            __leave2_trace(ret);
        }

        auto& response_state = session->get_session_info(dir);
        const uint64 generation = response_state.get_keyvalue().get(session_tls13_key_update_generation);
        if (generation >= tls13_key_update_generation_limit) {
            // RFC 9846 §4.7.3: ignore update_requested when the response
            // would exceed the sender-side generation limit. Consume only
            // the current pending obligation; preserve any newer request.
            if (response_state.take_pending_key_update_response()) {
                response_state.complete_key_update_response();
                ret = errorcode_t::success;
            } else {
                ret = errorcode_t::bad_request;
            }
            __leave2;
        }

        tls_record_builder builder;
        record = builder.set(dir).construct().set_protected(true).build(tls_content_type_t::handshake, session);
        if (nullptr == record) {
            ret = errorcode_t::internal_error;
            __leave2;
        }

        record->add(tls_handshake_type_t::key_update, session, [](tls_handshake* handshake) -> return_t {
            auto update = dynamic_cast<tls_handshake_key_update*>(handshake);
            if (nullptr == update) {
                return errorcode_t::invalid_parameter;
            }
            update->set_request_update(0);
            return errorcode_t::success;
        });

        if (false == response_state.take_pending_key_update_response()) {
            ret = errorcode_t::bad_request;
            __leave2_trace(ret);
        }

        ret = do_tls_compose(record, dir, [&](tls_session* current, binary_t& wire) -> return_t {
            send_attempted = true;
            return send(current, wire);
        });
        if (errorcode_t::success == ret) {
            response_state.complete_key_update_response();
        } else if (send_attempted) {
            // The KeyUpdate record has already advanced this direction's key.
            // A failed transport callback makes delivery ambiguous; do not reuse it.
            session->mark_terminal();
        } else {
            // Record construction failed before transport handoff. Restore the
            // obligation without erasing any newer request received meanwhile.
            response_state.restore_key_update_response();
        }
    }
    __finally2 {
        if (record) {
            record->release();
        }
    }
    return ret;
}

return_t tls_composer::session_status_changed(uint32 session_status, tls_direction_t dir, uint32 wto, std::function<return_t(tls_session*, binary_t&)> func) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == func) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
                tls_advisor* tlsadvisor = tls_advisor::get_instance();
                dbs.println("hook %s (%s)", tlsadvisor->nameof_session_status(session_status).c_str(), tlsadvisor->nameof_direction(dir).c_str());
            });
        }
#endif
        if (from_client == dir) {
            ret = errorcode_t::not_supported;
        } else if (from_server == dir) {
            auto session = get_session();
            auto& protection = session->get_tls_protection();
            auto session_type = session->get_type();

            // TLS 1.3
            //   C client_hello
            //   S server_hello, certificate, certificate_verify, change_cipher_spec, finished
            //   C change_cipher_spec, finished
            // TLS 1.2 full handshake
            //   C client_hello
            //   S server_hello, certificate, server_key_exchange, server_hello_done
            //   C client_key_exchange, change_cipher_spec, finished
            //   S change_cipher_spec, finished
            // TLS 1.2 abbreviated ticket handshake
            //   C client_hello
            //   S server_hello, [new_session_ticket], change_cipher_spec, finished
            //   C change_cipher_spec, finished
            switch (session_type) {
                case session_type_t::tls:
                case session_type_t::dtls: {
                    switch (session_status) {
                        case session_status_client_hello: {
                            ret = do_tls_server_handshake_phase1(func);
                        } break;
                        case session_status_client_finished: {
                            // Full TLS 1.2 handshakes send Server Finished after
                            // Client Finished. Abbreviated handshakes already sent
                            // Server Finished in phase 1.
                            if (protection.is_kindof_tls1_2() && (0 == session->get_keyvalue().get(session_tls1_2_ticket_resumed))) {
                                ret = do_tls_server_handshake_phase2(func);
                            }
                        } break;
                    }
                } break;
                case session_type_t::quic:
                case session_type_t::quic2: {
                    switch (session_status) {
                        case session_status_client_hello: {
                            return_t callback_ret = errorcode_t::success;
                            return_t compose_ret = do_quic_server_handshake([&](tls_session* current, binary_t& packet) -> void {
                                if (errorcode_t::success == callback_ret) {
                                    callback_ret = func(current, packet);
                                }
                            });
                            ret = (errorcode_t::success == compose_ret) ? callback_ret : compose_ret;
                        } break;
                    }
                } break;
            }
        }
    }
    __finally2 {}
    return ret;
}

tls_session* tls_composer::get_session() { return _session; }

void tls_composer::set_minver(tls_version_t version) {
    tls_advisor* tlsadvisor = tls_advisor::get_instance();
    auto hint = tlsadvisor->hintof_tls_version(version);
    if (hint) {
        _minspec = hint->spec;
    }
}

void tls_composer::set_maxver(tls_version_t version) {
    tls_advisor* tlsadvisor = tls_advisor::get_instance();
    auto hint = tlsadvisor->hintof_tls_version(version);
    if (hint) {
        _maxspec = hint->spec;
    }
}

uint16 tls_composer::get_minver() const { return _minspec; }

uint16 tls_composer::get_maxver() const { return _maxspec; }

}  // namespace net
}  // namespace hotplace
