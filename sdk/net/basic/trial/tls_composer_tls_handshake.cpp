/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_composer_tls_handshake.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/nostd/binary.hpp>
#include <hotplace/sdk/base/nostd/exception.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/crypto/basic/crypto_keychain.hpp>
#include <hotplace/sdk/crypto/basic/openssl_prng.hpp>
#include <hotplace/sdk/net/basic/trial/tls_composer.hpp>
#include <hotplace/sdk/net/tls/dtls_record_publisher.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_signature_algorithms.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_certificate.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_certificate_request.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_certificate_status.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_certificate_verify.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_hello_verify_request.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_alert.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_application_data.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_builder.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_records.hpp>
#include <hotplace/sdk/net/tls/tls/tls.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_protection.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

return_t tls_composer::do_tls_client_handshake(unsigned wto, std::function<return_t(tls_session*, binary_t&)> func) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto session = get_session();
        auto& protection = session->get_tls_protection();
        auto session_type = session->get_type();
        uint32 session_status = 0;
        const uint32 completed_status = session_status_client_finished | session_status_server_finished;
        const uint32 initial_status = session->get_session_status();
        const tls_flow_t initial_flow = protection.get_flow();
        const bool tls12_renegotiation =
            (session_type_t::tls == session_type) && protection.is_kindof_tls1_2() &&
            ((tls_flow_t::renegotiation == initial_flow) || ((tls_flow_t::one_rtt == initial_flow) && (completed_status == (initial_status & completed_status))));

        uint8 retry = 3;
        do {
            // The completed-handshake bits describe the connection before
            // renegotiation. Clear them before sending ClientHello so the
            // wait below cannot mistake the old state for a peer refusal.
            // A received no_renegotiation alert restores these bits and wakes
            // the waiter; a successful renegotiation instead sets server_hello.
            if (tls12_renegotiation) {
                session->clear_session_status(completed_status);
            }

            // C->S CH
            ret = do_tls_client_hello(func);
            if (errorcode_t::success != ret) {
                __leave2;
            }

            // if DTLS(HVR), then CH(cookie)
            if (session_type_t::dtls == session_type) {
                // S->C HVR
                ret = session->wait_change_session_status(session_status_hello_verify_request, wto);
                session_status = session->get_session_status();
                if (session->is_terminal()) {
                    ret = errorcode_t::disconnect;
                    __leave2_trace(ret);
                }

                if (0 == (session_status & session_status_hello_verify_request)) {
                    if (errorcode_t::success == ret) {
                        ret = errorcode_t::handshake_failure;
                    }
                    __leave2_trace(ret);
                }
                ret = errorcode_t::success;

                // C->S CH(cookie that server sent)
                ret = do_tls_client_hello(func);
                if (errorcode_t::success != ret) {
                    __leave2;
                }
            }

            // S->C ServerHello. The parser publishes the HRR marker before it
            // finishes the HRR transcript, then publishes server_hello after
            // the transcript is ready. Wait for server_hello so ClientHello2
            // cannot race HRR transcript reconstruction.
            uint32 server_hello_wait_status = session_status_server_hello;
            if (tls12_renegotiation) {
                server_hello_wait_status |= completed_status;
            }
            ret = session->wait_change_session_status(server_hello_wait_status, wto, false);
            session_status = session->get_session_status();
            if (session->is_terminal()) {
                ret = errorcode_t::disconnect;
                __leave2_trace(ret);
            }
            if ((errorcode_t::success == ret) && (tls_flow_t::hello_retry_request == protection.get_flow())) {
                // HRR also sets session_status_server_hello. Consume that
                // event and retry with ClientHello2; otherwise the client
                // mistakes HRR for the final ServerHello and skips the retry.
                session->clear_session_status(session_status_server_hello);
                ret = errorcode_t::success;
            } else if (session_status & session_status_server_hello) {
                ret = errorcode_t::success;
                break;
            }
            if (tls12_renegotiation && (tls_flow_t::one_rtt == protection.get_flow()) && (completed_status == (session_status & completed_status))) {
                ret = errorcode_t::negotiation_failure;
                __leave2_trace(ret);
            }
        } while ((tls_flow_t::hello_retry_request == protection.get_flow()) && (--retry));

        if (errorcode_t::success != ret) {
            __leave2_trace(ret);
        }
        ret = do_tls_client_handshake_flight(wto, tls12_renegotiation, func);
    }
    __finally2 {}
    return ret;
}

return_t tls_composer::do_tls_client_handshake_flight(unsigned wto, bool tls12_renegotiation, std::function<return_t(tls_session*, binary_t&)> func) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto session = get_session();
        auto& protection = session->get_tls_protection();
        auto dir = from_client;
        uint32 session_status = 0;
        auto flow = protection.get_flow();
        const bool tls13_handshake = protection.is_kindof_tls1_3();
        const bool provisional_tls13_psk_flow = tls13_handshake && (tls_flow_t::zero_rtt == flow);
        const bool accepted_tls12_renegotiation = tls12_renegotiation && (tls_flow_t::renegotiation == flow);
        if (tls_flow_t::one_rtt != flow && tls_flow_t::hello_retry_request != flow && (false == provisional_tls13_psk_flow) && (false == accepted_tls12_renegotiation)) {
            ret = errorcode_t::handshake_failure;
            __leave2_trace(ret);
        }

        tls_records records;
        tls_record_builder builder;
        uint32 session_status_finished = 0;

        if (protection.is_kindof_tls1_3()) {
            // A ClientHello with an eligible cached TLS 1.3 PSK provisionally
            // enters zero_rtt even when it does not offer early_data. Wait until EncryptedExtensions
            // decides whether the server accepted or declined 0-RTT before
            // validating the flow or composing the client's handshake flight.
            uint32 session_status_prerequisite = session_status_server_hello | session_status_encrypted_extensions | session_status_server_finished;
            const auto& session_values = session->get_keyvalue();
            const uint16 offered_psk_count = t_narrow_cast(session_values.get(session_client_psk_identity_count));
            const uint16 selected_psk_identity = t_narrow_cast(session_values.get(session_server_psk_selected_identity));
            const bool psk_selected = (0 != offered_psk_count) && (selected_psk_identity < offered_psk_count);
            const bool selected_resumption_psk = (0 != session_values.get(session_server_psk_is_resumption));
            const bool certificate_authentication_negotiated =
                (false == selected_resumption_psk) && ((false == psk_selected) || (0 != session_values.get(session_client_cert_with_extern_psk_negotiated)));
            if (certificate_authentication_negotiated) {
                // RFC 9973: certificate authentication accompanies a selected
                // external PSK only after the type-33 profile was negotiated.
                // Ordinary ticket and external PSK handshakes remain PSK-only.
                session_status_prerequisite |= session_status_server_cert | session_status_server_cert_verified;
            }
            ret = session->wait_change_session_status(session_status_prerequisite, wto);
            session_status = session->get_session_status();
            if (session->is_terminal()) {
                ret = errorcode_t::disconnect;
                __leave2_trace(ret);
            }

            if (session_status_prerequisite != (session_status & session_status_prerequisite)) {
                if (errorcode_t::success == ret) {
                    ret = errorcode_t::handshake_failure;
                }
                __leave2_trace(ret);
            }
            ret = errorcode_t::success;

            const bool early_data_accepted = (0 != session->get_session_info(from_server).get_keyvalue().get(session_early_data_accepted));
            const bool zero_rtt_active = (tls_flow_t::zero_rtt == protection.get_flow());
            if ((zero_rtt_active != early_data_accepted) || (false == zero_rtt_active && (tls_flow_t::one_rtt != protection.get_flow()))) {
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }

            const bool main_handshake_certificate_request = (0 != session_values.get(session_tls13_main_handshake_certificate_request));
            bool client_certificate_present = false;
            if (main_handshake_certificate_request) {
                tls_advisor* tlsadvisor = tls_advisor::get_instance();
                const X509* client_certificate = tlsadvisor->get_cert(session, KID_TLS_CLIENT_CERTIFICATE_PUBLIC);
                const EVP_PKEY* client_private_key = tlsadvisor->get_key(session, KID_TLS_CLIENT_CERTIFICATE_PRIVATE);
                if ((nullptr == client_certificate) != (nullptr == client_private_key)) {
                    // Reject a half-configured identity before constructing a record or changing the transcript.
                    ret = errorcode_t::bad_request;
                    __leave2_trace(ret);
                }

                if ((nullptr != client_certificate) && (nullptr != client_private_key)) {
                    auto identity = session->get_tls13_client_signature_identity();
                    if (false == static_cast<bool>(identity)) {
                        ret = tlsadvisor->select_tls13_client_signature_identity(session, identity);
                        if (errorcode_t::success == ret) {
                            session->set_tls13_client_signature_identity(identity);
                            identity = session->get_tls13_client_signature_identity();
                        } else if (errorcode_t::handshake_failure == ret) {
                            // A configured identity that does not satisfy the request policy is omitted.
                            ret = errorcode_t::success;
                        } else {
                            __leave2_trace(ret);
                        }
                    }
                    if (identity) {
                        if ((false == static_cast<bool>(identity->certificate)) || (false == static_cast<bool>(identity->private_key))) {
                            ret = errorcode_t::invalid_parameter;
                            __leave2_trace(ret);
                        }
                        client_certificate_present = true;
                    }
                }
            }

            builder.set(dir).construct().add(&records, tls_content_type_t::change_cipher_spec, session).set_protected(true);
            if (early_data_accepted) {
                // RFC 8446 4.2.10 / 4.5: after accepted 0-RTT, EndOfEarlyData
                // closes the early-data protection epoch before client Finished.
                builder.add(&records, tls_content_type_t::handshake, session, [&](tls_record* record) -> return_t {
                    record->add(tls_handshake_type_t::end_of_early_data, session);
                    return errorcode_t::success;
                });
            }
            if (main_handshake_certificate_request) {
                builder.add(&records, tls_content_type_t::handshake, session, [&](tls_record* record) -> return_t {
                    record->add(tls_handshake_type_t::certificate, session, [&](tls_handshake* handshake) -> return_t {
                        auto certificate = dynamic_cast<tls_handshake_certificate*>(handshake);
                        if (nullptr == certificate) {
                            return errorcode_t::invalid_parameter;
                        }
                        if (false == client_certificate_present) {
                            certificate->set_empty_certificate();
                        }
                        return errorcode_t::success;
                    });
                    return errorcode_t::success;
                });
                if (client_certificate_present) {
                    builder.add(&records, tls_content_type_t::handshake, session, [&](tls_record* record) -> return_t {
                        record->add(tls_handshake_type_t::certificate_verify, session);
                        return errorcode_t::success;
                    });
                }
            }
            builder.add(&records, tls_content_type_t::handshake, session, [&](tls_record* record) -> return_t {
                record->add(tls_handshake_type_t::finished, session);
                return errorcode_t::success;
            });

            session_status_finished = session_status_client_finished;
        } else if (protection.is_kindof_tls1_2()) {
            bool abbreviated = (0 != session->get_keyvalue().get(session_tls1_2_ticket_resumed));
            uint32 session_status_prerequisite = session_status_server_hello;
            if (abbreviated) {
                // The server sends Finished first in the RFC 5077 abbreviated flow.
                session_status_prerequisite |= session_status_server_finished;
            } else {
                session_status_prerequisite |= session_status_server_cert | session_status_server_key_exchange | session_status_server_hello_done;
            }
            ret = session->wait_change_session_status(session_status_prerequisite, wto);
            session_status = session->get_session_status();
            if (session->is_terminal()) {
                ret = errorcode_t::disconnect;
                __leave2_trace(ret);
            }

            if (session_status_prerequisite != (session_status & session_status_prerequisite)) {
                if (errorcode_t::success == ret) {
                    ret = errorcode_t::handshake_failure;
                }
                __leave2_trace(ret);
            }
            ret = errorcode_t::success;

            builder.set(dir).construct();
            if (false == abbreviated) {
                builder.add(&records, tls_content_type_t::handshake, session, [&](tls_record* record) -> return_t {
                    record->add(tls_handshake_type_t::client_key_exchange, session);
                    return errorcode_t::success;
                });
            }
            builder.add(&records, tls_content_type_t::change_cipher_spec, session)
                .set_protected(true)
                .add(&records, tls_content_type_t::handshake, session, [&](tls_record* record) -> return_t {
                    record->add(tls_handshake_type_t::finished, session);
                    return errorcode_t::success;
                });

            session_status_finished = abbreviated ? session_status_client_finished : session_status_server_finished;
        }

        ret = builder.get_returncode();
        if (errorcode_t::success == ret) {
            ret = do_tls_compose(&records, dir, func);
        }
        if (errorcode_t::success != ret) {
            __leave2;
        }

        // wait FIN
        ret = session->wait_change_session_status(session_status_finished, wto);
        session_status = session->get_session_status();
        if (session->is_terminal()) {
            ret = errorcode_t::disconnect;
            __leave2_trace(ret);
        }

        if (0 == (session_status_finished & session_status)) {
            if (errorcode_t::success == ret) {
                ret = errorcode_t::handshake_failure;
            }
            __leave2_trace(ret);
        }
        ret = errorcode_t::success;
    }
    __finally2 {}
    return ret;
}

return_t tls_composer::do_tls_server_handshake(unsigned wto, std::function<return_t(tls_session*, binary_t&)> func) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == func) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto session = get_session();
        if (nullptr == session) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        auto& protection = session->get_tls_protection();
        const uint32 completed_status = session_status_client_finished | session_status_server_finished;
        if ((session_type_t::tls != session->get_type()) || (false == protection.is_kindof_tls1_2())) {
            // Keep TLS 1.3 and DTLS server-handshake behavior unchanged.
            ret = errorcode_t::not_supported;
            __leave2_trace(ret);
        }

        const bool renegotiation_enabled = (0 != session->get_keyvalue().get(session_conf_enable_tls12_renegotiation));
        const bool secure_renegotiation = (0 != session->get_keyvalue().get(session_tls12_secure_renegotiation));
        if ((false == renegotiation_enabled) || (false == secure_renegotiation)) {
            ret = errorcode_t::negotiation_failure;
            __leave2_trace(ret);
        }

        // Read the current flow and, if needed, send HelloRequest under the
        // same lock used by the receive parser. This closes the race where a
        // peer ClientHello could be processed after a stale one_rtt snapshot.
        {
            critical_section_guard send_guard(session->get_tls_io_lock());
            if (session->is_terminal()) {
                ret = errorcode_t::disconnect;
                __leave2;
            }

            const tls_flow_t initial_flow = protection.get_flow();
            const uint32 initial_status = session->get_session_status();
            if (tls_flow_t::one_rtt == initial_flow) {
                if (completed_status != (initial_status & completed_status)) {
                    ret = errorcode_t::bad_request;
                    __leave2;
                }

                tls_records records;
                tls_record_builder builder;
                builder.set(from_server).construct().add(&records, tls_content_type_t::handshake, session, [&](tls_record* record) -> return_t {
                    record->add(tls_handshake_type_t::hello_request, session);
                    return errorcode_t::success;
                });
                ret = builder.get_returncode();
                if (errorcode_t::success == ret) {
                    ret = do_tls_compose(&records, from_server, func);
                }
            } else if (tls_flow_t::renegotiation != initial_flow) {
                ret = errorcode_t::bad_request;
            }
        }
        if (errorcode_t::success != ret) {
            __leave2_trace(ret);
        }

        // The peer either answers with ClientHello or declines HelloRequest
        // with no_renegotiation, restoring the previous Finished state.
        const uint32 first_wait_status = session_status_client_hello | completed_status;
        uint32 session_status = 0;
        do {
            ret = session->wait_change_session_status(first_wait_status, wto, false);
            session_status = session->get_session_status();
            if (session->is_terminal()) {
                ret = errorcode_t::disconnect;
                __leave2;
            }
            // HelloRequest resets the old Finished status and signals the
            // semaphore. Consume that empty-state notification, then continue
            // waiting for ClientHello or the peer's refusal alert.
        } while ((errorcode_t::mismatch == ret) && (0 == session_status));

        if (0 == (session_status & session_status_client_hello)) {
            if ((completed_status == (session_status & completed_status)) && (tls_flow_t::one_rtt == protection.get_flow())) {
                ret = errorcode_t::negotiation_failure;
            } else if (errorcode_t::success == ret) {
                ret = errorcode_t::handshake_failure;
            }
            __leave2_trace(ret);
        }

        // Full handshakes send server Finished last; abbreviated handshakes
        // send it before client Finished. Require both bits in either case.
        ret = session->wait_change_session_status(completed_status, wto, true);
        session_status = session->get_session_status();
        if (session->is_terminal()) {
            ret = errorcode_t::disconnect;
            __leave2;
        }
        if (completed_status != (session_status & completed_status)) {
            if (errorcode_t::success == ret) {
                ret = errorcode_t::handshake_failure;
            }
            __leave2_trace(ret);
        }
        if (0 == (session_status & session_status_server_hello)) {
            ret = errorcode_t::negotiation_failure;
            __leave2_trace(ret);
        }
        // The Finished status can be published while the receive-side
        // status-hook callback is still sending the final server flight.
        // Acquiring the same I/O lock used by the read path waits for that
        // callback to finish before this blocking handshake reports success.
        {
            critical_section_guard completion_guard(session->get_tls_io_lock());
            if (session->is_terminal()) {
                ret = errorcode_t::disconnect;
                __leave2;
            }
            const uint32 final_status = session->get_session_status();
            if ((completed_status != (final_status & completed_status)) || (0 == (final_status & session_status_server_hello)) ||
                (tls_flow_t::one_rtt != protection.get_flow())) {
                ret = errorcode_t::handshake_failure;
                __leave2;
            }
        }
        ret = errorcode_t::success;
    }
    __finally2 {}
    return ret;
}

return_t tls_composer::do_tls_client_hello(std::function<return_t(tls_session*, binary_t&)> func) {
    return_t ret = errorcode_t::success;
    tls_record* record = nullptr;
    tls_direction_t dir = from_client;
    __try2 {
        if (nullptr == func) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto session = get_session();
        if (nullptr == session) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        // auto session_type = session->get_type();

        tls_record_builder builder;
        record = builder.set(dir).construct().build(tls_content_type_t::handshake, session, [&](tls_record* record) -> return_t {
            tls_handshake* ch = nullptr;
            ret = construct_client_hello(&ch, session, _client_hello_configure, _minspec, _maxspec);
            if (errorcode_t::success == ret) {
                *record << ch;
            }
            return ret;
        });

        if (nullptr == record) {
            ret = builder.get_returncode();
            if (errorcode_t::success == ret) {
                ret = errorcode_t::invalid_context;
            }
            __leave2;
        }
        ret = do_tls_compose(record, dir, func);
    }
    __finally2 {
        if (record) {
            record->release();
        }
    }
    return ret;
}

return_t tls_composer::do_tls_server_handshake_phase1(std::function<return_t(tls_session*, binary_t&)> func) {
    return_t ret = errorcode_t::success;
    tls_record_builder builder;
    tls_advisor* tlsadvisor = tls_advisor::get_instance();
    tls_direction_t dir = from_server;
    tls_records records;
    __try2 {
        auto session = get_session();
        auto session_type = session->get_type();
        auto session_status = session->get_session_status();
        auto& protection = session->get_tls_protection();
        std::set<tls_alertdesc_t> fatal_alerts;

        auto lambda_has_fatal = [&fatal_alerts](tls_alertlevel_t level, tls_alertdesc_t desc) -> void {
            if (tls_alertlevel_t::fatal == level) {
                fatal_alerts.insert(desc);
            }
        };

        auto lambda_alert = [this, &func, &session, &dir, &builder, &records](tls_alertdesc_t desc) -> return_t {
            records.clear();
            builder.clear_returncode().add(&records, tls_content_type_t::alert, session,  //
                                           [&](tls_record* record) -> return_t {
                                               // A protected TLS 1.3 Alert is carried inside an
                                               // application_data wrapper. Keep the wrapper and
                                               // append the Alert as its inner record.
                                               auto protected_record = dynamic_cast<tls_record_application_data*>(record);
                                               if (nullptr != protected_record) {
                                                   *protected_record << new tls_record_alert(session, tls_alertlevel_t::fatal, desc);
                                                   return errorcode_t::success;
                                               }

                                               auto alert = dynamic_cast<tls_record_alert*>(record);
                                               if (nullptr == alert) {
                                                   return errorcode_t::invalid_context;
                                               }
                                               alert->set(tls_alertlevel_t::fatal, desc);
                                               return errorcode_t::success;
                                           });

            if (errorcode_t::success != builder.get_returncode()) {
                return builder.get_returncode();
            }

            auto alert_sender = [&func](tls_session* current, binary_t& wire) -> return_t { return func(current, wire); };
            return_t alert_ret = do_tls_compose(&records, dir, alert_sender);
            if (errorcode_t::success != alert_ret) {
                // Once handshake serialization has failed, an Alert that cannot
                // itself be serialized or transported leaves no safe recovery.
                session->mark_terminal();
            }
            return alert_ret;
        };

        builder.set(dir).construct();

        if ((session_type_t::dtls == session_type) && (0 == (session_status & session_status_hello_verify_request))) {
            // hello_verify_request cookie
            builder                                                     //
                .add(&records, tls_content_type_t::handshake, session,  //
                     [&](tls_record* record) -> return_t {
                         record->add(tls_handshake_type_t::hello_verify_request, session, [&](tls_handshake* handshake) -> return_t {
                             auto hvr = (tls_handshake_hello_verify_request*)handshake;
                             (*hvr).set_cookie(protection.get_secrets().get(tls_secret_t::dtls_cookie));
                             return errorcode_t::success;
                         });
                         return errorcode_t::success;
                     });
        } else {
            // server_hello
            builder                                                     //
                .add(&records, tls_content_type_t::handshake, session,  //
                     [&](tls_record* record) -> return_t {
                         return_t ret = errorcode_t::success;
                         tls_handshake* handshake = nullptr;
                         ret = construct_server_hello(&handshake, session, nullptr, _minspec, _maxspec);
                         if (errorcode_t::success == ret) {
                             *record << handshake;
                         }
                         return ret;
                     });

            bool server_hello_send_attempted = false;
            auto server_hello_sender = [&func, &server_hello_send_attempted](tls_session* current, binary_t& bin) -> return_t {
                server_hello_send_attempted = true;
                return func(current, bin);
            };
            return_t server_hello_ret = builder.get_returncode();
            if (errorcode_t::success == server_hello_ret) {
                server_hello_ret = do_tls_compose(&records, dir, server_hello_sender);
            }
            records.clear();
            if ((errorcode_t::success != server_hello_ret) && server_hello_send_attempted) {
                // A transport error (including a partial TCP write) makes the
                // stream unusable. Do not append an alert or another record.
                ret = server_hello_ret;
                __leave2_trace(ret);
            }

            // unexpected message
            // Keep queued alerts until their TLS records have been serialized.
            // If record protection fails, the caller can still inspect or retry the alert.
            session->get_alert(from_server, lambda_has_fatal, session_alert_peek);
            if (false == fatal_alerts.empty()) {
                return_t alert_ret = lambda_alert(*fatal_alerts.begin());
                if (errorcode_t::success == alert_ret) {
                    session->get_alert(from_server, [](tls_alertlevel_t, tls_alertdesc_t) {});
                    ret = errorcode_t::handshake_failure;
                } else {
                    ret = alert_ret;
                }
                __leave2_trace(ret);
            }
            if (errorcode_t::success != server_hello_ret) {
                // A local ServerHello serialization failure must not become an
                // unexplained EOF at the peer. If the failing writer did not
                // queue a more specific fatal alert, report internal_error.
                session->push_alert(from_server, tls_alertlevel_t::fatal, tls_alertdesc_t::internal_error);
                return_t alert_ret = lambda_alert(tls_alertdesc_t::internal_error);
                if (errorcode_t::success == alert_ret) {
                    session->get_alert(from_server, [](tls_alertlevel_t, tls_alertdesc_t) {});
                    ret = errorcode_t::handshake_failure;
                } else {
                    ret = alert_ret;
                }
                __leave2_trace(ret);
            }
            if (tls_flow_t::hello_retry_request == protection.get_flow()) {
                // RFC 8446 4.1.4: HRR ends the first server flight. Wait for
                // ClientHello2 instead of composing EncryptedExtensions/Finished.
                ret = errorcode_t::warn_retry;
                __leave2_trace(ret);
            }

            auto tlsver = protection.get_protection_context().get0_supported_version();
            if (_main_handshake_certificate_request_configure && (false == tlsadvisor->is_kindof_tls1_3(tlsver))) {
                // This opt-in API is specifically for the TLS 1.3 main handshake.
                return_t alert_ret = lambda_alert(tls_alertdesc_t::handshake_failure);
                if (errorcode_t::success == alert_ret) {
                    ret = errorcode_t::handshake_failure;
                } else {
                    ret = alert_ret;
                }
                __leave2_trace(ret);
            }
            if (tlsadvisor->is_kindof_tls1_3(tlsver)) {
                auto& flight = builder.add(&records, tls_content_type_t::change_cipher_spec, session)
                                   .set_protected(true)
                                   .add(&records, tls_content_type_t::handshake, session, [&](tls_record* record) -> return_t {
                                       record->add(tls_handshake_type_t::encrypted_extensions, session);
                                       return errorcode_t::success;
                                   });

                const auto& session_values = session->get_keyvalue();
                const uint16 offered_psk_count = t_narrow_cast(session_values.get(session_client_psk_identity_count));
                const uint16 selected_psk_identity = t_narrow_cast(session_values.get(session_server_psk_selected_identity));
                const bool psk_selected = (0 != offered_psk_count) && (selected_psk_identity < offered_psk_count);
                const bool selected_resumption_psk = (0 != session_values.get(session_server_psk_is_resumption));
                const bool certificate_authentication_negotiated =
                    (false == selected_resumption_psk) && ((false == psk_selected) || (0 != session_values.get(session_client_cert_with_extern_psk_negotiated)));

                // Resolve the TLS 1.3 server identity before serializing any
                // protected record in this flight. Certificate and
                // CertificateVerify writers report no_certificate while their
                // individual records are serialized; discovering that failure
                // after EncryptedExtensions has been encrypted would consume an
                // AEAD sequence number for a record that is never sent. Queue
                // the same fatal Alert here so the existing get_alert/lambda_alert
                // branch can send it without first writing the ordinary flight.
                if (certificate_authentication_negotiated && ((nullptr == tlsadvisor->get_cert(session, KID_TLS_SERVER_CERTIFICATE_PUBLIC)) ||
                                                              (nullptr == tlsadvisor->get_key(session, KID_TLS_SERVER_CERTIFICATE_PRIVATE)))) {
                    session->push_alert(from_server, tls_alertlevel_t::fatal, tls_alertdesc_t::no_certificate);
                    session->reset_session_status();
                }
#if defined DEBUG
                if (istraceable(trace_category_t::trace_category_net)) {
                    const uint16 cipher_suite = protection.get_cipher_suite();
                    const auto cipher_hint = tlsadvisor->hintof_cipher_suite(cipher_suite);
                    const uint16 psk_key_exchange_mode = t_narrow_cast(session_values.get(session_server_psk_key_exchange_mode));
                    const bool external_psk_certificate_profile = (0 != session_values.get(session_client_cert_with_extern_psk_negotiated));
                    trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
                        dbs.println(" > TLS 1.3 server flight session=%p flow=%u", static_cast<void*>(session), static_cast<uint32>(protection.get_flow()));
                        dbs.println(" > cipher_suite 0x%04x(%u) %s hash=%u", cipher_suite, cipher_suite, cipher_hint ? cipher_hint->name_iana : "unknown",
                                    cipher_hint ? static_cast<uint32>(cipher_hint->mac) : 0);
                        dbs.println(" > PSK offered=%u selected_identity=%u(0x%04x) selected=%s resumption=%s key_exchange_mode=%u",
                                    static_cast<uint32>(offered_psk_count), static_cast<uint32>(selected_psk_identity), selected_psk_identity,
                                    psk_selected ? "true" : "false", selected_resumption_psk ? "true" : "false", static_cast<uint32>(psk_key_exchange_mode));
                        dbs.println(" > external_psk_certificate_profile=%s certificate_authentication=%s certificate_request_configured=%s",
                                    external_psk_certificate_profile ? "true" : "false", certificate_authentication_negotiated ? "true" : "false",
                                    _main_handshake_certificate_request_configure ? "true" : "false");
                        dbs.println(" > server flight: EncryptedExtensions, %s, Finished",
                                    certificate_authentication_negotiated ? "Certificate + CertificateVerify" : "PSK-only");
                    });
                }
#endif
                if (_main_handshake_certificate_request_configure) {
                    if (false == certificate_authentication_negotiated) {
                        // Do not turn an ordinary external PSK or a ticket PSK
                        // into a client-certificate handshake by local request.
                        return_t alert_ret = lambda_alert(tls_alertdesc_t::handshake_failure);
                        if (errorcode_t::success == alert_ret) {
                            ret = errorcode_t::handshake_failure;
                        } else {
                            ret = alert_ret;
                        }
                        __leave2_trace(ret);
                    }
                    auto configure_request = _main_handshake_certificate_request_configure;
                    flight.add(&records, tls_content_type_t::handshake, session, [&](tls_record* record) -> return_t {
                        auto request = new tls_handshake_certificate_request(session);
                        return_t configure_ret = configure_request(request);
                        if (errorcode_t::success != configure_ret) {
                            session->push_alert(from_server, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
                            request->release();
                            return configure_ret;
                        }
                        auto signature_algorithms =
                            static_cast<tls_extension_signature_algorithms*>(request->get_extensions().get(tls_extension_type_t::signature_algorithms));
                        if ((nullptr == signature_algorithms) || signature_algorithms->get_algorithms().empty()) {
                            session->push_alert(from_server, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
                            request->release();
                            return errorcode_t::invalid_parameter;
                        }
                        *record << request;
                        request = nullptr;  // ownership is now held by the record's Handshake collection
                        return errorcode_t::success;
                    });
                }
                if (certificate_authentication_negotiated) {
                    // RFC 9973: include certificate authentication with an
                    // external PSK only after successful type-33 negotiation.
                    // Ordinary PSK handshakes remain PSK-only.
                    flight
                        .add(&records, tls_content_type_t::handshake, session,
                             [&](tls_record* record) -> return_t {
                                 record->add(tls_handshake_type_t::certificate, session);
                                 return errorcode_t::success;
                             })
                        .add(&records, tls_content_type_t::handshake, session, [&](tls_record* record) -> return_t {
                            record->add(tls_handshake_type_t::certificate_verify, session);
                            return errorcode_t::success;
                        });
                }

                flight.add(&records, tls_content_type_t::handshake, session, [&](tls_record* record) -> return_t {
                    record->add(tls_handshake_type_t::finished, session);
                    return errorcode_t::success;
                });
            } else if (0 != session->get_keyvalue().get(session_tls1_2_ticket_resumed)) {
                // RFC 5077 abbreviated flow: optional ticket renewal, then
                // server CCS and Finished before the client sends Finished.
                if ((0 != session->get_keyvalue().get(session_tls1_2_ticket_acknowledged)) &&
                    (false == protection.get_secrets().get(tls_secret_t::new_session_ticket).empty())) {
                    builder.add(&records, tls_content_type_t::handshake, session, [&](tls_record* record) -> return_t {
                        record->add(tls_handshake_type_t::new_session_ticket, session);
                        return errorcode_t::success;
                    });
                }
                builder.add(&records, tls_content_type_t::change_cipher_spec, session)
                    .set_protected(true)
                    .add(&records, tls_content_type_t::handshake, session, [&](tls_record* record) -> return_t {
                        record->add(tls_handshake_type_t::finished, session);
                        return errorcode_t::success;
                    });
            } else {
                builder.add(&records, tls_content_type_t::handshake, session, [&](tls_record* record) -> return_t {
                    record->add(tls_handshake_type_t::certificate, session);
                    return errorcode_t::success;
                });
                if (0 != session->get_keyvalue().get(session_tls12_status_request_acknowledged)) {
                    builder.add(&records, tls_content_type_t::handshake, session, [&](tls_record* record) -> return_t {
                        record->add(tls_handshake_type_t::certificate_status, session);
                        return errorcode_t::success;
                    });
                }
                builder.add(&records, tls_content_type_t::handshake, session, [&](tls_record* record) -> return_t {
                    record->add(tls_handshake_type_t::server_key_exchange, session);
                    return errorcode_t::success;
                });
                builder.add(&records, tls_content_type_t::handshake, session, [&](tls_record* record) -> return_t {
                    record->add(tls_handshake_type_t::server_hello_done, session);
                    return errorcode_t::success;
                });
            }

            // Keep queued alerts until their TLS records have been serialized.
            // If record protection fails, the caller can still inspect or retry the alert.
            session->get_alert(from_server, lambda_has_fatal, session_alert_peek);
            if (false == fatal_alerts.empty()) {
                return_t alert_ret = lambda_alert(*fatal_alerts.begin());
                if (errorcode_t::success == alert_ret) {
                    session->get_alert(from_server, [](tls_alertlevel_t, tls_alertdesc_t) {});
                    ret = errorcode_t::handshake_failure;
                } else {
                    ret = alert_ret;
                }
                __leave2_trace(ret);
            }
        }

        bool transport_write_failed = false;
        auto final_sender = [&func, &transport_write_failed, &session](tls_session* current, binary_t& bin) -> return_t {
            return_t send_ret = func(current, bin);
            if (errorcode_t::success != send_ret) {
                transport_write_failed = true;
                session->mark_terminal();
            }
            return send_ret;
        };
        ret = builder.get_returncode();
        if (errorcode_t::success == ret) {
            if (session_type_t::tls == session_type) {
                // Serialize records in order so each protected record advances
                // the correct sequence. Keep the flight in one transport write;
                // if a later writer fails, flush only the successfully serialized
                // prefix before sending the fatal Alert with the next sequence.
                binary_t flight_wire;
                ret = records.for_each([&](tls_record* record) -> return_t {
                    binary_t record_wire;
                    return_t compose_ret = record->write(dir, record_wire);
                    if (errorcode_t::success == compose_ret) {
                        binary_append(flight_wire, record_wire);
                    }
                    return compose_ret;
                });
                if (false == flight_wire.empty()) {
                    return_t send_ret = final_sender(session, flight_wire);
                    if (errorcode_t::success != send_ret) {
                        ret = send_ret;
                    }
                }
            } else {
                ret = do_tls_compose(&records, dir, final_sender);
            }
        }
        if ((errorcode_t::success != ret) && (false == transport_write_failed) && (false == session->is_terminal())) {
            // A handshake/extension serialization failure occurred before the
            // current record reached record protection or transport. Preserve
            // a specific queued fatal Alert, otherwise report internal_error.
            fatal_alerts.clear();
            session->get_alert(from_server, lambda_has_fatal, session_alert_peek);
            if (fatal_alerts.empty()) {
                session->push_alert(from_server, tls_alertlevel_t::fatal, tls_alertdesc_t::internal_error);
                fatal_alerts.insert(tls_alertdesc_t::internal_error);
            }
            return_t alert_ret = lambda_alert(*fatal_alerts.begin());
            if (errorcode_t::success == alert_ret) {
                session->get_alert(from_server, [](tls_alertlevel_t, tls_alertdesc_t) {});
                ret = errorcode_t::handshake_failure;
            } else {
                ret = alert_ret;
            }
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_composer::do_tls_server_handshake_phase2(std::function<return_t(tls_session*, binary_t&)> func) {
    return_t ret = errorcode_t::success;
    tls_record_builder builder;
    tls_direction_t dir = from_server;
    tls_records records;
    __try2 {
        auto session = get_session();

        builder.set(dir).construct();
        if ((0 != session->get_keyvalue().get(session_tls1_2_ticket_acknowledged)) &&
            (false == session->get_tls_protection().get_secrets().get(tls_secret_t::new_session_ticket).empty())) {
            builder.add(&records, tls_content_type_t::handshake, session, [&](tls_record* record) -> return_t {
                record->add(tls_handshake_type_t::new_session_ticket, session);
                return errorcode_t::success;
            });
        }
        builder.add(&records, tls_content_type_t::change_cipher_spec, session)
            .set_protected(true)
            .add(&records, tls_content_type_t::handshake, session, [&](tls_record* record) -> return_t {
                record->add(tls_handshake_type_t::finished, session);
                return errorcode_t::success;
            });

        bool send_attempted = false;
        auto sender = [&func, &send_attempted](tls_session* current, binary_t& bin) -> return_t {
            send_attempted = true;
            return func(current, bin);
        };
        ret = builder.get_returncode();
        if (errorcode_t::success == ret) {
            ret = do_tls_compose(&records, dir, sender);
        }
        if ((errorcode_t::success != ret) && (false == send_attempted)) {
            std::set<tls_alertdesc_t> fatal_alerts;
            auto lambda_has_fatal = [&fatal_alerts](tls_alertlevel_t level, tls_alertdesc_t desc) -> void {
                if (tls_alertlevel_t::fatal == level) {
                    fatal_alerts.insert(desc);
                }
            };
            session->get_alert(from_server, lambda_has_fatal, session_alert_peek);
            if (false == fatal_alerts.empty()) {
                records.clear();
                builder.clear_returncode().add(&records, tls_content_type_t::alert, session, [&](tls_record* record) -> return_t {
                    static_cast<tls_record_alert*>(record)->set(tls_alertlevel_t::fatal, *fatal_alerts.begin());
                    return errorcode_t::success;
                });
                return_t alert_ret = errorcode_t::success;
                if (errorcode_t::success == builder.get_returncode()) {
                    alert_ret = do_tls_compose(&records, dir, func);
                } else {
                    alert_ret = builder.get_returncode();
                }
                if (errorcode_t::success == alert_ret) {
                    session->get_alert(from_server, [](tls_alertlevel_t, tls_alertdesc_t) {});
                    ret = errorcode_t::handshake_failure;
                } else {
                    ret = alert_ret;
                }
            }
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_composer::do_tls_compose(tls_record* record, tls_direction_t dir, std::function<void(tls_session*, binary_t&)> func) {
    if (nullptr == func) {
        return errorcode_t::invalid_parameter;
    }
    return do_tls_compose(record, dir, [func](tls_session* session, binary_t& bin) -> return_t {
        func(session, bin);
        return errorcode_t::success;
    });
}

return_t tls_composer::do_tls_compose(tls_record* record, tls_direction_t dir, std::function<return_t(tls_session*, binary_t&)> func) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == record || nullptr == func) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto session = get_session();
        auto session_type = session->get_type();
        if (session_type_t::dtls == session_type) {
            ret = session->get_dtls_record_publisher().publish(record, dir, func);
        } else {
            binary_t bin;
            ret = record->write(dir, bin);
            if (errorcode_t::success != ret) {
                __leave2;
            }
            ret = func(session, bin);
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_composer::do_tls_compose(tls_records* records, tls_direction_t dir, std::function<void(tls_session*, binary_t&)> func) {
    if (nullptr == func) {
        return errorcode_t::invalid_parameter;
    }
    return do_tls_compose(records, dir, [func](tls_session* session, binary_t& bin) -> return_t {
        func(session, bin);
        return errorcode_t::success;
    });
}

return_t tls_composer::do_tls_compose(tls_records* records, tls_direction_t dir, std::function<return_t(tls_session*, binary_t&)> func) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == records || nullptr == func) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto session = get_session();
        auto session_type = session->get_type();
        if (session_type_t::dtls == session_type) {
            ret = session->get_dtls_record_publisher().publish(records, dir, func);
        } else {
            ret = records->write(session, dir, func);
        }
    }
    __finally2 {}
    return ret;
}

}  // namespace net
}  // namespace hotplace
