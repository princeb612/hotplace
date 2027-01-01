/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_client_hello.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <algorithm>
#include <chrono>
#include <cstring>
#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/nostd/enumclass.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/string/split.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/crypto/advisor/crypto_advisor.hpp>
#include <hotplace/sdk/crypto/basic/openssl_prng.hpp>
#include <hotplace/sdk/crypto/basic/transcript_hash.hpp>
#include <hotplace/sdk/io/basic/payload.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_alpn.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_cookie.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_pre_shared_key.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_psk_key_exchange_modes.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_session_ticket.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_sni.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_supported_versions.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_client_hello.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_handshake.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_records.hpp>
#include <hotplace/sdk/net/tls/tls/tls.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_secret_buffer_guard.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>
#include <set>

namespace hotplace {
namespace net {

constexpr uint16 constexpr_session_client_supported_versions_key = 0x2005;
constexpr uint16 constexpr_tls_empty_renegotiation_info_scsv = 0x00ff;

constexpr char constexpr_version[] = "version";
constexpr char constexpr_random[] = "random";
constexpr char constexpr_session_id[] = "session id";
constexpr char constexpr_session_id_len[] = "session id len";
constexpr char constexpr_cipher_suite[] = "cipher suite";
constexpr char constexpr_cipher_suite_len[] = "cipher suite len";
constexpr char constexpr_compression_method_len[] = "compression method len";
constexpr char constexpr_compression_method[] = "compression method";
constexpr char constexpr_extension_len[] = "extension len";

constexpr char constexpr_group_dtls[] = "dtls";
constexpr char constexpr_cookie_len[] = "cookie len";
constexpr char constexpr_cookie[] = "cookie";

static return_t collect_tls_client_hello_extension_types(const byte_t* stream, size_t size, size_t body_offset, size_t body_size, std::set<uint16>& extension_types) {
    if ((nullptr == stream) || (body_offset > size) || (body_size > size - body_offset)) {
        return errorcode_t::bad_format;
    }

    size_t pos = body_offset;
    const size_t body_end = body_offset + body_size;
    if (body_end - pos < 2 + 32 + 1) {
        return errorcode_t::bad_format;
    }
    pos += 2 + 32;  // legacy_version and random

    size_t session_id_length = stream[pos++];
    if (session_id_length > body_end - pos) {
        return errorcode_t::bad_format;
    }
    pos += session_id_length;

    if (body_end - pos < sizeof(uint16)) {
        return errorcode_t::bad_format;
    }
    size_t cipher_suites_length = t_binary_to_integer<uint16>(stream + pos, sizeof(uint16));
    pos += sizeof(uint16);
    if (cipher_suites_length > body_end - pos) {
        return errorcode_t::bad_format;
    }
    pos += cipher_suites_length;

    if (pos >= body_end) {
        return errorcode_t::bad_format;
    }
    size_t compression_methods_length = stream[pos++];
    if (compression_methods_length > body_end - pos) {
        return errorcode_t::bad_format;
    }
    pos += compression_methods_length;

    // The extension field is optional in TLS 1.2 ClientHello.
    if (pos == body_end) {
        return errorcode_t::success;
    }
    if (body_end - pos < sizeof(uint16)) {
        return errorcode_t::bad_format;
    }
    size_t extensions_length = t_binary_to_integer<uint16>(stream + pos, sizeof(uint16));
    pos += sizeof(uint16);
    if (extensions_length != body_end - pos) {
        return errorcode_t::bad_format;
    }

    return_t ret = errorcode_t::success;
    while (pos < body_end) {
        if (body_end - pos < 2 * sizeof(uint16)) {
            ret = errorcode_t::bad_format;
            break;
        }
        uint16 extension_type = t_binary_to_integer<uint16>(stream + pos, sizeof(uint16));
        uint16 extension_length = t_binary_to_integer<uint16>(stream + pos + sizeof(uint16), sizeof(uint16));
        pos += 2 * sizeof(uint16);
        if (extension_length > body_end - pos) {
            ret = errorcode_t::bad_format;
            break;
        }
        if (false == extension_types.insert(extension_type).second) {
            ret = errorcode_t::bad_format;
            break;
        }
        pos += extension_length;
    }
    return ret;
}

static void rollback_client_hello_early_data(tls_session* session, tls_flow_t original_flow) {
    if (nullptr == session) {
        return;
    }

    auto& protection = session->get_tls_protection();
    session->reset_session_status();

    auto& secrets = protection.get_secrets();
    auto& session_kv = session->get_keyvalue();
    session_kv.set(session_server_psk_selected_identity, 0xffff);
    session_kv.set(session_server_psk_cipher_suite, 0);
    session_kv.set(session_server_psk_key_exchange_mode, 0xffff);
    session_kv.set(session_server_psk_ticket_cipher_suite, 0);
    session_kv.set(session_server_psk_is_resumption, 0);
    session_kv.set(session_client_psk_identity_count, 0);
    session_kv.set(session_client_cert_with_extern_psk_negotiated, 0);

    secrets.erase_secure(tls_secret_t::resumption_early);
    secrets.erase_secure(tls_secret_t::resumption_binder_hash);
    secrets.erase_secure(tls_secret_t::resumption_binder_key);
    secrets.erase_secure(tls_secret_t::resumption_finished_key);
    secrets.erase_secure(tls_secret_t::resumption_finished);
    secrets.erase_secure(tls_secret_t::c_e_traffic);
    secrets.erase_secure(tls_secret_t::e_exp_master);
    secrets.erase_secure(tls_secret_t::c_e_traffic_key);
    secrets.erase_secure(tls_secret_t::c_e_traffic_iv);

    session->set_offered_resumption_tickets(std::vector<tls13_resumption_ticket>());
    session->set_offered_external_psks(std::vector<tls_external_psk>());
    session->set_offered_psks(std::vector<tls13_offered_psk>());
    session->clear_early_data_ticket();

    auto& early_data_state = session->get_session_info(from_server).get_keyvalue();
    early_data_state.set(session_early_data_offered, 0);
    early_data_state.set(session_early_data_offered_initial, 0);
    early_data_state.set(session_early_data_limit, 0);
    early_data_state.set(session_early_data_accepted, 0);

    if ((tls_flow_t::zero_rtt == original_flow) || (tls_flow_t::hello_retry_request == original_flow)) {
        protection.set_flow(tls_flow_t::one_rtt);
        session->get_session_info(from_client).reset_protection();
    }
}

tls_handshake_client_hello::tls_handshake_client_hello(tls_session* session)
    : tls_handshake(tls_handshake_type_t::client_hello, session), _version(tls_version_t{}), _reject_renegotiation(false) {}

tls_handshake_client_hello::~tls_handshake_client_hello() {}

return_t tls_handshake_client_hello::do_preprocess(tls_direction_t dir, tls_io_operation_t opdir) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (from_client != dir) {
            if (tls_io_operation_t::read == opdir) {
                auto session = get_session();
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
            } else {
                // A local attempt to send a client-only handshake message from
                // the server is an API misuse, not a peer protocol violation.
                ret = errorcode_t::invalid_parameter;
            }
            __leave2_trace(ret);
        }

        auto session = get_session();
        auto& protection = session->get_tls_protection();
        const bool lightweight = (0 != session->get_keyvalue().get(session_conf_lightweight_session));
        auto hsstatus = session->get_session_info(dir).get_status();

        // RFC 5746: permit a new TLS 1.2 ClientHello only when both the
        // local policy and the initial handshake's secure-renegotiation
        // negotiation allow it. Keep the default-disabled rejection before
        // touching active connection metadata.
        _reject_renegotiation = false;
        if ((session_type_t::tls == session->get_type()) && protection.is_kindof_tls1_2() && (tls_handshake_type_t::finished == hsstatus) &&
            (tls_flow_t::renegotiation != protection.get_flow())) {
            bool scsv_in_local_offer = false;
            if (tls_io_operation_t::write == opdir) {
                for (const auto& suite : _cipher_suites) {
                    if (constexpr_tls_empty_renegotiation_info_scsv == suite) {
                        scsv_in_local_offer = true;
                    }
                }
            }
            if (scsv_in_local_offer) {
                ret = errorcode_t::bad_request;
                __leave2_trace(ret);
            }
            bool renegotiation_enabled = (0 != session->get_keyvalue().get(session_conf_enable_tls12_renegotiation));
            bool secure_renegotiation = (0 != session->get_keyvalue().get(session_tls12_secure_renegotiation));
            if ((false == renegotiation_enabled) || (false == secure_renegotiation)) {
                if (tls_io_operation_t::read == opdir) {
                    // RFC 5246 §7.2.2: decline a peer-initiated renegotiation
                    // with the warning no_renegotiation. Do not reset the
                    // established handshake cursors, record state, or secrets.
                    _reject_renegotiation = true;
                    __leave2;
                }
                // A local caller may not start a renegotiation that this
                // endpoint does not support. No alert is sent and the active
                // connection state remains untouched.
                ret = errorcode_t::negotiation_failure;
                __leave2_trace(ret);
            }
            session->reset_session_status();
            protection.set_flow(tls_flow_t::renegotiation);
            session->get_session_info(from_client).get_keyvalue().set(session_tls12_renegotiation_ccs, 0);
            session->get_session_info(from_server).get_keyvalue().set(session_tls12_renegotiation_ccs, 0);
        } else if ((false == protection.is_kindof_tls1_3()) && (tls_handshake_type_t::finished == hsstatus) && (tls_flow_t::renegotiation != protection.get_flow())) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
            session->reset_session_status();
            ret = errorcode_t::negotiation_failure;
            __leave2_trace(ret);
        }
        // A locally initiated renegotiation can still be declined by the peer.
        // Keep active connection metadata until ServerHello proves that the
        // peer accepted the new handshake; no_renegotiation must be reversible.
        const bool defer_active_state_reset = (tls_io_operation_t::write == opdir) && (tls_flow_t::renegotiation == protection.get_flow());
        // A new ClientHello replaces the prior TLS 1.2 signature offer. Preserve it across HRR.
        if (tls_flow_t::hello_retry_request != protection.get_flow()) {
            protection.get_protection_context().set_signature_algorithms_offered(false);
            protection.get_protection_context().clear_certificate_signature_algorithms();
        }
        if (false == protection.is_kindof_tls1_3()) {
            // A fresh TLS 1.2 handshake/renegotiation must not activate a
            // ticket left pending by an earlier handshake that did not finish.
            protection.get_secrets().erase(tls_secret_t::new_session_ticket_pending);
            auto& pending_ticket_state = session->get_session_info(from_server).get_keyvalue();
            pending_ticket_state.set(session_ticket_pending, 0);
            pending_ticket_state.set(session_ticket_pending_lifetime, 0);
            pending_ticket_state.set(session_ticket_pending_timestamp, 0);
        }
        // RFC 8446 4.2.11: bind cached PSKs to the SNI used by this ClientHello.
        binary_t client_server_name;
        auto ext_sni = get_extensions().get(tls_extension_type_t::server_name);
        if (ext_sni && (0 == static_cast<tls_extension_sni*>(ext_sni)->get_nametype())) {
            const auto& hostname = static_cast<tls_extension_sni*>(ext_sni)->get_hostname();
            client_server_name.assign(hostname.begin(), hostname.end());
        }
        if (false == defer_active_state_reset) {
            session->set_client_server_name(client_server_name);
            protection.get_secrets().erase(tls_secret_t::tls1_2_resumption_alpn);
        }
        session->get_keyvalue().set(session_tls1_2_ticket_candidate, 0);
        if (false == defer_active_state_reset) {
            session->get_keyvalue().set(session_tls1_2_ticket_resumed, 0);
        }
        session->get_keyvalue().set(session_tls1_2_ticket_cipher_suite, 0);
        session->get_keyvalue().set(session_tls1_2_ticket_identity_present, 0);
        session->get_keyvalue().set(session_tls1_2_ticket_ems, 0);
        session->get_keyvalue().set(session_tls1_2_ticket_etm, 0);
        session->get_keyvalue().set(session_tls1_2_ticket_acknowledged, 0);
        session->get_keyvalue().set(session_server_psk_selected_identity, 0xffff);
        session->get_keyvalue().set(session_server_psk_key_exchange_mode, 0xffff);
        session->get_keyvalue().set(session_server_psk_ticket_cipher_suite, 0);
        session->clear_early_data_ticket();
        // A new ClientHello starts a fresh record_size_limit negotiation, including
        // renegotiation and resumption. Do not carry limits from the prior key epoch.
        if (false == defer_active_state_reset) {
            session->get_session_info(from_client).get_keyvalue().set(session_record_size_limit, 0);
            session->get_session_info(from_server).get_keyvalue().set(session_record_size_limit, 0);
        }
        auto& early_data_state = session->get_session_info(from_server).get_keyvalue();
        bool after_hrr = (tls_flow_t::hello_retry_request == protection.get_flow());
        if ((from_client == dir) && (tls_io_operation_t::write == opdir) && (session_type_t::tls == session->get_type())) {
            // ClientHello2 must retain the original status_request offer. A
            // fresh ClientHello starts without the previous peer's stapled data.
            if ((false == after_hrr) && (false == defer_active_state_reset)) {
                session->set_peer_ocsp_response(binary_t());
            }

            if (session->has_peer_ocsp_response_validator() && (nullptr == get_extensions().get(tls_extension_type_t::status_request))) {
                get_extensions().add(tls_extension_type_t::status_request, dir, this, nullptr);
                ret = get_extensions().get_returncode();
                if (errorcode_t::success != ret) {
                    __leave2_trace(ret);
                }
            }
        }
        std::vector<tls13_offered_psk> hrr_offered_psks = after_hrr ? session->get_offered_psks() : std::vector<tls13_offered_psk>();
        hotplace::detail::tls_secret_buffer_guard hrr_offered_psk_buffers(lightweight);
        hrr_offered_psk_buffers.watch_range(hrr_offered_psks, [](tls13_offered_psk& offered) -> binary_t& { return offered.ticket.psk; });
        hrr_offered_psk_buffers.watch_range(hrr_offered_psks, [](tls13_offered_psk& offered) -> binary_t& { return offered.external_psk.psk; });
        hrr_offered_psk_buffers.watch_range(hrr_offered_psks, [](tls13_offered_psk& offered) -> binary_t& { return offered.imported_psk.psk; });
        hotplace::detail::tls_secret_buffer_guard hrr_imported_psk_buffers(true);
        hrr_imported_psk_buffers.watch_range(hrr_offered_psks, [](tls13_offered_psk& offered) -> binary_t& { return offered.imported_psk.psk; });
        if (false == after_hrr) {
            // Do not let a selected_group from an earlier retry leak into a new handshake.
            session->get_session_info(from_server).get_keyvalue().set(session_key_share_group, t_underlying(tls_group_t::unknown));
            session->get_session_info(from_server).get_keyvalue().remove(session_hrr);
        }
        early_data_state.set(session_early_data_offered, 0);
        early_data_state.set(session_early_data_limit, 0);
        early_data_state.set(session_early_data_received, 0);
        early_data_state.set(session_early_data_sent, 0);
        if (false == after_hrr) {
            early_data_state.set(session_early_data_offered_initial, 0);
            early_data_state.set(session_early_data_discard_limit, 0);
            early_data_state.set(session_early_data_discarded, 0);
            early_data_state.set(session_early_data_discarded_records, 0);
        }
        early_data_state.set(session_early_data_finished, 0);
        early_data_state.set(session_early_data_accepted, 0);
        session->get_keyvalue().set(constexpr_session_client_supported_versions_key, 0);
        // ClientHello2 after HelloRetryRequest must preserve the original offer.
        if (tls_flow_t::hello_retry_request != protection.get_flow()) {
            session->get_keyvalue().set(session_client_post_handshake_auth, 0);
            session->reset_certificate_request_contexts();
            session->get_keyvalue().set(session_tls13_main_handshake_certificate_request, 0);
            session->get_keyvalue().set(session_tls13_main_handshake_client_certificate_present, 0);
            // The negotiated ALPN belongs to the connection that issued a
            // ticket. Clear the previous connection's value before parsing or
            // composing a new ClientHello; the new EncryptedExtensions will
            // populate it again when ALPN is negotiated.
            if (false == defer_active_state_reset) {
                protection.get_secrets().assign(tls_secret_t::alpn, binary_t());
            }
        }
        auto& secrets = protection.get_secrets();
        if ((session_type_t::tls != session->get_type()) || (tls_flow_t::hello_retry_request != protection.get_flow())) {
            secrets.erase_secure(tls_secret_t::tls13_hrr_cookie);
        }
        // auto session_type = session->get_type();
        auto session_status = session->get_session_status();

        // RFC 8446
        // Because TLS 1.3 forbids renegotiation, if a server has negotiated
        // TLS 1.3 and receives a ClientHello at any other time, it MUST
        // terminate the connection with an "unexpected_message" alert.
        if (session_status) {
            if (session_status_hello_verify_request & session_status) {
                // DTLS cookie
                if (session_status_server_hello & session_status) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
                    session->reset_session_status();
                    ret = errorcode_t::handshake_failure;
                    __leave2_trace(ret);
                }
            } else if ((session_status_server_finished | session_status_client_finished) & session_status) {
                // 0-RTT, renegotiation
            } else if (~(session_status_client_hello | session_status_server_hello | session_status_hello_retry_request) & session_status) {
                // not HRR
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }
        }

        // A duplicated session has a fresh negotiated-version field. Its
        // ClientHello offer and configured TLS 1.3 PSK sources, not that field,
        // identify an initial PSK offer. The read-side peer offer is parsed later.
        auto cached_tickets = session->get_resumption_tickets();
        hotplace::detail::tls_secret_buffer_guard cached_ticket_buffers(lightweight);
        cached_ticket_buffers.watch_range(cached_tickets, [](tls13_resumption_ticket& ticket) -> binary_t& { return ticket.psk; });
        auto configured_external_psks = session->get_external_psks();
        hotplace::detail::tls_secret_buffer_guard configured_external_psk_buffers(lightweight);
        configured_external_psk_buffers.watch_range(configured_external_psks, [](tls_external_psk& psk) -> binary_t& { return psk.psk; });
        auto configured_imported_psks = session->get_imported_psks();
        hotplace::detail::tls_secret_buffer_guard configured_imported_psk_buffers(lightweight);
        configured_imported_psk_buffers.watch_range(configured_imported_psks, [](tls_imported_psk& psk) -> binary_t& { return psk.psk; });
        hotplace::detail::tls_secret_buffer_guard imported_psk_copy_buffers(true);
        imported_psk_copy_buffers.watch_range(configured_imported_psks, [](tls_imported_psk& psk) -> binary_t& { return psk.psk; });
        bool tls13_offered = protection.is_kindof_tls1_3();
        const bool imported_protocol_supported = (session_type_t::tls == session->get_type()) || (session_type_t::dtls == session->get_type());
        const tls_version_t imported_target_protocol = (session_type_t::dtls == session->get_type()) ? tls_version_t::dtls1_3 : tls_version_t::tls1_3;
        auto supported_versions = static_cast<tls_extension_client_supported_versions*>(get_extensions().get(tls_extension_type_t::supported_versions));
        if (nullptr != supported_versions) {
            const auto& versions = supported_versions->get_versions();
            tls13_offered = (versions.end() != std::find(versions.begin(), versions.end(), imported_target_protocol));
        }
        bool initial_psk_resumption = (tls_handshake_type_t::client_hello == hsstatus) && tls13_offered &&
                                      (nullptr != get_extensions().get(tls_extension_type_t::pre_shared_key)) && (false == cached_tickets.empty());
        bool initial_external_psk_offer = (tls_io_operation_t::write == opdir) && tls13_offered &&
                                          (nullptr != get_extensions().get(tls_extension_type_t::pre_shared_key)) && (false == configured_external_psks.empty());
        bool initial_imported_psk_offer = (tls_io_operation_t::write == opdir) && tls13_offered &&
                                          (nullptr != get_extensions().get(tls_extension_type_t::pre_shared_key)) && (false == configured_imported_psks.empty());
        bool initial_psk_offer = initial_psk_resumption || initial_external_psk_offer || initial_imported_psk_offer;

        // finished -> client_hello, or a fresh-session ticket/external/imported-PSK ClientHello
        if ((tls_handshake_type_t::finished == hsstatus) || after_hrr || initial_psk_offer) {
            // Client-side PSK eligibility applies to a new ticket/external-PSK ClientHello
            // and to ClientHello2 explicitly: the latter has ClientHello status
            // after ClientHello1 was serialized, but must re-evaluate tickets
            // against the cipher suite selected by HelloRetryRequest.
            // that already has a configured PSK offer. On the receiving side,
            // extensions have not been parsed yet; applying this policy there
            // would erase the server's resumption secrets before RFC 8448
            // ClientHello processing.
            if ((protection.is_kindof_tls1_3() || initial_psk_offer) && (nullptr != get_extensions().get(tls_extension_type_t::pre_shared_key))) {
                // A TLS 1.3 resumption attempt is only usable while the cached
                // ticket is within both its advertised lifetime and the
                // RFC 8446 seven-day client maximum.
                constexpr uint64 max_ticket_lifetime = 7 * 24 * 60 * 60;
                auto& ticket_kv = session->get_session_info(from_server).get_keyvalue();
                uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
                bool ticket_metadata_valid = false;
                bool ticket_within_lifetime = false;
                bool ticket_hash_compatible = false;
                uint64 first_ticket_early_data_limit = 0;
                bool psk_extension_configured = (nullptr != get_extensions().get(tls_extension_type_t::pre_shared_key));
                auto psk_extension = static_cast<tls_extension_client_psk*>(get_extensions().get(tls_extension_type_t::pre_shared_key));
                auto alpn_extension = static_cast<tls_extension_alpn*>(get_extensions().get(tls_extension_type_t::application_layer_protocol_negotiation));
                binary_t offered_alpn = alpn_extension ? alpn_extension->get_protocols() : binary_t();
                auto ticket_alpn_is_offered = [](const binary_t& offered, const binary_t& ticket_alpn) -> bool {
                    if (ticket_alpn.empty()) {
                        return offered.empty();
                    }
                    if (ticket_alpn.size() < 2 || static_cast<size_t>(ticket_alpn[0]) + 1 != ticket_alpn.size()) {
                        return false;
                    }
                    size_t pos = 0;
                    while (pos < offered.size()) {
                        uint8 protocol_size = offered[pos++];
                        if ((0 == protocol_size) || (protocol_size > offered.size() - pos)) {
                            return false;
                        }
                        if ((ticket_alpn.size() == static_cast<size_t>(protocol_size) + 1) &&
                            std::equal(ticket_alpn.begin() + 1, ticket_alpn.end(), offered.begin() + pos)) {
                            return true;
                        }
                        pos += protocol_size;
                    }
                    return false;
                };

                if ((false == cached_tickets.empty())) {
                    const binary_t current_server_name = session->get_client_server_name();
                    for (const auto& ticket : cached_tickets) {
                        if (ticket.server_name != current_server_name) {
                            continue;
                        }
                        bool metadata_valid = (false == ticket.identity.empty()) && (ticket.identity.size() <= 0xffff) && (false == ticket.psk.empty()) &&
                                              (ticket.lifetime > 0) && (ticket.timestamp > 0) && (ticket.timestamp <= now_ms) &&
                                              (ticket.version == static_cast<uint16>(tls1_3));
                        if ((false == metadata_valid)) {
                            continue;
                        }
                        ticket_metadata_valid = true;
                        uint64 bounded_lifetime = (ticket.lifetime > max_ticket_lifetime) ? max_ticket_lifetime : ticket.lifetime;
                        uint64 ticket_age_ms = now_ms - ticket.timestamp;
                        if (ticket_age_ms > bounded_lifetime * 1000) {
                            continue;
                        }
                        ticket_within_lifetime = true;

                        const tls_cipher_suite_t* ticket_suite = tls_advisor::get_instance()->hintof_cipher_suite(ticket.cipher_suite);
                        if ((false == psk_extension_configured) || (nullptr == ticket_suite) || (tls1_3 != ticket_suite->spec)) {
                            continue;
                        }
                        auto crypto_advisor_instance = crypto_advisor::get_instance();
                        const hint_digest_t* ticket_hash = crypto_advisor_instance->hintof_digest(ticket_suite->mac);
                        if ((nullptr == ticket_hash) || (ticket.psk.size() != ticket_hash->digest_size)) {
                            continue;
                        }
                        // The first PSK identity must fit together with its
                        // binder and both vector-length fields in the complete
                        // pre_shared_key extension body (RFC 8446 §4.2.11).
                        const size_t minimum_psk_extension_size =
                            sizeof(uint16) + sizeof(uint16) + sizeof(uint16) + ticket.identity.size() + sizeof(uint32) + sizeof(uint8) + ticket_hash->digest_size;
                        if (minimum_psk_extension_size > 0xffff) {
                            continue;
                        }
                        if (after_hrr) {
                            const tls_cipher_suite_t* retry_suite = tls_advisor::get_instance()->hintof_cipher_suite(protection.get_cipher_suite());
                            ticket_hash_compatible = (nullptr != retry_suite) && (tls1_3 == retry_suite->spec) && (retry_suite->mac == ticket_suite->mac);
                        } else {
                            for (const auto& offered_suite_code : _cipher_suites) {
                                const tls_cipher_suite_t* offered_suite = tls_advisor::get_instance()->hintof_cipher_suite(offered_suite_code);
                                if (offered_suite && (tls1_3 == offered_suite->spec) && (offered_suite->mac == ticket_suite->mac)) {
                                    ticket_hash_compatible = true;
                                    break;
                                }
                            }
                        }
                        if (ticket_hash_compatible) {
                            // 0-RTT is bound to identity zero. Its ALPN must
                            // still be offered by this ClientHello, and the
                            // ticket must advertise a nonzero data allowance.
                            bool ticket_alpn_compatible = ticket_alpn_is_offered(offered_alpn, ticket.alpn);
                            bool ticket_cipher_suite_offered = false;
                            if (after_hrr) {
                                ticket_cipher_suite_offered = (protection.get_cipher_suite() == ticket.cipher_suite);
                            } else {
                                for (const auto& offered_suite_code : _cipher_suites) {
                                    if (offered_suite_code == ticket.cipher_suite) {
                                        ticket_cipher_suite_offered = true;
                                        break;
                                    }
                                }
                            }
                            bool early_data_requested = (nullptr != get_extensions().get(tls_extension_type_t::early_data));
                            first_ticket_early_data_limit =
                                (false == after_hrr) && early_data_requested && ticket_alpn_compatible && ticket_cipher_suite_offered ? ticket.max_early_data_size : 0;
                            break;
                        }
                    }
                } else {
                    const binary_t& ticket = protection.get_secrets().get(tls_secret_t::new_session_ticket);
                    const binary_t& resumption_psk = protection.get_secrets().get(tls_secret_t::resumption_early);
                    uint64 ticket_lifetime = ticket_kv.get(session_ticket_lifetime);
                    uint64 ticket_timestamp = ticket_kv.get(session_ticket_timestamp);
                    bool metadata_valid = (false == ticket.empty()) && (false == resumption_psk.empty()) && session->get_client_server_name().empty() &&
                                          (ticket_lifetime > 0) && (ticket_timestamp > 0) && (ticket_timestamp <= now_ms);
                    ticket_metadata_valid = metadata_valid;
                    if (metadata_valid) {
                        uint64 bounded_lifetime = (ticket_lifetime > max_ticket_lifetime) ? max_ticket_lifetime : ticket_lifetime;
                        uint64 ticket_age_ms = now_ms - ticket_timestamp;
                        ticket_within_lifetime = (ticket_age_ms <= bounded_lifetime * 1000);
                    }

                    // The legacy singleton ticket view has no ticket object,
                    // so retain its NewSessionTicket early_data allowance as
                    // separate metadata and restore it only for a valid PSK.
                    bool legacy_ticket_cipher_suite_offered = false;
                    if ((false == after_hrr) && (nullptr != get_extensions().get(tls_extension_type_t::early_data))) {
                        for (const auto& offered_suite_code : _cipher_suites) {
                            if (offered_suite_code == protection.get_cipher_suite()) {
                                legacy_ticket_cipher_suite_offered = true;
                                break;
                            }
                        }
                    }
                    if (metadata_valid && ticket_within_lifetime && legacy_ticket_cipher_suite_offered) {
                        first_ticket_early_data_limit = ticket_kv.get(session_ticket_max_early_data_size);
                    }

                    // Compatibility for sessions that have not yet populated the ticket collection.
                    const tls_cipher_suite_t* ticket_suite = tls_advisor::get_instance()->hintof_cipher_suite(protection.get_cipher_suite());
                    if (psk_extension_configured && ticket_within_lifetime && ticket_suite && (tls1_3 == ticket_suite->spec)) {
                        auto crypto_advisor_instance = crypto_advisor::get_instance();
                        const hint_digest_t* ticket_hash = crypto_advisor_instance->hintof_digest(ticket_suite->mac);
                        if (ticket_hash && (resumption_psk.size() == ticket_hash->digest_size)) {
                            const size_t minimum_psk_extension_size =
                                sizeof(uint16) + sizeof(uint16) + sizeof(uint16) + ticket.size() + sizeof(uint32) + sizeof(uint8) + ticket_hash->digest_size;
                            if (minimum_psk_extension_size > 0xffff) {
                                ticket_hash = nullptr;
                            }
                        }
                        if (ticket_hash && (resumption_psk.size() == ticket_hash->digest_size)) {
                            for (const auto& offered_suite_code : _cipher_suites) {
                                const tls_cipher_suite_t* offered_suite = tls_advisor::get_instance()->hintof_cipher_suite(offered_suite_code);
                                if (offered_suite && (tls1_3 == offered_suite->spec) && (offered_suite->mac == ticket_suite->mac)) {
                                    ticket_hash_compatible = true;
                                    break;
                                }
                            }
                        }
                    }
                }

                bool external_psk_compatible = false;
                if (psk_extension_configured && cached_tickets.empty() && secrets.get(tls_secret_t::new_session_ticket).empty()) {
                    const binary_t current_server_name = session->get_client_server_name();
                    for (const auto& external_psk : configured_external_psks) {
                        if (external_psk.identity.empty() || (external_psk.identity.size() > 0xffff) || (external_psk.psk.size() < 16) ||
                            ((false == external_psk.server_name.empty()) && (external_psk.server_name != current_server_name)) ||
                            ((false == external_psk.alpn.empty()) && (false == ticket_alpn_is_offered(offered_alpn, external_psk.alpn)))) {
                            continue;
                        }
                        const hint_digest_t* external_hash = crypto_advisor::get_instance()->hintof_digest(external_psk.hash);
                        if ((nullptr == external_hash) || (0 == external_hash->digest_size) || (external_hash->digest_size > 255)) {
                            continue;
                        }
                        const size_t identity_entry_size = sizeof(uint16) + external_psk.identity.size() + sizeof(uint32);
                        const size_t binder_entry_size = sizeof(uint8) + external_hash->digest_size;
                        const size_t extension_body_size = sizeof(uint16) + identity_entry_size + sizeof(uint16) + binder_entry_size;
                        if (extension_body_size > 0xffff) {
                            continue;
                        }
                        bool hash_compatible = false;
                        if (after_hrr) {
                            const tls_cipher_suite_t* retry_suite = tls_advisor::get_instance()->hintof_cipher_suite(protection.get_cipher_suite());
                            hash_compatible = (nullptr != retry_suite) && (tls1_3 == retry_suite->spec) && (retry_suite->mac == external_psk.hash);
                        } else {
                            for (const auto& offered_suite_code : _cipher_suites) {
                                const tls_cipher_suite_t* offered_suite = tls_advisor::get_instance()->hintof_cipher_suite(offered_suite_code);
                                if (offered_suite && (tls1_3 == offered_suite->spec) && (offered_suite->mac == external_psk.hash)) {
                                    hash_compatible = true;
                                    break;
                                }
                            }
                        }
                        if (hash_compatible) {
                            external_psk_compatible = true;
                            break;
                        }
                    }
                }
                bool imported_psk_compatible = false;
                if (psk_extension_configured && imported_protocol_supported) {
                    const binary_t current_server_name = session->get_client_server_name();
                    for (const auto& imported_psk : configured_imported_psks) {
                        if ((imported_psk.target_protocol != imported_target_protocol) || imported_psk.identity.empty() || (imported_psk.identity.size() > 0xffff) ||
                            ((false == imported_psk.server_name.empty()) && (imported_psk.server_name != current_server_name)) ||
                            ((false == imported_psk.alpn.empty()) && (false == ticket_alpn_is_offered(offered_alpn, imported_psk.alpn)))) {
                            continue;
                        }
                        const hint_digest_t* imported_hash = crypto_advisor::get_instance()->hintof_digest(imported_psk.target_hash);
                        if ((nullptr == imported_hash) || (0 == imported_hash->digest_size) || (imported_hash->digest_size > 255) ||
                            (imported_psk.psk.size() != imported_hash->digest_size)) {
                            continue;
                        }
                        const size_t identity_entry_size = sizeof(uint16) + imported_psk.identity.size() + sizeof(uint32);
                        const size_t binder_entry_size = sizeof(uint8) + imported_hash->digest_size;
                        const size_t extension_body_size = sizeof(uint16) + identity_entry_size + sizeof(uint16) + binder_entry_size;
                        if (extension_body_size > 0xffff) {
                            continue;
                        }
                        bool hash_compatible = false;
                        if (after_hrr) {
                            const tls_cipher_suite_t* retry_suite = tls_advisor::get_instance()->hintof_cipher_suite(protection.get_cipher_suite());
                            hash_compatible = (nullptr != retry_suite) && (tls1_3 == retry_suite->spec) && (retry_suite->mac == imported_psk.target_hash);
                        } else {
                            for (const auto& offered_suite_code : _cipher_suites) {
                                const tls_cipher_suite_t* offered_suite = tls_advisor::get_instance()->hintof_cipher_suite(offered_suite_code);
                                if (offered_suite && (tls1_3 == offered_suite->spec) && (offered_suite->mac == imported_psk.target_hash)) {
                                    hash_compatible = true;
                                    break;
                                }
                            }
                        }
                        if (hash_compatible) {
                            imported_psk_compatible = true;
                            break;
                        }
                    }
                }
                if (nullptr != psk_extension) {
                    bool psk_offer_compatible = (ticket_within_lifetime && ticket_hash_compatible) || external_psk_compatible || imported_psk_compatible;
                    if (after_hrr) {
                        // ClientHello2 is derived from the exact ClientHello1 offer,
                        // not from mutable ticket/external-PSK stores. Filter PSKs
                        // incompatible with the HRR hash and retain the original
                        // ticket lifetime and credential-scope checks.
                        psk_offer_compatible = false;
                        const tls_cipher_suite_t* retry_suite = tls_advisor::get_instance()->hintof_cipher_suite(protection.get_cipher_suite());
                        if (false == hrr_offered_psks.empty()) {
                            if (retry_suite && (tls1_3 == retry_suite->spec)) {
                                for (const auto& offered_psk : hrr_offered_psks) {
                                    if (offered_psk.imported) {
                                        const auto& imported_psk = offered_psk.imported_psk;
                                        bool imported_scope_matches =
                                            (imported_psk.server_name.empty() || (imported_psk.server_name == session->get_client_server_name())) &&
                                            (imported_psk.alpn.empty() || ticket_alpn_is_offered(offered_alpn, imported_psk.alpn));
                                        if (imported_protocol_supported && (imported_psk.target_protocol == imported_target_protocol) &&
                                            (imported_psk.target_hash == retry_suite->mac) && (false == imported_psk.identity.empty()) &&
                                            (imported_psk.psk.size() >= 16) && imported_scope_matches) {
                                            psk_offer_compatible = true;
                                            break;
                                        }
                                    } else if (offered_psk.external) {
                                        const auto& external_psk = offered_psk.external_psk;
                                        bool external_scope_matches =
                                            (external_psk.server_name.empty() || (external_psk.server_name == session->get_client_server_name())) &&
                                            (external_psk.alpn.empty() || ticket_alpn_is_offered(offered_alpn, external_psk.alpn));
                                        if ((external_psk.hash == retry_suite->mac) && (false == external_psk.identity.empty()) && (external_psk.psk.size() >= 16) &&
                                            external_scope_matches) {
                                            psk_offer_compatible = true;
                                            break;
                                        }
                                    } else {
                                        const auto& ticket = offered_psk.ticket;
                                        const tls_cipher_suite_t* ticket_suite = tls_advisor::get_instance()->hintof_cipher_suite(ticket.cipher_suite);
                                        const hint_digest_t* ticket_hash = ticket_suite ? crypto_advisor::get_instance()->hintof_digest(ticket_suite->mac) : nullptr;
                                        uint64 lifetime = (ticket.lifetime > max_ticket_lifetime) ? max_ticket_lifetime : ticket.lifetime;
                                        uint64 lifetime_ms = static_cast<uint64>(lifetime) * 1000;
                                        if (ticket_suite && (tls1_3 == ticket_suite->spec) && (ticket_suite->mac == retry_suite->mac) && (nullptr != ticket_hash) &&
                                            (ticket.version == static_cast<uint16>(tls1_3)) && (false == ticket.identity.empty()) &&
                                            (ticket.psk.size() == ticket_hash->digest_size) && (ticket.server_name == session->get_client_server_name()) &&
                                            (0 != lifetime) && (0 != ticket.timestamp) && (ticket.timestamp <= now_ms) && (now_ms - ticket.timestamp <= lifetime_ms)) {
                                            psk_offer_compatible = true;
                                            break;
                                        }
                                    }
                                }
                            }
                        } else {
                            // Preserve the legacy singleton-ticket compatibility
                            // path, but never introduce a newly provisioned PSK if
                            // ClientHello1 did not contain a PSK identity.
                            const binary_t& original_identities = protection.get_secrets().get(tls_secret_t::client_hello_psk_identities);
                            psk_offer_compatible = (false == original_identities.empty()) && ticket_within_lifetime && ticket_hash_compatible;
                        }
                    }
                    psk_extension->set_suppressed(false == psk_offer_compatible);
                }
                session->get_session_info(from_server).get_keyvalue().set(session_early_data_limit, first_ticket_early_data_limit);
                if (ticket_within_lifetime && ticket_hash_compatible) {
                    // ClientHello2 must remain in the HRR flow. Switching to
                    // zero_rtt here would make the later transcript processing
                    // treat it as an initial resumption ClientHello.
                    if (tls_flow_t::hello_retry_request != protection.get_flow()) {
                        protection.set_flow(tls_flow_t::zero_rtt);
                    }
                } else {
                    if (false == after_hrr) {
                        protection.set_flow(tls_flow_t::one_rtt);
                    }
                    if (cached_tickets.empty() && ((false == ticket_metadata_valid) || (false == ticket_within_lifetime))) {
                        // Preserve the legacy singleton cleanup only when no authoritative ticket collection exists.
                        protection.get_secrets().assign(tls_secret_t::new_session_ticket, binary_t());
                        protection.get_secrets().erase_secure(tls_secret_t::resumption_early);
                        ticket_kv.set(session_ticket_lifetime, 0);
                        ticket_kv.set(session_ticket_age_add, 0);
                        ticket_kv.set(session_ticket_timestamp, 0);
                        ticket_kv.set(session_ticket_max_early_data_size, 0);
                    }
                }
                // Keep the HRR status marker until ClientHello2 postprocessing
                // has preserved the message_hash || HelloRetryRequest transcript.
                if (tls_flow_t::hello_retry_request != protection.get_flow()) {
                    session->reset_session_status();
                }
            }
        }

        switch (protection.get_flow()) {
            case tls_flow_t::one_rtt: {
                // Start a fresh negotiation epoch. Preserve the prior negotiated
                // version for resumed 0-RTT and HRR flows, which use other branches.
                session->get_keyvalue().set(session_tls_version, 0);
            } break;
            case tls_flow_t::zero_rtt: {
                session->reset_recordno(from_client);
                session->reset_recordno(from_server);
            } break;
            case tls_flow_t::hello_retry_request: {
                session->clear_session_status(session_status_server_hello);

                auto& tlskey = protection.get_key();
                uint16 retry_group = t_narrow_cast(session->get_session_info(from_server).get_keyvalue().get(session_key_share_group));
                if (static_cast<uint16>(tls_group_t::unknown) != retry_group) {
                    // A key_share HRR replaces the original client public share.
                    tlskey.erase(KID_TLS_CLIENTHELLO_KEYSHARE_PUBLIC);
                }
                // Cookie-only HRR leaves key_share unchanged; retain the
                // ClientHello1 public share and its private key for ClientHello2.
                tlskey.erase(KID_TLS_SERVERHELLO_KEYSHARE_PUBLIC);  // server_hello key_share
            } break;
            case tls_flow_t::renegotiation: {
                // Preserve the negotiated TLS 1.2 version and active directional
                // protection until each direction receives its renegotiation CCS.
            } break;
            default: {
            } break;
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_handshake_client_hello::do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size) {
    return_t ret = errorcode_t::success;
    tls_flow_t original_flow = tls_flow_t::one_rtt;
    __try2 {
        auto session = get_session();
        auto& protection = session->get_tls_protection();
        // RFC 8996 §§4–5: TLS 1.0/1.1 Hello versions are forbidden. When
        // supported_versions is present, TLS ClientHello.legacy_version MUST
        // additionally be 0x0303. Apply the same TLS Hello semantics to QUIC;
        // DTLS has a separate version encoding. Keep the record-layer version
        // independent because RFC 8996 permits any { 0x03, XX } value there.
        const bool tls_transport =
            (session_type_t::tls == session->get_type()) || (session_type_t::quic == session->get_type()) || (session_type_t::quic2 == session->get_type());
        auto ext_supported_versions = get_extensions().get(tls_extension_type_t::supported_versions);
        const bool deprecated_legacy_version = (nullptr != ext_supported_versions) ? (tls1_2 != _version) : ((tls1_0 == _version) || (tls1_1 == _version));
        if ((from_client == dir) && (tls_io_operation_t::read == opdir) && tls_transport && deprecated_legacy_version) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::protocol_version);
            session->reset_session_status();
            ret = errorcode_t::handshake_failure;
            __leave2_trace(ret);
        }

        if (_reject_renegotiation && (tls_io_operation_t::read == opdir)) {
            _reject_renegotiation = false;
            session->push_alert(dir, tls_alertlevel_t::warning, tls_alertdesc_t::no_renegotiation);
            __leave2;
        }

        original_flow = protection.get_flow();
        auto& secrets = protection.get_secrets();
        auto tlsadvisor = tls_advisor::get_instance();
        auto session_status = session->get_session_status();

        // RFC 5077: remember whether this TLS 1.2 ClientHello offered
        // SessionTicket. The server uses this exact offer to decide whether
        // it may acknowledge ticket issuance in ServerHello.
        if ((from_client == dir) && (false == protection.is_kindof_tls1_3())) {
            auto ext_session_ticket = static_cast<tls_extension_session_ticket*>(get_extensions().get(tls_extension_type_t::session_ticket));
            session->get_keyvalue().set(session_client_session_ticket_offered, (nullptr != ext_session_ticket) ? 1 : 0);
            session->get_keyvalue().set(session_client_session_ticket_offer_observed, 1);

            if (tls_io_operation_t::read == opdir) {
                auto ext_sni = static_cast<tls_extension_sni*>(get_extensions().get(tls_extension_type_t::server_name));
                binary_t server_name;
                if (ext_sni && (0 == ext_sni->get_nametype())) {
                    const auto& hostname = ext_sni->get_hostname();
                    server_name.assign(hostname.begin(), hostname.end());
                }
                session->set_client_server_name(server_name);

                bool identity_present = (ext_session_ticket && (false == ext_session_ticket->get_ticket().empty()));
                session->get_keyvalue().set(session_tls1_2_ticket_identity_present, identity_present ? 1 : 0);
                session->get_keyvalue().set(session_tls1_2_ticket_candidate, 0);
                session->get_keyvalue().set(session_tls1_2_ticket_cipher_suite, 0);

                if (identity_present) {
                    const binary_t& identity = ext_session_ticket->get_ticket();
                    tls12_resumption_ticket ticket;
                    bool found = session->find_tls1_2_resumption_ticket(identity, ticket);
                    uint64 now_ms =
                        static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
                    auto ext_alpn = static_cast<tls_extension_alpn*>(get_extensions().get(tls_extension_type_t::application_layer_protocol_negotiation));
                    const binary_t offered_alpn = ext_alpn ? ext_alpn->get_protocols() : binary_t();
                    bool alpn_compatible = false;
                    if (ticket.alpn.empty()) {
                        alpn_compatible = offered_alpn.empty();
                    } else if ((ticket.alpn.size() >= 2) && (static_cast<size_t>(ticket.alpn[0]) + 1 == ticket.alpn.size())) {
                        size_t alpn_pos = 0;
                        while (alpn_pos < offered_alpn.size()) {
                            uint8 protocol_size = offered_alpn[alpn_pos++];
                            if ((0 == protocol_size) || (protocol_size > offered_alpn.size() - alpn_pos)) {
                                break;
                            }
                            if ((ticket.alpn.size() == static_cast<size_t>(protocol_size) + 1) &&
                                std::equal(ticket.alpn.begin() + 1, ticket.alpn.end(), offered_alpn.begin() + alpn_pos)) {
                                alpn_compatible = true;
                                break;
                            }
                            alpn_pos += protocol_size;
                        }
                    }

                    bool cipher_suite_offered = (std::find(_cipher_suites.begin(), _cipher_suites.end(), ticket.cipher_suite) != _cipher_suites.end());
                    auto supported_versions = static_cast<tls_extension_client_supported_versions*>(get_extensions().get(tls_extension_type_t::supported_versions));
                    bool tls12_only_offer = true;
                    if (supported_versions) {
                        for (const auto version : supported_versions->get_versions()) {
                            if (tls1_3 == version) {
                                tls12_only_offer = false;
                                break;
                            }
                        }
                    }
                    const tls_cipher_suite_t* ticket_suite = tlsadvisor->hintof_cipher_suite(ticket.cipher_suite);
                    bool ems_offered = (nullptr != get_extensions().get(tls_extension_type_t::extended_master_secret));
                    bool etm_offered = (nullptr != get_extensions().get(tls_extension_type_t::encrypt_then_mac));
                    bool ticket_time_valid = (ticket.lifetime > 0) && (ticket.timestamp > 0) && (ticket.timestamp <= now_ms) &&
                                             (now_ms - ticket.timestamp <= static_cast<uint64>(ticket.lifetime) * 1000);
                    if (found && (false == ticket_time_valid)) {
                        session->remove_tls1_2_resumption_ticket(identity);
                    }
                    bool ticket_state_valid = found && (false == ticket.identity.empty()) && (ticket.master_secret.size() == 48) &&
                                              (static_cast<uint16>(tls1_2) == ticket.version) && ticket_time_valid;
                    if (ticket_state_valid && (false == ems_offered)) {
                        // RFC 7627 §5.3 requires aborting when an EMS session is resumed without EMS.
                        // Apply the RFC's SHOULD-abort recommendation to non-EMS-to-non-EMS resumption too.
                        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
                        session->reset_session_status();
                        ret = errorcode_t::handshake_failure;
                        __leave2_trace(ret);
                    }

                    bool ticket_valid = ticket_state_valid && (false == protection.get_secrets().get(tls_secret_t::session_id).empty()) &&
                                        (ticket.server_name == server_name) && alpn_compatible && cipher_suite_offered && (nullptr != ticket_suite) &&
                                        (tls1_2 == ticket_suite->spec) && (ticket.extended_master_secret == ems_offered) &&
                                        ((false == tlsadvisor->is_kindof_cbc(ticket.cipher_suite)) || (ticket.encrypt_then_mac == etm_offered)) && tls12_only_offer;
                    if (ticket_valid) {
                        protection.get_secrets().assign(tls_secret_t::master, ticket.master_secret);
                        protection.get_secrets().assign(tls_secret_t::tls1_2_resumption_alpn, ticket.alpn);
                        session->get_keyvalue().set(session_tls1_2_ticket_candidate, 1);
                        session->get_keyvalue().set(session_tls1_2_ticket_cipher_suite, ticket.cipher_suite);
                        session->get_keyvalue().set(session_tls1_2_ticket_ems, ticket.extended_master_secret ? 1 : 0);
                        session->get_keyvalue().set(session_tls1_2_ticket_etm, ticket.encrypt_then_mac ? 1 : 0);
                    }
                }
            }
        }

        // RFC 8446 4.2.6: post_handshake_auth is an empty ClientHello extension.
        auto ext_post_handshake_auth = get_extensions().get(tls_extension_type_t::post_handshake_auth);
        if ((nullptr != ext_post_handshake_auth) && (0 != ext_post_handshake_auth->get_body_size())) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
            session->reset_session_status();
            ret = errorcode_t::bad_format;
            __leave2_trace(ret);
        }

        if (session_status_hello_verify_request & session_status) {
            bool cond1 = (get_random() != secrets.get(tls_secret_t::client_hello_random));
            bool cond2 = (get_cookie() != secrets.get(tls_secret_t::cookie));
            if (cond1 || cond2) {
                // client_hello
                // hello_verify_request (cookie)
                // client_hello (cookie)
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }
        }

        // RFC 8446 4.2.9: a ClientHello that offers pre_shared_key
        // MUST also include psk_key_exchange_modes.
        if ((from_client == dir) && (tls_io_operation_t::read == opdir) && (nullptr != get_extensions().get(tls_extension_type_t::pre_shared_key)) &&
            (nullptr == get_extensions().get(tls_extension_type_t::psk_key_exchange_modes))) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::missing_extension);
            session->reset_session_status();
            ret = errorcode_t::handshake_failure;
            __leave2_trace(ret);
        }

        // 0-RTT, pre_shared_key extension
        if (tls_flow_t::zero_rtt == protection.get_flow()) {
            auto ext_psk = get_extensions().get(tls_extension_type_t::pre_shared_key);
            if (nullptr == ext_psk) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }
        }
        // The client binder is patched only after the complete ClientHello has been
        // serialized, so all enclosing length fields already describe the final
        // message including the binder bytes. Binder generation follows the active
        // TLS 1.3 PSK extension, not the flow: external PSKs are offered in one_rtt.
        if (tls_io_operation_t::write == opdir) {
            auto ext = get_extensions().get(tls_extension_type_t::pre_shared_key);
            if ((nullptr != ext) && (false == static_cast<tls_extension_client_psk*>(ext)->is_suppressed())) {
                auto psk = static_cast<tls_extension_client_psk*>(ext);
                size_t hspos = offsetof_header();
                size_t handshake_header_size = (session_type_t::dtls == session->get_type()) ? 12 : 4;
                size_t body_prefix_size = sizeof(uint16) + 32 + sizeof(uint8) + _session_id.size();
                if (session_type_t::dtls == session->get_type()) {
                    body_prefix_size += sizeof(uint8) + _cookie.size();
                }
                body_prefix_size += sizeof(uint16) + (_cipher_suites.size() * sizeof(uint16)) + sizeof(uint8) + sizeof(uint8) + sizeof(uint16);

                // Locate the PSK extension in the serialized ClientHello rather
                // than combining offsets retained by independently serialized
                // extension objects. The latter can be relative to a temporary
                // extension buffer and is not a reliable absolute wire offset.
                size_t extensions_offset = hspos + handshake_header_size + body_prefix_size;
                size_t extensions_length_offset = extensions_offset - sizeof(uint16);
                if ((extensions_length_offset + sizeof(uint16) > size) || (extensions_offset > size)) {
                    ret = errorcode_t::bad_format;
                    __leave2_trace(ret);
                }
                uint16 extensions_length = (static_cast<uint16>(stream[extensions_length_offset]) << 8) | stream[extensions_length_offset + 1];
                size_t extensions_end = extensions_offset + extensions_length;
                if (extensions_end > size) {
                    ret = errorcode_t::bad_format;
                    __leave2_trace(ret);
                }

                size_t binder_list_offset = size;
                size_t extension_pos = extensions_offset;
                while (extension_pos + 4 <= extensions_end) {
                    uint16 extension_type = (static_cast<uint16>(stream[extension_pos]) << 8) | stream[extension_pos + 1];
                    uint16 extension_size = (static_cast<uint16>(stream[extension_pos + 2]) << 8) | stream[extension_pos + 3];
                    size_t extension_body = extension_pos + 4;
                    size_t extension_end = extension_body + extension_size;
                    if (extension_end > extensions_end) {
                        ret = errorcode_t::bad_format;
                        break;
                    }
                    if (static_cast<uint16>(tls_extension_type_t::pre_shared_key) == extension_type) {
                        if (extension_size < 4) {
                            ret = errorcode_t::bad_format;
                            break;
                        }
                        uint16 identities_length = (static_cast<uint16>(stream[extension_body]) << 8) | stream[extension_body + 1];
                        binder_list_offset = extension_body + sizeof(uint16) + identities_length;
                        if ((binder_list_offset + sizeof(uint16) > extension_end) || (extension_end - binder_list_offset < sizeof(uint16))) {
                            ret = errorcode_t::bad_format;
                            break;
                        }
                        break;
                    }
                    extension_pos = extension_end;
                }
                if (errorcode_t::success != ret) {
                    __leave2_trace(ret);
                }
                if ((binder_list_offset == size) || (binder_list_offset + sizeof(uint16) > extensions_end)) {
                    ret = errorcode_t::bad_format;
                    __leave2_trace(ret);
                }

                uint16 binders_length = (static_cast<uint16>(stream[binder_list_offset]) << 8) | stream[binder_list_offset + 1];
                size_t binders_end = binder_list_offset + sizeof(uint16) + binders_length;
                if (binders_end > extensions_end) {
                    ret = errorcode_t::bad_format;
                    __leave2_trace(ret);
                }

                // Each offered PSK carries its own hash; the connection suite may
                // remain unset until ordinary cipher-suite negotiation completes.

                const auto& binder_psks = psk->get_binder_psks();
                const auto& binder_cipher_suites = psk->get_binder_cipher_suites();
                const auto& binder_legacy_singleton_flags = psk->get_binder_legacy_singleton_flags();
                const auto& binder_external_psk_flags = psk->get_binder_external_psk_flags();
                const auto& binder_imported_psk_flags = psk->get_binder_imported_psk_flags();
                if (binder_psks.empty() || (binder_psks.size() != binder_cipher_suites.size()) || (binder_psks.size() != binder_legacy_singleton_flags.size()) ||
                    (binder_psks.size() != binder_external_psk_flags.size()) || (binder_psks.size() != binder_imported_psk_flags.size())) {
                    ret = errorcode_t::bad_format;
                    __leave2_trace(ret);
                }
                binary_t previous_psk = secrets.get(tls_secret_t::resumption_early);
                binary_t first_psk_early_secret;
                hotplace::detail::tls_secret_buffer_guard retained_psk_buffers(true);
                retained_psk_buffers.watch(previous_psk);
                retained_psk_buffers.watch(first_psk_early_secret);
                hash_algorithm_t first_psk_hash = static_cast<hash_algorithm_t>(0);
#if defined DEBUG
                if (istraceable(trace_category_t::trace_category_net)) {
                    trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_protection, [&](basic_stream& dbs) -> void {
                        dbs.println("* TLS 1.3 PSK binder - ClientHello");
                        dbs.println(" > flow %i", static_cast<int>(protection.get_flow()));
                        dbs.println(" > legacy singleton %s", ((1 == binder_psks.size()) && (0 != binder_legacy_singleton_flags[0])) ? "yes" : "no");
                        dbs.println(" > previous cipher suite 0x%04x (%s)", protection.get_cipher_suite(),
                                    tlsadvisor->nameof_tls_cipher_suite(protection.get_cipher_suite()).c_str());
                        dbs.println(" > binder identities %u", static_cast<unsigned int>(binder_psks.size()));
                        dbs.println(" > previous resumption_early length %u", static_cast<unsigned int>(previous_psk.size()));
                    });
                }
#endif
                size_t binder_offset = binder_list_offset + 2;
                for (size_t i = 0; i < binder_psks.size(); ++i) {
                    if (binder_offset >= binders_end) {
                        ret = errorcode_t::bad_format;
                        break;
                    }
                    uint8 binder_len = stream[binder_offset++];
                    if ((0 == binder_len) || (binder_len > binders_end - binder_offset)) {
                        ret = errorcode_t::bad_format;
                        break;
                    }

                    bool identity_legacy_singleton = (0 != binder_legacy_singleton_flags[i]);
                    uint16 ticket_cipher_suite = binder_cipher_suites[i];
                    const tls_cipher_suite_t* ticket_suite = tlsadvisor->hintof_cipher_suite(ticket_cipher_suite);
                    if ((nullptr == ticket_suite) || (tls1_3 != ticket_suite->spec)) {
                        ret = errorcode_t::not_supported;
                        break;
                    }
                    const hint_digest_t* ticket_hash = crypto_advisor::get_instance()->hintof_digest(ticket_suite->mac);
                    if ((nullptr == ticket_hash) || (binder_len != ticket_hash->digest_size)) {
                        ret = errorcode_t::bad_format;
                        break;
                    }
                    if (0 == i) {
                        first_psk_hash = ticket_suite->mac;
                    }
#if defined DEBUG
                    if (istraceable(trace_category_t::trace_category_net)) {
                        trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_protection, [&](basic_stream& dbs) -> void {
                            dbs.println(" > identity[%u] cipher suite 0x%04x (%s)", static_cast<unsigned int>(i), ticket_cipher_suite,
                                        tlsadvisor->nameof_tls_cipher_suite(ticket_cipher_suite).c_str());
                            dbs.println(" > identity[%u] digest %s (%u bytes)", static_cast<unsigned int>(i), ticket_hash->fetchname,
                                        static_cast<unsigned int>(ticket_hash->digest_size));
                            dbs.println(" > identity[%u] PSK length %u, binder length %u", static_cast<unsigned int>(i), static_cast<unsigned int>(binder_psks[i].size()),
                                        static_cast<unsigned int>(binder_len));
                        });
                    }
#endif

                    binary_t binder_hash;
                    ret = protection.calc_context_hash(session, ticket_suite->mac, stream + hspos, binder_list_offset - hspos, binder_hash);
                    if (errorcode_t::success != ret) {
                        break;
                    }
#if defined DEBUG
                    if (istraceable(trace_category_t::trace_category_net)) {
                        trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_protection, [&](basic_stream& dbs) -> void {
                            dbs.println(" > identity[%u] binder transcript hash %s", static_cast<unsigned int>(i), base16_encode(binder_hash).c_str());
                        });
                    }
#endif

                    if (identity_legacy_singleton) {
                        // Legacy singleton state already stores the early secret.
                        secrets.assign(tls_secret_t::resumption_early, binder_psks[i]);
                        if (0 == i) {
                            first_psk_early_secret = binder_psks[i];
                        }
                    } else {
                        binary_t psk_early_secret;
                        hotplace::detail::tls_secret_buffer_guard psk_early_secret_buffers(true);
                        psk_early_secret_buffers.watch(psk_early_secret);
                        ret = protection.calc_resumption_early_secret(binder_psks[i], ticket_suite->mac, psk_early_secret);
                        if (errorcode_t::success != ret) {
                            break;
                        }
                        if (0 == i) {
                            // RFC 8446 4.2.10: early traffic keys always use
                            // the PSK at wire identity zero, not the last
                            // cached ticket secret left in the session.
                            first_psk_early_secret = psk_early_secret;
                        }
                        secrets.assign(tls_secret_t::resumption_early, std::move(psk_early_secret));
                    }
                    binary_t binder;
                    hotplace::detail::tls_secret_buffer_guard binder_buffers(true);
                    binder_buffers.watch(binder);
                    ret = protection.calc_psk_binder(session, ticket_suite->mac, binder_hash, binder, (0 != binder_external_psk_flags[i]),
                                                     (0 != binder_imported_psk_flags[i]));
                    if ((errorcode_t::success != ret) || (binder.size() != binder_len)) {
                        if (errorcode_t::success == ret) {
                            ret = errorcode_t::bad_format;
                        }
                        break;
                    }

                    std::memcpy(const_cast<byte_t*>(stream) + binder_offset, binder.data(), binder.size());
                    binder_offset += binder_len;
                }
                // External and imported PSKs cannot enable 0-RTT here, but identity zero may still
                // be selected in ServerHello and needs its Early Secret for the handshake.
                bool first_identity_disallows_early_data = (0 != binder_external_psk_flags[0]) || (0 != binder_imported_psk_flags[0]);
                bool keep_first_psk_early_secret = (errorcode_t::success == ret) && (binder_offset == binders_end) &&
                                                   ((tls_flow_t::zero_rtt == protection.get_flow()) || first_identity_disallows_early_data) &&
                                                   (false == first_psk_early_secret.empty());
                size_t first_psk_early_secret_size = first_psk_early_secret.size();
                secrets.assign(tls_secret_t::resumption_early, keep_first_psk_early_secret ? std::move(first_psk_early_secret) : previous_psk);
                // Binder derivation uses each PSK's hash without changing negotiated suite state.
#if defined DEBUG
                if (istraceable(trace_category_t::trace_category_net)) {
                    trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_protection, [&](basic_stream& dbs) -> void {
                        dbs.println(" > early PSK source identity zero: %s", keep_first_psk_early_secret ? "selected" : "not selected");
                        dbs.println(" > identity-zero early secret length %u", static_cast<unsigned int>(first_psk_early_secret_size));
                        dbs.println(" > cipher suite remains 0x%04x (%s)", protection.get_cipher_suite(),
                                    tlsadvisor->nameof_tls_cipher_suite(protection.get_cipher_suite()).c_str());
                        dbs.println(" > binder processing result 0x%08x", static_cast<unsigned int>(ret));
                    });
                }
#endif
                if ((errorcode_t::success != ret) || (binder_offset != binders_end)) {
                    if (errorcode_t::success == ret) {
                        ret = errorcode_t::bad_format;
                    }
                    __leave2_trace(ret);
                }
                if (tls_flow_t::zero_rtt == protection.get_flow()) {
                    // ClientHello1 may precede cipher-suite negotiation. Use
                    // identity zero's PSK hash provisionally; ServerHello
                    // rebuilds the transcript with the actually negotiated suite.
                    auto transcript = protection.get_transcript_hash(first_psk_hash);
                    if (nullptr == transcript) {
                        ret = errorcode_t::internal_error;
                        __leave2_trace(ret);
                    }
                    transcript->release();
                }
            }
        }

        // transcript hash, keycalc
        {
            auto hspos = offsetof_header();
            auto size_header_body = get_size();

            switch (protection.get_flow()) {
                case tls_flow_t::one_rtt: {
                    secrets.assign(tls_secret_t::client_hello, stream + hspos, size_header_body);  // transcript hash, see server_hello
                } break;
                case tls_flow_t::zero_rtt: {
                    // Keep the complete first ClientHello available: if the
                    // server selects HelloRetryRequest, ServerHello processing
                    // replaces it with the synthetic message_hash transcript.
                    // Do not overwrite it when processing a resumed ClientHello2.
                    if (0 == (session_status_hello_retry_request & session_status)) {
                        secrets.assign(tls_secret_t::client_hello, stream + hspos, size_header_body);
                        protection.reset_transcript_hash(session);
                    }
                    // A PSK ClientHello2 follows the synthetic message_hash and
                    // HelloRetryRequest already present in the transcript.
                    // Preserve that prefix instead of restarting at ClientHello2.
                    ret = protection.update_transcript_hash(session, stream + hspos, size_header_body /*, handshake_hash */);  // client_hello
                    if (errorcode_t::success != ret) {
                        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::internal_error);
                        rollback_client_hello_early_data(session, original_flow);
                        __leave2_trace(ret);
                    }
                    ret = protection.calc(session, tls_handshake_type_t::client_hello, dir);
                    if (errorcode_t::success != ret) {
                        // ClientHello has entered the transcript, but the
                        // local 0-RTT key schedule failed. Abort rather than
                        // committing ClientHello state with missing early keys.
                        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::internal_error);
                        rollback_client_hello_early_data(session, original_flow);
                    }
                } break;
                case tls_flow_t::hello_retry_request: {
                    ret = protection.update_transcript_hash(session, stream + hspos, size_header_body /*, handshake_hash */);  // client_hello
                    if (errorcode_t::success != ret) {
                        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::internal_error);
                        session->reset_session_status();
                        __leave2_trace(ret);
                    }
                } break;
                case tls_flow_t::renegotiation: {
                    // ServerHello will seed the new transcript from this
                    // ClientHello, just as it does for an initial handshake.
                    secrets.assign(tls_secret_t::client_hello, stream + hspos, size_header_body);
                } break;
            }

            if (errorcode_t::success != ret) {
                // Leave the outer try scope so its finalizer can retire any
                // expired ticket records after rolling back the failed read.
                __leave2_trace(ret);
            }

            session->get_session_info(dir).set_status(get_type());
        }

        // Preserve whether this exact ClientHello offered early_data. The server
        // must not infer 0-RTT permission merely from successful PSK selection.
        if (from_client == dir) {
            bool early_data_extension_present = (nullptr != get_extensions().get(tls_extension_type_t::early_data));
            bool early_data_offered = (tls_flow_t::hello_retry_request != protection.get_flow()) && early_data_extension_present;
            if (tls_io_operation_t::write == opdir) {
                // The client writer suppresses early_data when identity zero
                // has no compatible ticket allowance. Track only an extension
                // that was actually eligible for serialization.
                early_data_offered = (tls_flow_t::zero_rtt == protection.get_flow()) && early_data_offered &&
                                     (0 != session->get_session_info(from_server).get_keyvalue().get(session_early_data_limit)) &&
                                     (nullptr != get_extensions().get(tls_extension_type_t::pre_shared_key));
            }
            // On read, retain the peer's offer even when the server later
            // determines that the ticket is ineligible.
            auto& early_state = session->get_session_info(from_server).get_keyvalue();
            early_state.set(session_early_data_offered, early_data_offered ? 1 : 0);
            if (tls_flow_t::hello_retry_request != protection.get_flow()) {
                early_state.set(session_early_data_offered_initial, early_data_offered ? 1 : 0);
            }
        }

        // Keep the actual PSK identity count from this ClientHello. This is
        // replaced by ClientHello2 after HRR, so ServerHello validation uses
        // the offer to which the server actually responded.
        auto ext_psk_offer = get_extensions().get(tls_extension_type_t::pre_shared_key);
        bool psk_offer_suppressed = (nullptr != ext_psk_offer) && static_cast<tls_extension_client_psk*>(ext_psk_offer)->is_suppressed();
        if ((nullptr == ext_psk_offer) || psk_offer_suppressed) {
            // A suppressed ClientHello2 PSK object is not an offer on the wire.
            // Discard ClientHello1's local binder/ticket snapshot as well.
            session->set_offered_resumption_tickets(std::vector<tls13_resumption_ticket>());
            session->set_offered_external_psks(std::vector<tls_external_psk>());
            session->set_offered_psks(std::vector<tls13_offered_psk>());
            session->get_keyvalue().set(session_server_psk_selected_identity, 0xffff);
            session->get_keyvalue().set(session_server_psk_ticket_cipher_suite, 0);
        }
        auto& psk_secrets = protection.get_secrets();
        const bool after_hrr = (tls_flow_t::hello_retry_request == protection.get_flow());
        std::vector<binary_t> current_psk_identities;
        if (nullptr != ext_psk_offer) {
            current_psk_identities = static_cast<tls_extension_client_psk*>(ext_psk_offer)->get_identities();
        }

        auto encode_psk_identities = [](const std::vector<binary_t>& identities) -> binary_t {
            binary_t encoded;
            for (const auto& identity : identities) {
                if (identity.empty() || (identity.size() > 0xffff)) {
                    return binary_t();
                }
                uint16 length = t_narrow_cast(identity.size());
                encoded.push_back(static_cast<byte_t>(length >> 8));
                encoded.push_back(static_cast<byte_t>(length));
                encoded.insert(encoded.end(), identity.begin(), identity.end());
            }
            return encoded;
        };
        auto decode_psk_identities = [](const binary_t& encoded, std::vector<binary_t>& identities) -> bool {
            size_t pos = 0;
            while (pos < encoded.size()) {
                if (encoded.size() - pos < 2) {
                    return false;
                }
                uint16 length = (static_cast<uint16>(encoded[pos]) << 8) | encoded[pos + 1];
                pos += 2;
                if ((0 == length) || (length > encoded.size() - pos)) {
                    return false;
                }
                identities.emplace_back(encoded.begin() + pos, encoded.begin() + pos + length);
                pos += length;
            }
            return true;
        };

        binary_t current_psk_identity_snapshot = encode_psk_identities(current_psk_identities);
        if ((false == current_psk_identities.empty()) && current_psk_identity_snapshot.empty()) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
            session->reset_session_status();
            ret = errorcode_t::handshake_failure;
            __leave2_trace(ret);
        }
        if (after_hrr) {
            std::vector<binary_t> original_psk_identities;
            const binary_t& original_snapshot = psk_secrets.get(tls_secret_t::client_hello_psk_identities);
            bool valid_identity_snapshot = decode_psk_identities(original_snapshot, original_psk_identities);
            bool valid_identity_order = valid_identity_snapshot;
            size_t original_index = 0;
            // RFC 8446 4.1.4 says clients SHOULD NOT offer PSKs whose hash
            // differs from the HRR-selected cipher suite. The server cannot
            // infer the hash of every identity (for example, an unknown ticket),
            // so validate that ClientHello2 is an ordered subset of ClientHello1
            // without requiring server-side cache metadata to justify omissions.
            for (const auto& identity : current_psk_identities) {
                while (valid_identity_order && (original_index < original_psk_identities.size()) && (original_psk_identities[original_index] != identity)) {
                    ++original_index;
                }
                if (original_index >= original_psk_identities.size()) {
                    valid_identity_order = false;
                    break;
                }
                ++original_index;
            }
            if ((false == valid_identity_order)) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }
        } else {
            psk_secrets.assign(tls_secret_t::client_hello_psk_identities, std::move(current_psk_identity_snapshot));
        }

        // RFC 8446 4.1.4 recommends that ClientHello2 omit PSKs whose hash
        // differs from the HRR-selected suite. Retained identities must remain
        // an ordered subset of ClientHello1; the server may not know the hash
        // of every omitted identity. psk_key_exchange_modes is not an exception:
        // preserve its exact extension encoding across the retry.
        auto ext_psk_modes = get_extensions().get(tls_extension_type_t::psk_key_exchange_modes);
        binary_t current_psk_modes_wire;
        if (nullptr != ext_psk_modes) {
            ret = ext_psk_modes->write(dir, current_psk_modes_wire);
            if (errorcode_t::success != ret) {
                __leave2_trace(ret);
            }
        }
        if (after_hrr) {
            if (current_psk_modes_wire != psk_secrets.get(tls_secret_t::client_hello_psk_modes)) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }
        } else {
            psk_secrets.assign(tls_secret_t::client_hello_psk_modes, std::move(current_psk_modes_wire));
        }

        uint16 psk_identity_count = t_narrow_cast(current_psk_identities.size());
        session->get_keyvalue().set(session_client_psk_identity_count, psk_identity_count);

        // Preserve the PSK exchange modes and binder hash from this exact
        // ClientHello. ClientHello2 replaces these values after HRR.
        uint8 psk_modes = 0;
        if (nullptr != ext_psk_modes) {
            psk_modes = static_cast<tls_extension_psk_key_exchange_modes*>(ext_psk_modes)->get_modes();
        }
        session->get_keyvalue().set(session_client_psk_modes_present, (nullptr != ext_psk_modes) ? 1 : 0);
        session->get_keyvalue().set(session_client_psk_modes, psk_modes);

        // RFC 9973 type 33 is an offer-state marker, not proof that the
        // profile was negotiated. ClientHello2 must preserve the ClientHello1
        // offer exactly across HRR; the final ServerHello acknowledgement is
        // validated separately.
        uint16 cert_with_extern_psk_offered = (nullptr != get_extensions().get(tls_extension_type_t::cert_with_extern_psk)) ? 1 : 0;
        auto& client_hello_state = session->get_keyvalue();
        if (after_hrr) {
            if (cert_with_extern_psk_offered != client_hello_state.get(session_client_cert_with_extern_psk_offered)) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }
        } else {
            client_hello_state.set(session_client_cert_with_extern_psk_offered, cert_with_extern_psk_offered);
            client_hello_state.set(session_client_cert_with_extern_psk_negotiated, 0);
        }

        uint16 psk_hash = 0;
        if ((0 != psk_identity_count) && (nullptr != ext_psk_offer)) {
            // Retain the first offered PSK hash as a compatibility fallback
            // for legacy offer state without a full per-identity snapshot. Use
            // recorded suite metadata because the binder writer restores the
            // caller's configured cipher suite after per-identity hashing.
            auto client_psk = static_cast<tls_extension_client_psk*>(ext_psk_offer);
            const auto& binder_cipher_suites = client_psk->get_binder_cipher_suites();
            uint16 psk_cipher_suite = 0;
            if (false == binder_cipher_suites.empty()) {
                psk_cipher_suite = binder_cipher_suites.front();
            } else if (tls_io_operation_t::read == opdir) {
                // A received ClientHello has no locally generated binder-suite
                // snapshot. Its PSK parser records the recognized identity's
                // suite separately from the connection's negotiated suite.
                psk_cipher_suite = t_narrow_cast(session->get_keyvalue().get(session_server_psk_cipher_suite));
            }
            if (0 == psk_cipher_suite) {
                psk_cipher_suite = protection.get_cipher_suite();
            }
            const tls_cipher_suite_t* psk_suite = tlsadvisor->hintof_cipher_suite(psk_cipher_suite);
            if (psk_suite && (tls1_3 == psk_suite->spec)) {
                psk_hash = static_cast<uint16>(psk_suite->mac);
            }
        }
        session->get_keyvalue().set(session_client_psk_hash, psk_hash);

        auto& protection_context = protection.get_protection_context();
        if ((from_client == dir) && (session_type_t::tls == session->get_type())) {
            // On receive, the parsed extension collection is the wire offer.
            // On write, inspect the completed handshake bytes so extensions
            // suppressed by tls_extensions::write are not recorded as offers.
            protection_context.begin_client_hello_extension_offer();
            if (tls_io_operation_t::read == opdir) {
                ret = get_extensions().for_each([&](tls_extension* extension) -> return_t {
                    if (extension) {
                        protection_context.add_client_hello_extension_type(static_cast<uint16>(extension->get_type()));
                    }
                    return errorcode_t::success;
                });
            } else {
                std::set<uint16> extension_types;
                ret = collect_tls_client_hello_extension_types(stream, size, offsetof_body(), get_body_size(), extension_types);
                if (errorcode_t::success == ret) {
                    for (const auto type : extension_types) {
                        protection_context.add_client_hello_extension_type(type);
                    }
                }
            }
            if (errorcode_t::success != ret) {
                __leave2_trace(ret);
            }
            // Retain ALPN values only when the extension was present in the
            // parsed or actually serialized ClientHello offer.
            auto alpn_extension = static_cast<tls_extension_alpn*>(get_extensions().get(tls_extension_type_t::application_layer_protocol_negotiation));
            if (protection_context.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::application_layer_protocol_negotiation)) &&
                (nullptr != alpn_extension)) {
                protection_context.set_client_hello_alpn_protocols(alpn_extension->get_protocols());
            } else {
                protection_context.set_client_hello_alpn_protocols(binary_t());
            }
        }

        // Replace the prior handshake's offer with the exact cipher_suites
        // vector from this ClientHello (including ClientHello2/renegotiation).
        protection_context.clear_cipher_suites();
        session->get_keyvalue().set(session_client_cipher_suites_offer_observed, 1);
        {
            bool secure_renegotiation_offered = (nullptr != get_extensions().get(tls_extension_type_t::renegotiation_info));
            bool renegotiation_scsv_offered = false;
            for (const auto& cs : _cipher_suites) {
                if (constexpr_tls_empty_renegotiation_info_scsv == cs) {
                    secure_renegotiation_offered = true;
                    renegotiation_scsv_offered = (tls_flow_t::renegotiation == protection.get_flow());
                    continue;
                }
                protection_context.add_cipher_suite(cs);
            }
            if (renegotiation_scsv_offered) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }
            if (tls_io_operation_t::read == opdir) {
                session->get_keyvalue().set(session_tls12_secure_renegotiation_offered, secure_renegotiation_offered ? 1 : 0);
            }
            // RFC 5746 allows the ServerHello renegotiation_info response
            // when the ClientHello used SCSV instead of the extension.
            if ((0 != session->get_keyvalue().get(session_tls12_secure_renegotiation_offered)) && (tls_flow_t::renegotiation != protection.get_flow())) {
                protection_context.add_client_hello_extension_type(static_cast<uint16>(tls_extension_type_t::renegotiation_info));
            }

            auto ext_ver = get_extensions().get(tls_extension_type_t::supported_versions);
            // Keep extension presence distinct from the offered version list: a modern client may offer TLS 1.2 only.
            session->get_keyvalue().set(constexpr_session_client_supported_versions_key, (nullptr != ext_ver) ? 1 : 0);
            if (nullptr == ext_ver) {
                // RFC 8446 4.2.1 / Appendix D.2: without supported_versions,
                // negotiate no higher than min(ClientHello.legacy_version, TLS 1.2).
                // A locally written legacy ClientHello uses the transport's legacy version;
                // a received ClientHello must retain the actual peer field.
                protection_context.clear_supported_versions();
                tls_version_t legacy_offer = (tls_io_operation_t::read == opdir) ? _version : protection.get_lagacy_version();
                if ((session_type_t::tls == session->get_type()) && (static_cast<uint16>(legacy_offer) > static_cast<uint16>(tls1_2))) {
                    legacy_offer = tls1_2;
                }
                protection_context.add_supported_version(legacy_offer);
            }
        }

        {
            // encrypt_then_mac
            auto ext_etm = get_extensions().get(tls_extension_type_t::encrypt_then_mac);
            session->get_keyvalue().set(session_encrypt_then_mac, (ext_etm) ? 1 : 0);

            // enxtended master secret
            auto ext_ems = get_extensions().get(tls_extension_type_t::extended_master_secret);
            session->get_keyvalue().set(session_extended_master_secret, (ext_ems) ? 1 : 0);
        }

        ret = session->update_session_status(session_status_client_hello);
        if (errorcode_t::success != ret) {
            __leave2_trace(ret);
        }

        if ((errorcode_t::success == ret) && (tls_flow_t::zero_rtt == protection.get_flow()) &&
            (0 != session->get_session_info(from_server).get_keyvalue().get(session_early_data_limit)) &&
            (nullptr != get_extensions().get(tls_extension_type_t::early_data))) {
            // Early data uses the client early traffic secret immediately after ClientHello.
            // Activate only the client direction; ServerHello later activates both handshake directions.
            session->schedule(this);
        }

        if ((tls_io_operation_t::read == opdir) && (from_client == dir) && (tls_flow_t::hello_retry_request == protection.get_flow())) {
            // RFC 8446 4.1.4: when HRR requested a new key share, ClientHello2
            // MUST contain the key_share extension. The entry's group and
            // cardinality are validated while parsing that extension.
            uint16 retry_group = t_narrow_cast(session->get_session_info(from_server).get_keyvalue().get(session_key_share_group));
            if ((t_underlying(tls_group_t::unknown) != retry_group) && (nullptr == get_extensions().get(tls_extension_type_t::key_share))) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }
        }

        if (tls_io_operation_t::read == opdir) {
            // RFC 8446 4.2.11
            // The "pre_shared_key" extension MUST be the last extension in the
            // ClientHello (this facilitates implementation as described below).
            // Servers MUST check that it is the last extension and otherwise fail
            // the handshake with an "illegal_parameter" alert.
            size_t size = 0;
            std::vector<size_t> indexes;
            auto test = get_extensions().find(tls_extension_type_t::pre_shared_key, indexes, size);
            if (test) {
                if (1 + indexes.back() != size) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                    session->reset_session_status();
                    ret = errorcode_t::handshake_failure;
                    __leave2_trace(ret);
                }
            }
        }

        if (errorcode_t::success == ret) {
            // RFC 9846 4.2.4: ClientHello2 retains the ClientHello1 offer except
            // for the explicitly permitted changes. Do not let CH2 add or remove
            // post_handshake_auth and thereby rewrite the original PHA offer.
            uint16 post_handshake_auth_offer = (nullptr != ext_post_handshake_auth) ? 1 : 0;
            if (tls_flow_t::hello_retry_request == protection.get_flow()) {
                if (post_handshake_auth_offer != session->get_keyvalue().get(session_client_post_handshake_auth)) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                    session->reset_session_status();
                    ret = errorcode_t::handshake_failure;
                    __leave2_trace(ret);
                }
            } else {
                // Record the extension actually sent in the initial ClientHello
                // only after the complete message passes its applicable checks.
                session->get_keyvalue().set(session_client_post_handshake_auth, post_handshake_auth_offer);
            }
        }
    }
    __finally2 {
        if (from_client == dir) {
            // Binder generation runs during ClientHello postprocessing for both
            // reads and writes. A failed local ClientHello write must retire
            // provisional PSK/binder state just like a rejected peer ClientHello.
            // warn_retry is the expected non-fatal result when the server's
            // ClientHello status hook emits HelloRetryRequest; preserve that flow.
            if ((errorcode_t::success != ret) && (errorcode_t::warn_retry != ret)) {
                rollback_client_hello_early_data(get_session(), original_flow);
            }

            if (tls_io_operation_t::read == opdir) {
                // Retire expired server tickets only after the ClientHello's HRR
                // identity-order validation has had access to their hash metadata.
                auto ext_psk = static_cast<tls_extension_client_psk*>(get_extensions().get(tls_extension_type_t::pre_shared_key));
                if (nullptr != ext_psk) {
                    ext_psk->retire_expired_tickets();
                }
            }
        }
    }
    return ret;
}

void tls_handshake_client_hello::run_scheduled(tls_direction_t dir) {
    (void)dir;
    auto session = get_session();
    auto& protection = session->get_tls_protection();
    if ((session_type_t::tls == session->get_type()) && (protection.is_kindof_tls1_3() || protection.is_kindof_tls1_3_early_data(session)) &&
        (tls_flow_t::zero_rtt == protection.get_flow()) && (nullptr != get_extensions().get(tls_extension_type_t::early_data))) {
        session->get_session_info(from_client).begin_protection();
        session->reset_recordno(from_client);
    }
}

return_t tls_handshake_client_hello::do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    bool malformed_extension_vector = false;
    auto session = get_session();
    __try2 {
        if (nullptr == stream) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        /* RFC 8446 4.1.2.  Client Hello
         *  uint16 ProtocolVersion;
         *  opaque Random[32];
         *
         *  uint8 CipherSuite[2];    // Cryptographic suite selector
         *
         *  struct {
         *      ProtocolVersion legacy_version = 0x0303;    // TLS v1.2
         *      Random random;
         *      opaque legacy_session_id<0..32>;
         *      CipherSuite cipher_suite_len<2..2^16-2>;
         *      opaque legacy_compression_methods<1..2^8-1>;
         *      Extension extensions<8..2^16-1>;
         *  } ClientHello;
         */

        tls_advisor* tlsadvisor = tls_advisor::get_instance();
        auto& protection = session->get_tls_protection();
        auto& secrets = protection.get_secrets();

        const size_t message_end = offsetof_body() + get_body_size();
        if ((message_end > size) || (pos > message_end)) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
            session->reset_session_status();
            ret = errorcode_t::bad_format;
            __leave2_trace(ret);
        }
        if (_reject_renegotiation) {
            // The peer's renegotiation request is declined. Consume the
            // bounded handshake message without parsing extensions or
            // replacing any state belonging to the established connection.
            pos = message_end;
            __leave2;
        }

        auto legacy_version = protection.get_lagacy_version();
        uint16 version = 0;
        binary_t random;
        binary_t session_id;
        binary_t cipher_suites;
        binary_t compression_methods;
        // uint8 session_id_len = 0;
        uint16 cipher_suite_len = 0;
        uint8 compression_method_len = 0;
        binary_t cookie;
        uint16 extension_len = 0;

        {
            payload pl;
            pl << new payload_member(uint16(0), true, constexpr_version)                    // TLS 1.2
               << new payload_member(binary_t(), constexpr_random)                          // 32 bytes
               << new payload_member(uint8(0), constexpr_session_id_len)                    //
               << new payload_member(binary_t(), constexpr_session_id)                      //
               << new payload_member(uint8(0), constexpr_cookie_len, constexpr_group_dtls)  // dtls
               << new payload_member(binary_t(), constexpr_cookie, constexpr_group_dtls)    // dtls
               << new payload_member(uint16(0), true, constexpr_cipher_suite_len)           //
               << new payload_member(binary_t(), constexpr_cipher_suite)                    //
               << new payload_member(uint8(0), constexpr_compression_method_len)            //
               << new payload_member(binary_t(), constexpr_compression_method);             //

            pl.set_group(constexpr_group_dtls, tlsadvisor->is_kindof_dtls(legacy_version));

            pl.reserve(constexpr_random, 32);
            pl.set_reference_value(constexpr_session_id, constexpr_session_id_len);
            pl.set_reference_value(constexpr_cipher_suite, constexpr_cipher_suite_len);
            pl.set_reference_value(constexpr_compression_method, constexpr_compression_method_len);
            pl.set_reference_value(constexpr_cookie, constexpr_cookie_len);  // dtls
            ret = pl.read(stream, message_end, pos);
            if (errorcode_t::success != ret) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                session->reset_session_status();
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }

            // RFC 8446 4.1.1.  Cryptographic Negotiation
            // -  A list of cipher suites
            // -  A "supported_groups" (Section 4.2.7) extension
            // -  A "signature_algorithms" (Section 4.2.3) extension
            // -  A "pre_shared_key" (Section 4.2.11) extension

            version = pl.t_value_of<uint16>(constexpr_version);
            _version = static_cast<tls_version_t>(version);
            pl.get_binary(constexpr_random, random);
            // session_id_len = pl.t_value_of<uint8>(constexpr_session_id_len);
            pl.get_binary(constexpr_session_id, session_id);
            if (session_id.size() > 32) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                session->reset_session_status();
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }
            pl.get_binary(constexpr_cookie, cookie);
            cipher_suite_len = pl.t_value_of<uint16>(constexpr_cipher_suite_len);
            pl.get_binary(constexpr_cipher_suite, cipher_suites);
            if ((cipher_suite_len < sizeof(uint16)) || (cipher_suite_len > 0xfffe) || (0 != (cipher_suite_len % sizeof(uint16))) ||
                (cipher_suite_len != cipher_suites.size())) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                session->reset_session_status();
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }
            compression_method_len = pl.t_value_of<uint8>(constexpr_compression_method_len);
            pl.get_binary(constexpr_compression_method, compression_methods);
        }

        // RFC 5246 7.4.1.2: the compression_methods vector is non-empty and
        // every implementation must support CompressionMethod.null(0).
        if ((0 == compression_method_len) || (compression_method_len != compression_methods.size())) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
            session->reset_session_status();
            ret = errorcode_t::bad_format;
            __leave2_trace(ret);
        }
        if (compression_methods.end() == std::find(compression_methods.begin(), compression_methods.end(), 0)) {
            // This implementation supports only null compression. Without it
            // there is no common compression method to select for ServerHello.
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
            session->reset_session_status();
            ret = errorcode_t::handshake_failure;
            __leave2_trace(ret);
        }

        // RFC 5246 7.4.1.2: the extensions field is optional. Its presence
        // is determined by whether bytes remain after compression_methods.
        // If present, its uint16 length may be zero.
        if (pos < message_end) {
            if (message_end - pos < sizeof(uint16)) {
                ret = errorcode_t::bad_format;
                malformed_extension_vector = true;
                __leave2_trace(ret);
            }
            extension_len = t_binary_to_integer<uint16>(stream + pos, sizeof(uint16));
            pos += sizeof(uint16);
            if (extension_len != message_end - pos) {
                ret = errorcode_t::bad_format;
                malformed_extension_vector = true;
                __leave2_trace(ret);
            }
        }

        {
            for (size_t i = 0; i < cipher_suite_len / sizeof(uint16); i++) {
                auto cs = t_binary_to_integer<uint16>(&cipher_suites[i << 1], sizeof(uint16));
                _cipher_suites.push_back(cs);
            }
            for (auto i = 0; i < compression_method_len; i++) {
                auto compr = t_binary_to_integer<uint8>(&compression_methods[i], sizeof(uint8));
                _compression_methods.push_back(compr);
            }
        }

        {
            _random = random;
            _session_id = session_id;
            _cookie = cookie;
            set_extension_len(extension_len);
        }

        {
            // server_key_update
            secrets.assign(tls_secret_t::client_hello_random, std::move(random));
            secrets.assign(tls_secret_t::session_id, std::move(session_id));  // avoid routines:tls_process_server_hello:invalid session id
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
                uint16 i = 0;
                t_enum_type<tls_version_t> etversion(version);

                dbs.autoindent(1);
                dbs.println(" > %s 0x%04x (%s)", constexpr_version, etversion, tlsadvisor->nameof_tls_version(etversion).c_str());
                dbs.println(" > %s", constexpr_random);
                if (random.size()) {
                    dbs.println("   %s", base16_encode(random).c_str());
                }
                dbs.println(" > %s %02x(%zi)", constexpr_session_id, session_id.size(), session_id.size());
                if (session_id.size()) {
                    dbs.println("   %s", base16_encode(session_id).c_str());
                }
                dbs.println(" > %s %s", constexpr_cookie, base16_encode(cookie).c_str());
                dbs.println(" > %s %04x(%i ent.)", constexpr_cipher_suite_len, cipher_suite_len, cipher_suite_len >> 1);
                i = 0;
                for (const auto& cs : _cipher_suites) {
                    dbs.println("   [%i] 0x%04x %s", i++, cs, tlsadvisor->nameof_tls_cipher_suite(cs).c_str());
                }
                dbs.println(" > %s %i", constexpr_compression_method_len, compression_method_len);
                i = 0;
                for (const auto& compr : _compression_methods) {
                    dbs.println("   [%i] 0x%02x %s", i++, compr, tlsadvisor->nameof_compression_method(compr).c_str());
                }
                dbs.println(" > %s 0x%04x(%i)", constexpr_extension_len, extension_len, extension_len);
                dbs.autoindent(0);
            });
        }
#endif

        // The optional field may be absent, or present with a zero-length
        // vector. In either case there is no extension block to parse.
        if (0 != extension_len) {
            ret = get_extensions().read(this, dir, stream, message_end, pos);
            if (errorcode_t::no_more == ret) {
                // The complete ClientHello has already been assembled and its
                // extension vector is bounded by message_end. A truncated
                // extension header/body here is malformed wire input, not
                // transport fragmentation.
                ret = errorcode_t::bad_format;
                malformed_extension_vector = true;
                __leave2_trace(ret);
            }
            if (errorcode_t::success != ret) {
                __leave2;
            }
        }

        // TLS 1.3 ClientHello2 (after HRR) and an active 0-RTT offer still
        // require their extension block; do not relax those continuation paths.
        if ((0 == extension_len) && ((tls_flow_t::hello_retry_request == protection.get_flow()) || (tls_flow_t::zero_rtt == protection.get_flow()))) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::missing_extension);
            session->reset_session_status();
            ret = errorcode_t::handshake_failure;
            __leave2_trace(ret);
        }

        if ((session_type_t::tls == session->get_type()) && (from_client == dir) && (tls_flow_t::hello_retry_request == protection.get_flow())) {
            const binary_t& expected_cookie = secrets.get(tls_secret_t::tls13_hrr_cookie);
            if ((false == expected_cookie.empty()) && (nullptr == get_extensions().get(tls_extension_type_t::cookie))) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::missing_extension);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }
        }

        if (tls_flow_t::renegotiation == protection.get_flow()) {
            // RFC 5746: TLS_EMPTY_RENEGOTIATION_INFO_SCSV is only valid in an
            // initial ClientHello. During renegotiation it is a fatal
            // handshake_failure, even when renegotiation_info is also absent.
            const bool scsv_present = std::find(_cipher_suites.begin(), _cipher_suites.end(), constexpr_tls_empty_renegotiation_info_scsv) != _cipher_suites.end();
            if (scsv_present) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }

            // Every renegotiation ClientHello must carry the RFC 5746 binding.
            auto ext_renegotiationinfo = get_extensions().get(tls_extension_type_t::renegotiation_info);
            if (nullptr == ext_renegotiationinfo) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::missing_extension);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }
        }
    }
    __finally2 {
        if (malformed_extension_vector) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
            session->reset_session_status();
        }
    }
    return ret;
}

return_t tls_handshake_client_hello::do_write_body(tls_direction_t dir, binary_t& bin) {
    return_t ret = errorcode_t::success;
    tls_flow_t original_flow = tls_flow_t::one_rtt;
    __try2 {
        tls_advisor* tlsadvisor = tls_advisor::get_instance();
        auto session = get_session();
        auto& protection = session->get_tls_protection();
        original_flow = protection.get_flow();
        auto& secrets = protection.get_secrets();

        // RFC 5246 / RFC 8446: legacy_session_id is limited to 32 bytes.
        if (_session_id.size() > 32) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        // RFC 5077: offer one cached TLS 1.2 ticket only when this
        // ClientHello is constrained to TLS 1.2. TLS 1.3 resumption uses PSK.
        bool tls12_only_offer = true;
        auto supported_versions_offer = static_cast<tls_extension_client_supported_versions*>(get_extensions().get(tls_extension_type_t::supported_versions));
        if (supported_versions_offer) {
            for (const auto version : supported_versions_offer->get_versions()) {
                if (tls1_3 == version) {
                    tls12_only_offer = false;
                    break;
                }
            }
        }
        if ((false == protection.is_kindof_tls1_3()) && tls12_only_offer && (tls_flow_t::one_rtt == protection.get_flow())) {
            auto supported_versions = static_cast<tls_extension_client_supported_versions*>(get_extensions().get(tls_extension_type_t::supported_versions));
            bool offers_tls13 = false;
            if (supported_versions) {
                for (const auto version : supported_versions->get_versions()) {
                    offers_tls13 = offers_tls13 || (tls1_3 == version);
                }
            }
            if (false == offers_tls13) {
                auto ticket_extension = static_cast<tls_extension_session_ticket*>(get_extensions().get(tls_extension_type_t::session_ticket));
                binary_t requested_identity = ticket_extension ? ticket_extension->get_ticket() : binary_t();
                auto alpn_extension = static_cast<tls_extension_alpn*>(get_extensions().get(tls_extension_type_t::application_layer_protocol_negotiation));
                binary_t offered_alpn = alpn_extension ? alpn_extension->get_protocols() : binary_t();
                bool offered_ems = (nullptr != get_extensions().get(tls_extension_type_t::extended_master_secret));
                bool offered_etm = (nullptr != get_extensions().get(tls_extension_type_t::encrypt_then_mac));
                uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());

                auto ticket_alpn_is_offered = [](const binary_t& offered, const binary_t& selected) -> bool {
                    if (selected.empty()) {
                        return offered.empty();
                    }
                    if ((selected.size() < 2) || (static_cast<size_t>(selected[0]) + 1 != selected.size())) {
                        return false;
                    }
                    size_t pos = 0;
                    while (pos < offered.size()) {
                        uint8 protocol_size = offered[pos++];
                        if ((0 == protocol_size) || (protocol_size > offered.size() - pos)) {
                            return false;
                        }
                        if ((selected.size() == static_cast<size_t>(protocol_size) + 1) && std::equal(selected.begin() + 1, selected.end(), offered.begin() + pos)) {
                            return true;
                        }
                        pos += protocol_size;
                    }
                    return false;
                };

                std::vector<tls12_resumption_ticket> cached_tickets = session->get_tls1_2_resumption_tickets();
                const tls12_resumption_ticket* selected_ticket = nullptr;
                for (const auto& ticket : cached_tickets) {
                    if ((false == requested_identity.empty()) && (ticket.identity != requested_identity)) {
                        continue;
                    }
                    if ((ticket.identity.empty()) || (ticket.identity.size() > 0xffff) || (ticket.master_secret.size() != 48) ||
                        (static_cast<uint16>(tls1_2) != ticket.version) || (0 == ticket.lifetime) || (0 == ticket.timestamp) || (ticket.timestamp > now_ms) ||
                        (now_ms - ticket.timestamp > static_cast<uint64>(ticket.lifetime) * 1000) || (ticket.server_name != session->get_client_server_name()) ||
                        (false == ticket.extended_master_secret) || (ticket.extended_master_secret != offered_ems) ||
                        (tlsadvisor->is_kindof_cbc(ticket.cipher_suite) && (ticket.encrypt_then_mac != offered_etm)) ||
                        (false == ticket_alpn_is_offered(offered_alpn, ticket.alpn))) {
                        continue;
                    }

                    const tls_cipher_suite_t* ticket_suite = tlsadvisor->hintof_cipher_suite(ticket.cipher_suite);
                    if ((nullptr == ticket_suite) || (tls1_2 != ticket_suite->spec) ||
                        (std::find(_cipher_suites.begin(), _cipher_suites.end(), ticket.cipher_suite) == _cipher_suites.end())) {
                        continue;
                    }
                    selected_ticket = &ticket;
                    break;
                }

                if (selected_ticket) {
                    if (nullptr == ticket_extension) {
                        get_extensions().add(tls_extension_type_t::session_ticket, dir, this, nullptr);
                        ticket_extension = static_cast<tls_extension_session_ticket*>(get_extensions().get(tls_extension_type_t::session_ticket));
                    }
                    if (ticket_extension) {
                        ticket_extension->set_ticket(selected_ticket->identity);
                        secrets.assign(tls_secret_t::master, selected_ticket->master_secret);
                        secrets.assign(tls_secret_t::tls1_2_resumption_alpn, selected_ticket->alpn);
                        session->get_keyvalue().set(session_tls1_2_ticket_candidate, 1);
                        session->get_keyvalue().set(session_tls1_2_ticket_cipher_suite, selected_ticket->cipher_suite);
                        session->get_keyvalue().set(session_tls1_2_ticket_identity_present, 1);
                        session->get_keyvalue().set(session_tls1_2_ticket_ems, selected_ticket->extended_master_secret ? 1 : 0);
                        session->get_keyvalue().set(session_tls1_2_ticket_etm, selected_ticket->encrypt_then_mac ? 1 : 0);

                        // RFC 5077 §3.4 lets the client identify successful
                        // ticket resumption by the echoed non-empty Session ID.
                        if (_session_id.empty()) {
                            openssl_prng prng;
                            prng.random(_session_id, 32);
                        }
                        secrets.assign(tls_secret_t::session_id, _session_id);
                    }
                } else {
                    session->get_keyvalue().set(session_tls1_2_ticket_candidate, 0);
                    session->get_keyvalue().set(session_tls1_2_ticket_cipher_suite, 0);
                    session->get_keyvalue().set(session_tls1_2_ticket_identity_present, requested_identity.empty() ? 0 : 1);

                    // A first-time client (or one whose cached ticket expired)
                    // requests a ticket by sending an empty SessionTicket
                    // extension when its application enabled ticket storage.
                    if ((nullptr == ticket_extension) && (0 != session->get_keyvalue().get(session_client_session_ticket_offer_enabled))) {
                        get_extensions().add(tls_extension_type_t::session_ticket, dir, this, nullptr);
                    }
                }
            }
        } else if ((false == protection.is_kindof_tls1_3()) && (false == tls12_only_offer) && (tls_flow_t::one_rtt == protection.get_flow())) {
            // A TLS 1.2 ticket identity must not be offered in a mixed-version
            // ClientHello. Clear a preconfigured identity as well as avoiding
            // selection from the TLS 1.2 cache.
            auto ticket_extension = static_cast<tls_extension_session_ticket*>(get_extensions().get(tls_extension_type_t::session_ticket));
            if (ticket_extension) {
                ticket_extension->set_ticket(binary_t());
            } else if (0 != session->get_keyvalue().get(session_client_session_ticket_offer_enabled)) {
                // An empty extension still requests a fresh ticket if TLS 1.2
                // is ultimately negotiated.
                get_extensions().add(tls_extension_type_t::session_ticket, dir, this, nullptr);
            }
        }

        if ((from_client == dir) && (session_type_t::tls == session->get_type()) && (tls_flow_t::hello_retry_request == protection.get_flow())) {
            const binary_t& expected_cookie = secrets.get(tls_secret_t::tls13_hrr_cookie);
            auto cookie_extension = static_cast<tls_extension_cookie*>(get_extensions().get(tls_extension_type_t::cookie));
            if (false == expected_cookie.empty()) {
                if (nullptr == cookie_extension) {
                    get_extensions().add(tls_extension_type_t::cookie, dir, this, [&](tls_extension* extension) -> return_t {
                        static_cast<tls_extension_cookie*>(extension)->set_cookie(expected_cookie);
                        return errorcode_t::success;
                    });
                    ret = get_extensions().get_returncode();
                    if (errorcode_t::success != ret) {
                        __leave2_trace(ret);
                    }
                    cookie_extension = static_cast<tls_extension_cookie*>(get_extensions().get(tls_extension_type_t::cookie));
                }
                if ((nullptr == cookie_extension) || (cookie_extension->get_cookie() != expected_cookie)) {
                    ret = errorcode_t::invalid_parameter;
                    __leave2_trace(ret);
                }
            } else if (nullptr != cookie_extension) {
                // An HRR without Cookie does not authorize ClientHello2 to add one.
                ret = errorcode_t::invalid_parameter;
                __leave2_trace(ret);
            }
        }

        auto ext_psk_offer = get_extensions().get(tls_extension_type_t::pre_shared_key);
        // tls_extensions::write omits PSK and early_data when preprocessing
        // has selected a full handshake (one_rtt). Validate the PSK offer
        // only when it will actually be serialized; an expired ticket may
        // leave its configured extension object attached to this ClientHello.
        if ((nullptr != ext_psk_offer) && (tls_flow_t::one_rtt != protection.get_flow())) {
            auto ext_psk_modes = get_extensions().get(tls_extension_type_t::psk_key_exchange_modes);
            tls_extension* last_non_cookie_extension = nullptr;
            for (size_t i = 0; i < get_extensions().size(); ++i) {
                auto extension = get_extensions().getat(i);
                if (extension && (tls_extension_type_t::cookie != extension->get_type())) {
                    last_non_cookie_extension = extension;
                }
            }
            if ((nullptr == ext_psk_modes) || (0 == static_cast<tls_extension_psk_key_exchange_modes*>(ext_psk_modes)->get_modes()) ||
                (ext_psk_offer != last_non_cookie_extension)) {
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }
        }

        if ((from_client == dir) && protection.is_kindof_tls1_2() && (tls_flow_t::renegotiation == protection.get_flow()) &&
            (nullptr == get_extensions().get(tls_extension_type_t::renegotiation_info))) {
            get_extensions().add(tls_extension_type_t::renegotiation_info, dir, this, nullptr);
        }

        binary_t extensions;
        ret = get_extensions().write(dir, extensions);
        if (errorcode_t::success != ret) {
            __leave2_trace(ret);
        }

        auto legacy_version = protection.get_lagacy_version();
        const bool tls12_version_offered = [&]() -> bool {
            if (nullptr == supported_versions_offer) {
                // Without supported_versions, the legacy ClientHello version
                // identifies the TLS 1.2 / DTLS 1.2 offer.
                return true;
            }
            for (const auto version : supported_versions_offer->get_versions()) {
                if (tlsadvisor->is_kindof_tls1_2(version)) {
                    return true;
                }
            }
            return false;
        }();
        const bool tls12_transport = (session_type_t::tls == session->get_type()) || (session_type_t::dtls == session->get_type());
        bool deprecated_rsa_suite_offered = false;
        bool discouraged_static_ecdh_suite_offered = false;
        if (tls12_transport && tls12_version_offered) {
            for (const auto& cs : _cipher_suites) {
                if (tlsadvisor->is_rfc10015_rsa_cipher_suite(cs)) {
                    deprecated_rsa_suite_offered = true;
                    break;
                }
                if (tlsadvisor->is_rfc10015_static_ecdh_cipher_suite(cs)) {
                    discouraged_static_ecdh_suite_offered = true;
                    break;
                }
            }
        }
        if (deprecated_rsa_suite_offered || discouraged_static_ecdh_suite_offered) {
            ret = errorcode_t::bad_request;
            __leave2_trace(ret);
        }

        binary_t cipher_suites;
        bool tls12_suite_offered = false;
        bool scsv_offered = false;
        for (const auto& cs : _cipher_suites) {
            binary_append(cipher_suites, cs, hton16);
            if (constexpr_tls_empty_renegotiation_info_scsv == cs) {
                scsv_offered = true;
            }
            const tls_cipher_suite_t* suite_hint = tlsadvisor->hintof_cipher_suite(cs);
            if ((nullptr != suite_hint) && (tls1_2 == suite_hint->spec)) {
                tls12_suite_offered = true;
            }
        }
        bool renegotiation_extension_offered = (nullptr != get_extensions().get(tls_extension_type_t::renegotiation_info));
        bool renegotiation_flow = (tls_flow_t::renegotiation == protection.get_flow());
        if (renegotiation_flow && scsv_offered) {
            ret = errorcode_t::bad_request;
            __leave2_trace(ret);
        }
        if ((false == renegotiation_flow) && (false == renegotiation_extension_offered) && tls12_suite_offered && (false == scsv_offered)) {
            binary_append(cipher_suites, constexpr_tls_empty_renegotiation_info_scsv, hton16);
            scsv_offered = true;
        }
        if ((cipher_suites.size() < sizeof(uint16)) || (cipher_suites.size() > 0xfffe) || (0 != (cipher_suites.size() % sizeof(uint16)))) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        session->get_keyvalue().set(session_tls12_secure_renegotiation_offered, (scsv_offered || renegotiation_extension_offered || renegotiation_flow) ? 1 : 0);

        binary_t compression_methods;
        compression_methods.resize(1);

        auto session_status = session->get_session_status();
        if (session_status_hello_verify_request & session_status) {
            _random = secrets.get(tls_secret_t::client_hello_random);
        } else {
            openssl_prng prng;
            if (32 != _random.size()) {
                binary_t random;
                ret = prng.random(random, 32);
                if (errorcode_t::success != ret) {
                    __leave2_trace(ret);
                }
                _random = std::move(random);
            }
            // if (_session_id.empty()) {
            //     prng.random(_session_id, 32);
            // }
        }

        {
            payload pl;
            pl << new payload_member(uint16(legacy_version), true, constexpr_version)                      //
               << new payload_member(_random, constexpr_random)                                            //
               << new payload_member(uint8(_session_id.size()), constexpr_session_id_len)                  //
               << new payload_member(_session_id, constexpr_session_id)                                    //
               << new payload_member(uint8(_cookie.size()), constexpr_cookie_len, constexpr_group_dtls)    // dtls
               << new payload_member(_cookie, constexpr_cookie, constexpr_group_dtls)                      // dtls
               << new payload_member(uint16(cipher_suites.size()), true, constexpr_cipher_suite_len)       //
               << new payload_member(cipher_suites, constexpr_cipher_suite)                                //
               << new payload_member(uint8(compression_methods.size()), constexpr_compression_method_len)  //
               << new payload_member(compression_methods, constexpr_compression_method)                    //
               << new payload_member(uint16(extensions.size()), true, constexpr_extension_len);            //

            pl.set_group(constexpr_group_dtls, tlsadvisor->is_kindof_dtls(legacy_version));
            ret = pl.write(bin);
            if (errorcode_t::success != ret) {
                __leave2_trace(ret);
            }
        }

        {
            // finished
            secrets.assign(tls_secret_t::client_hello_random, _random);  // copy
        }

        binary_append(bin, extensions);
    }
    __finally2 {
        // tls_handshake::write() does not call do_postprocess() when body
        // serialization fails. Retire any prior HRR/PSK snapshot and Early
        // Secret here so a failed local ClientHello cannot be retried with
        // stale provisional state.
        if ((from_client == dir) && (errorcode_t::success != ret) && (errorcode_t::warn_retry != ret)) {
            rollback_client_hello_early_data(get_session(), original_flow);
        }
    }
    return ret;
}

void tls_handshake_client_hello::set_random(const binary_t& value) { _random = value; }

void tls_handshake_client_hello::set_session_id(const binary_t& value) { _session_id = value; }

void tls_handshake_client_hello::set_cookie(const binary_t& cookie) { _cookie = cookie; }

const binary_t& tls_handshake_client_hello::get_random() { return _random; }

const binary_t& tls_handshake_client_hello::get_session_id() { return _session_id; }

const binary_t& tls_handshake_client_hello::get_cookie() { return _cookie; }

const std::vector<uint16>& tls_handshake_client_hello::get_cipher_suites() { return _cipher_suites; }

const std::vector<uint8>& tls_handshake_client_hello::get_compression_methods() { return _compression_methods; }

return_t tls_handshake_client_hello::add_ciphersuites(const char* ciphersuites) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == ciphersuites) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        tls_advisor* tlsadvisor = tls_advisor::get_instance();
        auto lambda = [this, &tlsadvisor](const std::string& item) -> void {
            auto hint = tlsadvisor->hintof_cipher_suite(item);
            if (hint && (tls_flag_support & hint->flags)) {
                auto code = hint->code;
                _cipher_suites.push_back(code);
            }
        };

        split_context_t* context = nullptr;
        split_begin(&context, ciphersuites, ":");
        split_foreach(context, lambda);
        split_end(context);
    }
    __finally2 {}
    return ret;
}

return_t tls_handshake_client_hello::add_ciphersuite(uint16 ciphersuite) {
    return_t ret = errorcode_t::success;
    _cipher_suites.push_back(ciphersuite);
    return ret;
}

tls_handshake_client_hello& tls_handshake_client_hello::operator<<(const std::string& ciphersuites) {
    add_ciphersuites(ciphersuites.c_str());
    return *this;
}

}  // namespace net
}  // namespace hotplace
