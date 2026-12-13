/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_protection.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/nostd/binary.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/crypto/advisor/crypto_advisor.hpp>
#include <hotplace/sdk/crypto/basic/transcript_hash.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_protection.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

tls_protection::tls_protection()
    : _session(nullptr),
      _flow(tls_flow_t::one_rtt),
      _ciphersuite(0),
      _version(tls1_0),
      _transcript_hash(nullptr),
      _transcript_hash_algorithm(static_cast<hash_algorithm_t>(0)),
      _transcript_hash_algorithm_valid(false),
      _use_pre_master_secret(false) {}

tls_protection::~tls_protection() {
    if (_transcript_hash) {
        _transcript_hash->release();
    }
}

tls_flow_t tls_protection::get_flow() { return _flow.load(std::memory_order_acquire); }

void tls_protection::set_flow(tls_flow_t flow) { _flow.store(flow, std::memory_order_release); }

uint16 tls_protection::get_cipher_suite() { return _ciphersuite; }

bool tls_protection::is_kindof_tls1_3_early_data(tls_session* session) {
    if ((nullptr == session) || (session_type_t::tls != session->get_type()) || (tls_flow_t::zero_rtt != get_flow())) {
        return false;
    }

    const tls13_resumption_ticket ticket = session->get_early_data_ticket();
    if (ticket.identity.empty() || (ticket.version != static_cast<uint16>(tls1_3)) || (0 == ticket.cipher_suite) || (0 == ticket.max_early_data_size)) {
        return false;
    }

    const auto& early_state = session->get_session_info(from_server).get_keyvalue();
    return (0 != early_state.get(session_early_data_offered_initial)) || (0 != early_state.get(session_early_data_offered));
}

uint16 tls_protection::get_cipher_suite(tls_session* session, tls_direction_t dir) {
    if (is_kindof_tls1_3_early_data(session)) {
        return session->get_early_data_ticket().cipher_suite;
    }
    if (session && is_kindof_tls1_2() && ((session_type_t::tls == session->get_type()) || (session_type_t::dtls == session->get_type()))) {
        uint16 active = session->get_session_info(dir).get_active_cipher_suite();
        if (0 != active) {
            return active;
        }
    }
    return get_cipher_suite();
}

void tls_protection::set_cipher_suite(uint16 ciphersuite) {
    bool reset_transcript = (_ciphersuite != ciphersuite);
    if (_transcript_hash && _transcript_hash_algorithm_valid && (0 != ciphersuite)) {
        const tls_cipher_suite_t* hint = tls_advisor::get_instance()->hintof_cipher_suite(ciphersuite);
        if (hint && (_transcript_hash_algorithm != algof_mac(hint))) {
            reset_transcript = true;
        }
    }
    if (reset_transcript) {
        // The negotiated suite determines the handshake transcript hash.
        // A PSK's hash may have been used provisionally before ServerHello;
        // discard it when the selected suite uses a different hash, even if
        // the caller had already configured that same suite code locally.
        if (_transcript_hash) {
            _transcript_hash->release();
            _transcript_hash = nullptr;
        }
        _transcript_hash_algorithm_valid = false;
        _ciphersuite = ciphersuite;
    }
    get_protection_context().set_cipher_suite(ciphersuite);
}

tls_version_t tls_protection::get_lagacy_version() {
    auto type = _session->get_type();
    tls_version_t version = tls_version_t::tls1_2;
    switch (type) {
        case session_type_t::tls:
        case session_type_t::quic:
        case session_type_t::quic2:
            version = tls_version_t::tls1_2;
            break;
        case session_type_t::dtls:
            version = tls_version_t::dtls1_2;
            break;
    }
    return version;
}

bool tls_protection::is_kindof_tls() { return (false == tls_advisor::get_instance()->is_kindof_dtls(get_lagacy_version())); }

bool tls_protection::is_kindof_dtls() { return tls_advisor::get_instance()->is_kindof_dtls(get_lagacy_version()); }

bool tls_protection::is_kindof_tls1_2() { return tls_advisor::get_instance()->is_kindof_tls1_2(_version); }

return_t tls_protection::advance_recordno(tls_session* session, tls_direction_t dir, uint64& record_no, protection_space_t space) {
    if (nullptr == session) {
        return errorcode_t::invalid_parameter;
    }

    record_no = session->get_recordno(dir, space);
    const bool tls12_stream = (session_type_t::tls == session->get_type()) && is_kindof_tls1_2() && (protection_space_t::tls == space);
    if (tls12_stream && (~static_cast<uint64>(0) == record_no)) {
        // Do not increment UINT64_MAX: TLS 1.2 sequence numbers must never wrap.
        // There is no TLS 1.2 KeyUpdate; the caller must terminate this connection.
        auto& session_info = session->get_session_info(dir);
        if (false == session_info.has_alert(tls_alertlevel_t::fatal)) {
            session_info.push_alert(tls_alertlevel_t::fatal, tls_alertdesc_t::internal_error);
        }
        return errorcode_t::exceed;
    }

    session->inc_recordno(dir, space);
    return errorcode_t::success;
}

bool tls_protection::is_kindof_tls1_3() { return tls_advisor::get_instance()->is_kindof_tls1_3(_version); }

tls_version_t tls_protection::get_tls_version() { return _version; }

void tls_protection::set_tls_version(tls_version_t version) { _version = version; }

crypto_key& tls_protection::get_key() { return _key; }

void tls_protection::clear_keyshare_material() {
    _key.erase(KID_TLS_CLIENTHELLO_KEYSHARE_PRIVATE);
    _key.erase(KID_TLS_CLIENTHELLO_KEYSHARE_PUBLIC);
    _key.erase(KID_TLS_SERVERHELLO_KEYSHARE_PRIVATE);
    _key.erase(KID_TLS_SERVERHELLO_KEYSHARE_PUBLIC);
    get_secrets().erase_secure(tls_secret_t::shared_secret);
    get_protection_context().clear_keyshare_groups();
}

crypto_keyexchange& tls_protection::get_keyexchange() { return _keyexchange; }

void tls_protection::use_pre_master_secret(bool use) { _use_pre_master_secret = use; }

bool tls_protection::use_pre_master_secret() { return _use_pre_master_secret; }

t_binaries<tls_secret_t>& tls_protection::get_secrets() { return _secrets; }

void tls_protection::compact_secrets() {
    if (nullptr == _session) {
        return;
    }

    auto& secrets = get_secrets();
    const auto session_type = _session->get_type();
    const bool tls12 = is_kindof_tls1_2();
    const bool tls13 = is_kindof_tls1_3();
    const bool dtls = (session_type_t::dtls == session_type);
    const bool quic = (session_type_t::quic == session_type) || (session_type_t::quic2 == session_type);

    // Do not compact an unknown or not-yet-negotiated protocol version.
    if ((false == tls12) && (false == tls13)) {
        return;
    }

    // Retain only state with a post-handshake consumer. Transport-specific
    // handshake keys remain until DTLS flight/ACK and QUIC packet-space
    // retirement are explicitly tracked by their respective transports.
    auto retain = [&](tls_secret_t secret) -> bool {
        switch (secret) {
            // Shared connection metadata and ticket identity.
            case tls_secret_t::alpn:
            case tls_secret_t::new_session_ticket:
            case tls_secret_t::session_id:
                return true;

            // TLS 1.2 active record protection and RFC 5746 renegotiation.
            // master also aliases QUIC's Initial secret ID.
            case tls_secret_t::master:
                return tls12 || quic;
            case tls_secret_t::client_mac_key:
            case tls_secret_t::server_mac_key:
            case tls_secret_t::client_key:
            case tls_secret_t::client_iv:
            case tls_secret_t::server_key:
            case tls_secret_t::server_iv:
            case tls_secret_t::client_mac_key_renegotiation:
            case tls_secret_t::server_mac_key_renegotiation:
            case tls_secret_t::client_key_renegotiation:
            case tls_secret_t::client_iv_renegotiation:
            case tls_secret_t::server_key_renegotiation:
            case tls_secret_t::server_iv_renegotiation:
            case tls_secret_t::client_verifydata:
            case tls_secret_t::server_verifydata:
            case tls_secret_t::client_hello_random:
            case tls_secret_t::server_hello_random:
            case tls_secret_t::tls1_2_resumption_alpn:
            case tls_secret_t::new_session_ticket_pending:
                return tls12;

            // TLS 1.3 application traffic, record keys, exporter and resumption.
            case tls_secret_t::c_ap_traffic:
            case tls_secret_t::s_ap_traffic:
            case tls_secret_t::exp_master:
            case tls_secret_t::res_master:
                return tls13;
            case tls_secret_t::application_client_key:
            case tls_secret_t::application_client_iv:
            case tls_secret_t::application_server_key:
            case tls_secret_t::application_server_iv:
                return tls13 && (false == quic);

            // DTLS 1.3 retains record-number protection keys and the handshake
            // flight's protection material; there is no ACK-gated retirement yet.
            case tls_secret_t::handshake_client_key:
            case tls_secret_t::handshake_client_iv:
            case tls_secret_t::handshake_server_key:
            case tls_secret_t::handshake_server_iv:
            case tls_secret_t::handshake_client_sn_key:
            case tls_secret_t::handshake_server_sn_key:
            case tls_secret_t::application_client_sn_key:
            case tls_secret_t::application_server_sn_key:
                return tls13 && dtls;

            // QUIC keeps Initial, Handshake, 0-RTT and 1-RTT packet protection
            // until packet-space/handshake-confirmation retirement is available.
            case tls_secret_t::initial_quic_client:
            case tls_secret_t::initial_quic_server:
            case tls_secret_t::initial_quic_client_key:
            case tls_secret_t::initial_quic_client_iv:
            case tls_secret_t::initial_quic_client_hp:
            case tls_secret_t::initial_quic_server_key:
            case tls_secret_t::initial_quic_server_iv:
            case tls_secret_t::initial_quic_server_hp:
            case tls_secret_t::handshake_quic_client_key:
            case tls_secret_t::handshake_quic_client_iv:
            case tls_secret_t::handshake_quic_client_hp:
            case tls_secret_t::handshake_quic_server_key:
            case tls_secret_t::handshake_quic_server_iv:
            case tls_secret_t::handshake_quic_server_hp:
            case tls_secret_t::c_e_traffic:
            case tls_secret_t::c_e_traffic_key:
            case tls_secret_t::c_e_traffic_iv:
            case tls_secret_t::application_quic_client_key:
            case tls_secret_t::application_quic_client_iv:
            case tls_secret_t::application_quic_client_hp:
            case tls_secret_t::application_quic_server_key:
            case tls_secret_t::application_quic_server_iv:
            case tls_secret_t::application_quic_server_hp:
            case tls_secret_t::quic_dcid:
            case tls_secret_t::client_cid:
            case tls_secret_t::server_cid:
            case tls_secret_t::stateless_reset_token:
                return tls13 && quic;

            // Reassembly state is transport-owned and may outlive TLS Finished.
            case tls_secret_t::fragment:
            case tls_secret_t::segment:
                return dtls || quic;
            case tls_secret_t::cookie:
            case tls_secret_t::dtls_cookie:
                return dtls;
            default:
                return false;
        }
    };

    secrets.erase_secure_if([&](tls_secret_t secret) { return false == retain(secret); });
}

size_t tls_protection::get_header_size() {
    size_t ret_value = 0;
    size_t content_header_size = 0;
    if (is_kindof_dtls()) {
        content_header_size = RTL_FIELD_SIZE(tls_content_t, dtls);
    } else {
        content_header_size = RTL_FIELD_SIZE(tls_content_t, tls);
    }
    ret_value = content_header_size;
    return ret_value;
}

protection_context& tls_protection::get_protection_context() { return _handshake_context; }

return_t tls_protection::negotiate(tls_session* session, uint16& ciphersuite, tls_version_t& tlsversion) {
    // TLS and DTLS negotiation both start at specification level 1.2.
    // DTLS wire versions are mapped to the corresponding TLS spec by the advisor.
    return session->get_tls_protection().get_protection_context().negotiate(session, tls_version_t::tls1_2, tls_version_t::tls1_3, ciphersuite, tlsversion);
}

return_t tls_protection::negotiate(tls_session* session, tls_version_t minspec, tls_version_t maxspec, uint16& ciphersuite, tls_version_t& tlsversion) {
    return session->get_tls_protection().get_protection_context().negotiate(session, minspec, maxspec, ciphersuite, tlsversion);
}

void tls_protection::set_session(tls_session* session) {
    if (session) {
        _session = session;
    }
}

}  // namespace net
}  // namespace hotplace
