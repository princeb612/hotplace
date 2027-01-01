/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_server_hello.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/nostd/binary.hpp>
#include <hotplace/sdk/base/nostd/enumclass.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/endian.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/base/system/uint.hpp>
#include <hotplace/sdk/crypto/advisor/crypto_advisor.hpp>
#include <hotplace/sdk/crypto/basic/openssl_prng.hpp>
#include <hotplace/sdk/io/basic/payload.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_cookie.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_pre_shared_key.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_renegotiation_info.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_supported_groups.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_unknown.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_server_hello.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_protection.hpp>
#include <hotplace/sdk/net/tls/tls_secret_buffer_guard.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>
#include <string>

namespace hotplace {
namespace net {

constexpr char constexpr_version[] = "version";
constexpr char constexpr_random[] = "random";
constexpr char constexpr_session_id_len[] = "session id len";
constexpr char constexpr_session_id[] = "session id";
constexpr char constexpr_cipher_suite[] = "cipher suite";
constexpr char constexpr_compression_method[] = "compression method";
constexpr char constexpr_extension_len[] = "extension len";
constexpr char constexpr_extension[] = "extension";

constexpr char constexpr_group_dtls[] = "dtls";
constexpr char constexpr_cookie_len[] = "cookie len";
constexpr char constexpr_cookie[] = "cookie";

static bool is_hello_retry_request_random(const binary_t& random) {
    static const byte_t hello_retry_request_random[32] = {
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
        0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
    };
    if (32 != random.size()) {
        return false;
    }
    for (size_t i = 0; i < 32; ++i) {
        if (random[i] != hello_retry_request_random[i]) {
            return false;
        }
    }
    return true;
}

// ClientHello supported_versions presence identifies a client that understands
// TLS 1.3 downgrade sentinels, even when its configured offer contains only TLS 1.2.
constexpr uint16 constexpr_session_client_supported_versions_key = 0x2005;

static bool is_rfc10015_dhe_cipher_suite(const tls_cipher_suite_t* hint) {
    if ((nullptr == hint) || (nullptr == hint->name_iana)) {
        return false;
    }

    const std::string name(hint->name_iana);
    return (0 == name.find("TLS_DHE_")) || (0 == name.find("TLS_PSK_DHE_"));
}

static bool is_rfc10015_static_ffdh_cipher_suite(const tls_cipher_suite_t* hint) {
    if ((nullptr == hint) || (nullptr == hint->name_iana)) {
        return false;
    }

    const std::string name(hint->name_iana);
    return (0 == name.find("TLS_DH_")) && (0 != name.find("TLS_DHE_"));
}

static bool is_rfc10015_ffdh_cipher_suite(const tls_cipher_suite_t* hint) { return is_rfc10015_dhe_cipher_suite(hint) || is_rfc10015_static_ffdh_cipher_suite(hint); }

static bool server_hello_cipher_suite_offered(tls_session* session, uint16 cipher_suite) {
    if (nullptr == session) {
        return false;
    }

    bool has_offered_cipher_suites = false;
    bool selected_cipher_suite_offered = false;
    session->get_tls_protection().get_protection_context().for_each_cipher_suites([&](uint16 offered, bool* stop) -> void {
        has_offered_cipher_suites = true;
        if (offered == cipher_suite) {
            selected_cipher_suite_offered = true;
            *stop = true;
        }
    });
    if (false == has_offered_cipher_suites) {
        // Preserve synthetic/legacy fixtures that never processed a ClientHello,
        // but do not treat an SCSV-only offer as permission to select any suite.
        return (0 == session->get_keyvalue().get(session_client_cipher_suites_offer_observed));
    }
    return selected_cipher_suite_offered;
}

static bool local_tls13_supported(tls_advisor* advisor) {
    const tls_version_hint_t* hint = advisor ? advisor->hintof_tls_version(tls1_3) : nullptr;
    return (nullptr != hint) && (0 != hint->support);
}

static bool is_tls_downgrade_sentinel(const binary_t& random) {
    static const byte_t downgrade_tls12[8] = {0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01};
    static const byte_t downgrade_tls11[8] = {0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00};
    if (32 != random.size()) {
        return false;
    }

    bool match_tls12 = true;
    bool match_tls11 = true;
    for (size_t i = 0; i < 8; ++i) {
        match_tls12 = match_tls12 && (random[24 + i] == downgrade_tls12[i]);
        match_tls11 = match_tls11 && (random[24 + i] == downgrade_tls11[i]);
    }
    return match_tls12 || match_tls11;
}

// A failed ServerHello must not leave ClientHello's provisional PSK
// binder state available to the key schedule or a later handshake attempt.
static void rollback_server_hello_psk_state(tls_session* session, tls_flow_t original_flow) {
    if (nullptr == session) {
        return;
    }

    auto& protection = session->get_tls_protection();
    session->reset_session_status();
    auto& secrets = protection.get_secrets();
    auto& session_kv = session->get_keyvalue();
    session_kv.set(session_server_psk_selected_identity, 0xffff);
    session_kv.set(session_server_psk_key_exchange_mode, 0xffff);
    session_kv.set(session_server_psk_ticket_cipher_suite, 0);
    session_kv.set(session_server_psk_is_resumption, 0);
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
    session->clear_early_data_ticket();
    session->set_offered_resumption_tickets(std::vector<tls13_resumption_ticket>());
    session->set_offered_external_psks(std::vector<tls_external_psk>());
    session->set_offered_psks(std::vector<tls13_offered_psk>());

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

tls_handshake_server_hello::tls_handshake_server_hello(tls_session* session)
    : tls_handshake(tls_handshake_type_t::server_hello, session),
      _version(tls_version_t{}),
      _compression_method(0),
      _original_tls_version(tls_version_t{}),
      _original_cipher_suite(0),
      _original_session_tls_version(0),
      _server_hello_state_snapshot(false) {}

tls_handshake_server_hello::~tls_handshake_server_hello() {}

void tls_handshake_server_hello::set_version(tls_version_t version) { _version = version; }

void tls_handshake_server_hello::set_random(const binary_t& value) { _random = value; }

void tls_handshake_server_hello::set_session_id(const binary_t& value) { _session_id = value; }

tls_version_t tls_handshake_server_hello::get_version() { return _version; }

const binary_t& tls_handshake_server_hello::get_random() { return _random; }

bool tls_handshake_server_hello::is_hello_retry_request() const { return is_hello_retry_request_random(_random); }

const binary_t& tls_handshake_server_hello::get_session_id() { return _session_id; }

uint16 tls_handshake_server_hello::get_cipher_suite() {
    uint16 cs = 0;
    auto session = get_session();
    auto& protection = session->get_tls_protection();
    cs = protection.get_cipher_suite();
    return cs;
}

return_t tls_handshake_server_hello::set_cipher_suite(uint16 cs) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto session = get_session();
        tls_advisor* tlsadvisor = tls_advisor::get_instance();
        auto hint = tlsadvisor->hintof_cipher_suite(cs);
        if (nullptr == hint) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        // RFC 10015 §§2–4: TLS/DTLS 1.2 FFDH/FFDHE and RSA cipher suites
        // must never be selected; static ECDH remains discouraged even through
        // the diagnostic override.
        if (tlsadvisor->is_rfc10015_rsa_cipher_suite(cs) || tlsadvisor->is_rfc10015_static_ecdh_cipher_suite(cs) || is_rfc10015_ffdh_cipher_suite(hint) ||
            (0 == (tls_flag_support & hint->flags) && (0 == session->get_keyvalue().get(session_debug_deprecated_ciphersuite)))) {
            ret = errorcode_t::bad_request;
            __leave2;
        }

        auto& protection = session->get_tls_protection();
        // Refuse an unoffered local selection before changing the session's
        // negotiated cipher-suite state. The write-body check remains defense in depth.
        if (false == server_hello_cipher_suite_offered(session, cs)) {
            ret = errorcode_t::bad_request;
            __leave2;
        }
        // RFC 8446 4.1.4: once HRR selected a cipher suite, the final
        // ServerHello must use that same suite. A second HRR is handled by
        // the normal unexpected_message path and is not constrained here.
        if ((tls_flow_t::hello_retry_request == protection.get_flow()) && (false == is_hello_retry_request_random(_random)) && (cs != protection.get_cipher_suite())) {
            ret = errorcode_t::bad_request;
            __leave2;
        }
        if (false == _server_hello_state_snapshot) {
            _original_tls_version = protection.get_tls_version();
            _original_cipher_suite = protection.get_cipher_suite();
            _original_session_tls_version = session->get_keyvalue().get(session_tls_version);
            _server_hello_state_snapshot = true;
        }
        protection.set_cipher_suite(cs);
    }
    __finally2 {}
    return ret;
}

return_t tls_handshake_server_hello::set_cipher_suite(const char* cs) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == cs) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto session = get_session();
        tls_advisor* tlsadvisor = tls_advisor::get_instance();
        auto hint = tlsadvisor->hintof_cipher_suite(cs);
        if (nullptr == hint) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        // RFC 10015 §§2–4: TLS/DTLS 1.2 FFDH/FFDHE and RSA cipher suites
        // must never be selected; static ECDH remains discouraged even through
        // the diagnostic override.
        if (tlsadvisor->is_rfc10015_rsa_cipher_suite(hint->code) || tlsadvisor->is_rfc10015_static_ecdh_cipher_suite(hint->code) || is_rfc10015_ffdh_cipher_suite(hint) ||
            (0 == (tls_flag_support & hint->flags) && (0 == session->get_keyvalue().get(session_debug_deprecated_ciphersuite)))) {
            ret = errorcode_t::bad_request;
            __leave2;
        }

        auto& protection = session->get_tls_protection();
        if (false == server_hello_cipher_suite_offered(session, hint->code)) {
            ret = errorcode_t::bad_request;
            __leave2;
        }
        if ((tls_flow_t::hello_retry_request == protection.get_flow()) && (false == is_hello_retry_request_random(_random)) &&
            (hint->code != protection.get_cipher_suite())) {
            ret = errorcode_t::bad_request;
            __leave2;
        }
        if (false == _server_hello_state_snapshot) {
            _original_tls_version = protection.get_tls_version();
            _original_cipher_suite = protection.get_cipher_suite();
            _original_session_tls_version = session->get_keyvalue().get(session_tls_version);
            _server_hello_state_snapshot = true;
        }
        protection.set_cipher_suite(hint->code);
    }
    __finally2 {}
    return ret;
}

uint8 tls_handshake_server_hello::get_compression_method() { return _compression_method; }

return_t tls_handshake_server_hello::do_preprocess(tls_direction_t dir, tls_io_operation_t opdir) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (from_server != dir) {
            ret = errorcode_t::bad_request;
            __leave2;
        }

        auto session = get_session();

        auto session_status = session->get_session_status();
        if (0 == (session_status_client_hello & session_status)) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
            session->reset_session_status();
            ret = errorcode_t::handshake_failure;
            __leave2_trace(ret);
        }

        // TLS 1.3 ServerHello is only valid while the peer's handshake cursor
        // is at ClientHello. The aggregate ClientHello bit remains set after
        // ServerHello, so it cannot by itself reject a duplicate ServerHello
        // coalesced into the same plaintext Handshake record.
        bool is_tls13 = session->get_tls_protection().is_kindof_tls1_3();
        bool check_status = (tls_handshake_type_t::client_hello != session->get_session_info(from_client).get_status());
        if (is_tls13 && check_status) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
            session->reset_session_status();
            ret = errorcode_t::unexpected;
            __leave2_trace(ret);
        }
    }
    __finally2 {
        if ((tls_io_operation_t::write == opdir) && (errorcode_t::success != ret)) {
            auto session = get_session();
            auto& protection = session->get_tls_protection();
            if (protection.is_kindof_tls1_3()) {
                rollback_server_hello_psk_state(session, protection.get_flow());
            }
            if (_server_hello_state_snapshot) {
                protection.set_tls_version(_original_tls_version);
                protection.set_cipher_suite(_original_cipher_suite);
                session->get_keyvalue().set(session_tls_version, _original_session_tls_version);
                _server_hello_state_snapshot = false;
            }
        }
    }
    return ret;
}

return_t tls_handshake_server_hello::do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size) {
    return_t ret = errorcode_t::success;
    tls_flow_t original_flow = tls_flow_t::one_rtt;
    __try2 {
        auto session = get_session();
        auto& protection = session->get_tls_protection();
        original_flow = protection.get_flow();
        auto& secrets = protection.get_secrets();
        auto& kv = session->get_keyvalue();
        auto session_type = session->get_type();
        auto hspos = offsetof_header();
        auto size_header_body = get_size();
        auto tlsadvisor = tls_advisor::get_instance();
        bool activate_tls13_protection = false;
        auto ext_selected_psk = get_extensions().get(tls_extension_type_t::pre_shared_key);
        bool server_selected_psk = (nullptr != ext_selected_psk);

        if (from_server == dir) {
            auto ext_renego = get_extensions().get(tls_extension_type_t::renegotiation_info);
            bool renegotiation_info_present = (nullptr != ext_renego);
            if (protection.is_kindof_tls1_3()) {
                if (renegotiation_info_present) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                    session->reset_session_status();
                    ret = errorcode_t::handshake_failure;
                    __leave2_trace(ret);
                }
                kv.set(session_tls12_secure_renegotiation, 0);
            } else if (protection.is_kindof_tls1_2()) {
                bool secure_renegotiation_offered = (0 != kv.get(session_tls12_secure_renegotiation_offered));
                if ((tls_flow_t::renegotiation == protection.get_flow()) && (false == renegotiation_info_present)) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::missing_extension);
                    session->reset_session_status();
                    ret = errorcode_t::handshake_failure;
                    __leave2_trace(ret);
                }
                if ((tls_io_operation_t::read == opdir) && renegotiation_info_present && (false == secure_renegotiation_offered)) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unsupported_extension);
                    session->reset_session_status();
                    ret = errorcode_t::handshake_failure;
                    __leave2_trace(ret);
                }
                // RFC 5746 §3.4: a client that signaled secure renegotiation
                // must reject an initial TLS 1.2 ServerHello that omits the
                // renegotiation_info response.
                if ((tls_io_operation_t::read == opdir) && (tls_flow_t::renegotiation != protection.get_flow()) && secure_renegotiation_offered &&
                    (false == renegotiation_info_present)) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
                    session->reset_session_status();
                    ret = errorcode_t::handshake_failure;
                    __leave2_trace(ret);
                }
                kv.set(session_tls12_secure_renegotiation, renegotiation_info_present ? 1 : 0);
            }
        }
        if ((tls_io_operation_t::read == opdir) && (from_server == dir) && (false == protection.is_kindof_tls1_3())) {
            // RFC 5077 §3.2: a server may acknowledge SessionTicket only
            // when the ClientHello offered the extension. Its parser already
            // enforces the ServerHello acknowledgement's empty extension_data.
            bool ticket_offer_was_observed = (0 != kv.get(session_client_session_ticket_offer_observed));
            bool ticket_was_offered = (0 != kv.get(session_client_session_ticket_offered));
            bool ticket_was_acknowledged = (nullptr != get_extensions().get(tls_extension_type_t::session_ticket));
            if (ticket_offer_was_observed && ticket_was_acknowledged && (false == ticket_was_offered)) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unsupported_extension);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }
        }
        bool server_hello_is_hrr = is_hello_retry_request_random(secrets.get(tls_secret_t::server_hello_random));
        if ((tls_io_operation_t::write == opdir) && (from_server == dir) && protection.is_kindof_tls1_3() && server_selected_psk) {
            // The server verified exactly one cached PSK binder while parsing
            // ClientHello. ServerHello must acknowledge that same wire identity;
            // otherwise the peer derives a different Early Secret and Finished
            // cannot authenticate the handshake.
            auto selected_psk = static_cast<tls_extension_server_psk*>(ext_selected_psk);
            uint16 selected_identity = selected_psk->get_selected_identity();
            uint16 verified_identity = t_narrow_cast(kv.get(session_server_psk_selected_identity));
            uint16 offered_identity_count = t_narrow_cast(kv.get(session_client_psk_identity_count));
            if ((selected_identity >= offered_identity_count) || (selected_identity != verified_identity)) {
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }
        }
        if ((tls_io_operation_t::write == opdir) && (from_server == dir) && protection.is_kindof_tls1_3() && server_selected_psk && (false == server_hello_is_hrr)) {
            bool server_has_key_share = (nullptr != get_extensions().get(tls_extension_type_t::key_share));
            kv.set(session_server_psk_key_exchange_mode, server_has_key_share ? 1 : 0);
        }
        // EncryptedExtensions may confirm early data only when the selected PSK is identity zero.
        // Keep the ServerHello selection on the client session until that message is processed.
        if ((tls_io_operation_t::read == opdir) && (false == server_hello_is_hrr)) {
            kv.set(session_server_psk_selected_identity, 0xffff);
            kv.set(session_server_psk_key_exchange_mode, 0xffff);
        }

        {
            auto ext_version = get_extensions().get(tls_extension_type_t::supported_versions);
            if (nullptr == ext_version) {
                // TLS 1.2
                protection.set_tls_version(tls_version_t{} != _version ? _version : protection.get_lagacy_version());
            } else {
                // TLS 1.3 supported_versions extension
                // read/write member calls protection.set_tls_version
            }

            auto status_request_ack = get_extensions().get(tls_extension_type_t::status_request);
            if (status_request_ack) {
                auto& client_hello_offer = protection.get_protection_context();
                bool status_request_offered = client_hello_offer.has_client_hello_extension_offer() &&
                                              client_hello_offer.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::status_request));
                if ((false == protection.is_kindof_tls1_2()) || (false == status_request_offered)) {
                    session->push_alert(dir, tls_alertlevel_t::fatal,
                                        protection.is_kindof_tls1_3() ? tls_alertdesc_t::illegal_parameter : tls_alertdesc_t::unsupported_extension);
                    session->reset_session_status();
                    ret = errorcode_t::handshake_failure;
                    __leave2_trace(ret);
                }
            }

            if (tls_io_operation_t::read == opdir) {
                // RFC 8446 4.2.1
                auto ver = protection.get_tls_version();

                // RFC 8996: TLS 1.0/1.1 and DTLS 1.0/1.1 must not be
                // accepted as negotiated versions, including legacy ServerHello
                // fallback. Compare the mapped specification level rather than
                // the DTLS wire value (whose numeric ordering is reversed).
                const bool tls_transport = (session_type_t::tls == session_type) || (session_type_t::quic == session_type) || (session_type_t::quic2 == session_type);
                const bool dtls_transport = (session_type_t::dtls == session_type);
                auto version_hint = tlsadvisor->hintof_tls_version(ver);
                const bool deprecated_tls_version = tls_transport && tlsadvisor->is_kindof_tls(ver) && version_hint && (version_hint->spec < tls1_2);
                const bool deprecated_dtls_version = dtls_transport && tlsadvisor->is_kindof_dtls(ver) && version_hint && (version_hint->spec < tls1_2);
                if (deprecated_tls_version || deprecated_dtls_version) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::protocol_version);
                    session->reset_session_status();
                    ret = errorcode_t::handshake_failure;
                    __leave2_trace(ret);
                }

                // RFC 8446 4.2.1
                // A ServerHello supported_versions extension is only valid when TLS 1.3 or later is selected.
                // For TLS 1.2 and earlier, the selected version is carried in ServerHello.legacy_version
                // and the supported_versions extension MUST NOT be sent.
                if (ext_version && false == tlsadvisor->is_specof_tls1_3_or_later(ver)) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                    session->reset_session_status();
                    ret = errorcode_t::handshake_failure;
                    __leave2_trace(ret);
                }

                // When supported_versions is absent, the legacy ServerHello version is used.
                // This is the normal TLS 1.2 (or earlier) negotiation path, including when
                // the ClientHello offered supported_versions.
                bool found = false;
                auto lambda = [&ver, &found](tls_version_t v, bool* b) -> void {
                    if (ver == v) {
                        *b = true;
                        found = true;
                    }
                };
                protection.get_protection_context().for_each_supported_versions(lambda);
                if (false == found) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                    session->reset_session_status();
                    ret = errorcode_t::handshake_failure;
                    __leave2_trace(ret);
                }

                // RFC 8446 4.2.11: validate the selected PSK against the
                // latest ClientHello (ClientHello2 after HelloRetryRequest).
                if (ext_selected_psk) {
                    auto reject_psk_selection = [&]() -> void {
                        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                        session->reset_session_status();
                        ret = errorcode_t::handshake_failure;
                    };

                    // RFC 8446 4.1.3: HelloRetryRequest MUST NOT contain
                    // pre_shared_key. Its fixed random distinguishes HRR from
                    // an ordinary ServerHello before the handshake flow changes.
                    if (is_hello_retry_request_random(secrets.get(tls_secret_t::server_hello_random))) {
                        reject_psk_selection();
                        __leave2_trace(ret);
                    }

                    auto selected_psk = static_cast<tls_extension_server_psk*>(ext_selected_psk);
                    uint16 offered_identity_count = kv.get(session_client_psk_identity_count);
                    if ((false == protection.is_kindof_tls1_3()) || (0 == offered_identity_count) || (selected_psk->get_selected_identity() >= offered_identity_count)) {
                        reject_psk_selection();
                        __leave2_trace(ret);
                    }
                    // Do not publish selected_identity until every PSK
                    // selection constraint has been validated. A mode/hash
                    // mismatch is fatal and must not leave a provisional
                    // identity available to a later key-schedule call.

                    // A PSK selection is invalid unless the ClientHello offered
                    // psk_key_exchange_modes and the ServerHello key_share
                    // matches one of those offered modes.
                    uint8 offered_psk_modes = kv.get(session_client_psk_modes);
                    bool offered_psk_modes_extension = (0 != kv.get(session_client_psk_modes_present));
                    bool server_has_key_share = (nullptr != get_extensions().get(tls_extension_type_t::key_share));
                    bool cert_with_extern_psk_offered = (0 != kv.get(session_client_cert_with_extern_psk_offered));
                    bool mode_matches = offered_psk_modes_extension;
                    if (cert_with_extern_psk_offered) {
                        mode_matches = mode_matches && server_has_key_share && (0 != (offered_psk_modes & (1u << 1)));
                    } else if (server_has_key_share) {
                        mode_matches = mode_matches && (0 != (offered_psk_modes & (1u << 1)));
                    } else {
                        mode_matches = mode_matches && (0 != (offered_psk_modes & (1u << 0)));
                    }

                    // TLS 1.3 cipher suites identify the hash used by the PSK
                    // binder. The selected suite must use that same hash.
                    const tls_cipher_suite_t* selected_suite = tlsadvisor->hintof_cipher_suite(protection.get_cipher_suite());
                    const bool replay_pcap = (0 != kv.get(session_conf_replay_pcap));

                    // The selected_identity indexes the identities actually
                    // emitted in the latest ClientHello, not the unfiltered
                    // ticket cache. Restore the matching PSK before the key
                    // schedule consumes resumption_early.
                    std::vector<tls13_offered_psk> offered_psks = session->get_offered_psks();
                    const bool lightweight = 0 != session->get_keyvalue().get(session_conf_lightweight_session);
                    hotplace::detail::tls_secret_buffer_guard offered_psk_buffers(lightweight);
                    offered_psk_buffers.watch_range(offered_psks, [](tls13_offered_psk& offered) -> binary_t& { return offered.ticket.psk; });
                    offered_psk_buffers.watch_range(offered_psks, [](tls13_offered_psk& offered) -> binary_t& { return offered.external_psk.psk; });
                    offered_psk_buffers.watch_range(offered_psks, [](tls13_offered_psk& offered) -> binary_t& { return offered.imported_psk.psk; });
                    hotplace::detail::tls_secret_buffer_guard imported_offered_psk_buffers(true);
                    imported_offered_psk_buffers.watch_range(offered_psks, [](tls13_offered_psk& offered) -> binary_t& { return offered.imported_psk.psk; });
                    // Keep compatibility snapshots alive until the selected PSK
                    // bytes have been used to derive resumption_early below.
                    std::vector<tls13_resumption_ticket> fallback_offered_tickets;
                    std::vector<tls_external_psk> fallback_offered_external_psks;
                    const tls13_resumption_ticket* selected_ticket = nullptr;
                    const tls_external_psk* selected_external_psk = nullptr;
                    const tls_imported_psk* selected_imported_psk = nullptr;
                    bool hash_matches = replay_pcap || (nullptr != selected_suite);
                    if ((false == replay_pcap) && (false == offered_psks.empty())) {
                        uint16 selected_identity = selected_psk->get_selected_identity();
                        if ((offered_psks.size() != offered_identity_count) || (selected_identity >= offered_psks.size())) {
                            reject_psk_selection();
                            __leave2_trace(ret);
                        }

                        const tls13_offered_psk& offered_psk = offered_psks[selected_identity];
                        if (offered_psk.imported) {
                            selected_imported_psk = &offered_psk.imported_psk;
                            const bool imported_protocol_supported = (session_type_t::tls == session->get_type()) || (session_type_t::dtls == session->get_type());
                            const tls_version_t imported_target_protocol = (session_type_t::dtls == session->get_type()) ? tls_version_t::dtls1_3 : tls_version_t::tls1_3;
                            const hint_digest_t* imported_hash = crypto_advisor::get_instance()->hintof_digest(selected_imported_psk->target_hash);
                            hash_matches = hash_matches && imported_protocol_supported && (selected_imported_psk->target_protocol == imported_target_protocol) &&
                                           (selected_imported_psk->target_hash == selected_suite->mac) && (false == selected_imported_psk->identity.empty()) &&
                                           (nullptr != imported_hash) && (selected_imported_psk->psk.size() == imported_hash->digest_size);
                        } else if (offered_psk.external) {
                            selected_external_psk = &offered_psk.external_psk;
                            hash_matches = hash_matches && (selected_external_psk->hash == selected_suite->mac) && (false == selected_external_psk->identity.empty()) &&
                                           (selected_external_psk->psk.size() >= 16);
                        } else {
                            selected_ticket = &offered_psk.ticket;
                            const tls_cipher_suite_t* ticket_suite = tlsadvisor->hintof_cipher_suite(selected_ticket->cipher_suite);
                            const hint_digest_t* ticket_hash = ticket_suite ? crypto_advisor::get_instance()->hintof_digest(ticket_suite->mac) : nullptr;
                            hash_matches = hash_matches && (nullptr != ticket_suite) && (tls1_3 == ticket_suite->spec) && (ticket_suite->mac == selected_suite->mac) &&
                                           (nullptr != ticket_hash) && (selected_ticket->psk.size() == ticket_hash->digest_size);
                        }
                    } else if (false == replay_pcap) {
                        // Compatibility for callers/tests that populate the
                        // versioned ticket or external-PSK snapshots directly,
                        // before the unified mixed-offer snapshot was introduced.
                        fallback_offered_tickets = session->get_offered_resumption_tickets();
                        fallback_offered_external_psks = session->get_offered_external_psks();
                        uint16 selected_identity = selected_psk->get_selected_identity();
                        if (false == fallback_offered_tickets.empty()) {
                            if ((fallback_offered_tickets.size() != offered_identity_count) || (selected_identity >= fallback_offered_tickets.size())) {
                                reject_psk_selection();
                                __leave2_trace(ret);
                            }
                            selected_ticket = &fallback_offered_tickets[selected_identity];
                            const tls_cipher_suite_t* ticket_suite = tlsadvisor->hintof_cipher_suite(selected_ticket->cipher_suite);
                            const hint_digest_t* ticket_hash = ticket_suite ? crypto_advisor::get_instance()->hintof_digest(ticket_suite->mac) : nullptr;
                            hash_matches = hash_matches && (nullptr != ticket_suite) && (tls1_3 == ticket_suite->spec) && (ticket_suite->mac == selected_suite->mac) &&
                                           (nullptr != ticket_hash) && (selected_ticket->psk.size() == ticket_hash->digest_size);
                        } else if (false == fallback_offered_external_psks.empty()) {
                            if ((fallback_offered_external_psks.size() != offered_identity_count) || (selected_identity >= fallback_offered_external_psks.size())) {
                                reject_psk_selection();
                                __leave2_trace(ret);
                            }
                            selected_external_psk = &fallback_offered_external_psks[selected_identity];
                            hash_matches = hash_matches && (selected_external_psk->hash == selected_suite->mac) && (false == selected_external_psk->identity.empty()) &&
                                           (selected_external_psk->psk.size() >= 16);
                        } else {
                            // The legacy singleton ticket predates both typed
                            // snapshots; retain its established hash check.
                            uint16 offered_psk_hash = kv.get(session_client_psk_hash);
                            hash_matches = hash_matches && (0 != offered_psk_hash) && (offered_psk_hash == static_cast<uint16>(selected_suite->mac));
                        }
                    }

                    if (false == mode_matches || false == hash_matches) {
                        reject_psk_selection();
                        __leave2_trace(ret);
                    }
                    if (selected_ticket || selected_external_psk || selected_imported_psk) {
                        binary_t selected_early_secret;
                        hotplace::detail::tls_secret_buffer_guard selected_early_secret_buffers(true);
                        selected_early_secret_buffers.watch(selected_early_secret);
                        const binary_t& selected_psk_bytes =
                            selected_imported_psk ? selected_imported_psk->psk : (selected_ticket ? selected_ticket->psk : selected_external_psk->psk);
                        ret = protection.calc_resumption_early_secret(selected_psk_bytes, selected_early_secret);
                        if (errorcode_t::success != ret) {
                            reject_psk_selection();
                            __leave2_trace(ret);
                        }
                        secrets.assign(tls_secret_t::resumption_early, std::move(selected_early_secret));
                    }

                    // On the client, retain the locally verified PSK provenance
                    // for the later PHA eligibility check. External and imported PSKs
                    // have no matching offered resumption-ticket entry.
                    kv.set(session_server_psk_is_resumption, selected_ticket ? 1 : 0);

                    // Commit both peer-selected values only after the
                    // offered mode and suite/hash are valid and the selected
                    // PSK's Early Secret is available.
                    kv.set(session_server_psk_key_exchange_mode, server_has_key_share ? 1 : 0);
                    kv.set(session_server_psk_selected_identity, selected_psk->get_selected_identity());
                }

                // A ServerHello without pre_shared_key declines the offered
                // PSK. Do not carry its Early Secret into the full-handshake
                // key schedule. HRR is the exception:
                // ClientHello2 may offer the same PSK again.
                if ((tls_io_operation_t::read == opdir) && protection.is_kindof_tls1_3() && (false == server_selected_psk) && (false == server_hello_is_hrr)) {
                    // Any final TLS 1.3 ServerHello without pre_shared_key
                    // declines resumption, regardless of whether early data
                    // was offered. Clear both the cached PSK and any
                    // provisional identity before the non-PSK key schedule.
                    // Keep HRR flow until calc() consumes
                    // message_hash || HRR || ClientHello2.
                    kv.set(session_server_psk_selected_identity, 0xffff);
                    kv.set(session_server_psk_key_exchange_mode, 0xffff);
                    kv.set(session_server_psk_ticket_cipher_suite, 0);
                    kv.set(session_server_psk_is_resumption, 0);
                    session->clear_early_data_ticket();
                    auto& early_data_state = session->get_session_info(from_server).get_keyvalue();
                    early_data_state.set(session_early_data_limit, 0);
                    early_data_state.set(session_early_data_accepted, 0);
                    if (tls_flow_t::zero_rtt == protection.get_flow()) {
                        protection.set_flow(tls_flow_t::one_rtt);
                    }
                    secrets.erase_secure(tls_secret_t::resumption_early);
                }

                // RFC 9973: type 33 is negotiated only by a final ServerHello
                // that acknowledges the prior ClientHello offer while selecting
                // an external PSK with psk_dhe_ke and a key_share. An ordinary
                // external-PSK selection without this acknowledgement remains
                // a PSK-only handshake.
                auto ext_cert_with_extern_psk = get_extensions().get(tls_extension_type_t::cert_with_extern_psk);
                bool cert_with_extern_psk_acknowledged = (nullptr != ext_cert_with_extern_psk);
                if (cert_with_extern_psk_acknowledged) {
                    bool cert_with_extern_psk_offered = (0 != kv.get(session_client_cert_with_extern_psk_offered));
                    bool external_psk_selected =
                        server_selected_psk && (0 == kv.get(session_server_psk_is_resumption)) && (0xffff != kv.get(session_server_psk_selected_identity));
                    bool server_has_key_share = (nullptr != get_extensions().get(tls_extension_type_t::key_share));
                    bool selected_dhe_mode = (1 == kv.get(session_server_psk_key_exchange_mode));
                    bool acknowledgement_valid = protection.is_kindof_tls1_3() && (false == server_hello_is_hrr) && cert_with_extern_psk_offered &&
                                                 external_psk_selected && server_has_key_share && selected_dhe_mode;
                    if (false == acknowledgement_valid) {
                        if (tls_io_operation_t::read == opdir) {
                            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                            session->reset_session_status();
                            ret = errorcode_t::handshake_failure;
                            __leave2_trace(ret);
                        }
                        ret = errorcode_t::bad_request;
                        __leave2_trace(ret);
                    }
                    kv.set(session_client_cert_with_extern_psk_negotiated, 1);
                } else if (protection.is_kindof_tls1_3()) {
                    // Offer without acknowledgement is an ordinary PSK
                    // handshake, not certificate-authenticated PSK negotiation.
                    kv.set(session_client_cert_with_extern_psk_negotiated, 0);
                }

                // Preserve the ClientHello1 PSK metadata across HRR so ClientHello2
                // can be rebuilt from the exact original offer. Retire it only after
                // the final ServerHello selects or declines PSK resumption.
                if (false == server_hello_is_hrr) {
                    session->set_offered_resumption_tickets(std::vector<tls13_resumption_ticket>());
                    session->set_offered_external_psks(std::vector<tls_external_psk>());
                    session->set_offered_psks(std::vector<tls13_offered_psk>());
                }

                // Downgrade sentinels protect the initial version negotiation.
                // A TLS 1.2 renegotiation cannot change the established protocol version.
                if ((session_type_t::tls == session_type) && (tls_flow_t::renegotiation != protection.get_flow()) &&
                    (0 != session->get_keyvalue().get(constexpr_session_client_supported_versions_key)) && false == tlsadvisor->is_specof_tls1_3_or_later(ver) &&
                    is_tls_downgrade_sentinel(secrets.get(tls_secret_t::server_hello_random))) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                    session->reset_session_status();
                    ret = errorcode_t::handshake_failure;
                    __leave2_trace(ret);
                }
            }
        }

        // On the server, ClientHello binder verification may provisionally
        // select a PSK. The actual selection is signaled only by the final
        // ServerHello pre_shared_key extension; if it is absent, discard that
        // provisional state before calc() chooses the key schedule.
        if ((tls_io_operation_t::write == opdir) && protection.is_kindof_tls1_3() && (false == server_selected_psk) && (false == server_hello_is_hrr)) {
            kv.set(session_server_psk_selected_identity, 0xffff);
            kv.set(session_server_psk_key_exchange_mode, 0xffff);
            kv.set(session_server_psk_ticket_cipher_suite, 0);
            kv.set(session_server_psk_is_resumption, 0);
            session->clear_early_data_ticket();
            auto& early_data_state = session->get_session_info(from_server).get_keyvalue();
            early_data_state.set(session_early_data_limit, 0);
            early_data_state.set(session_early_data_accepted, 0);
            if (tls_flow_t::zero_rtt == protection.get_flow()) {
                protection.set_flow(tls_flow_t::one_rtt);
            }
            secrets.erase_secure(tls_secret_t::resumption_early);
        }

        // The ServerHello SessionTicket extension acknowledges that the
        // server will issue a ticket; it does not itself signal resumption.
        if ((from_server == dir) && protection.is_kindof_tls1_2()) {
            kv.set(session_tls1_2_ticket_acknowledged, (nullptr != get_extensions().get(tls_extension_type_t::session_ticket)) ? 1 : 0);
        }

        // RFC 5077 §3.4: the server echoes the non-empty ClientHello
        // Session ID only when it accepted the presented ticket.
        if ((from_server == dir) && (0 != kv.get(session_tls1_2_ticket_identity_present))) {
            if (protection.is_kindof_tls1_2()) {
                bool ticket_candidate = (0 != kv.get(session_tls1_2_ticket_candidate));
                uint16 ticket_cipher_suite = t_narrow_cast(kv.get(session_tls1_2_ticket_cipher_suite));
                bool session_id_echoed = (false == _session_id.empty()) && (_session_id == secrets.get(tls_secret_t::session_id));
                bool alpn_matches = (secrets.get(tls_secret_t::tls1_2_resumption_alpn) == secrets.get(tls_secret_t::alpn));
                bool ems_matches = (kv.get(session_extended_master_secret) == kv.get(session_tls1_2_ticket_ems));
                bool etm_matches = (kv.get(session_encrypt_then_mac) == kv.get(session_tls1_2_ticket_etm));
                // RFC 7627 §5.3: an echoed Session ID confirms that the
                // server accepted abbreviated resumption. The client MUST
                // abort if that resumed session changes its original EMS state;
                // this is not an ordinary full-handshake fallback.
                if ((tls_io_operation_t::read == opdir) && ticket_candidate && session_id_echoed && (false == ems_matches)) {
                    kv.set(session_tls1_2_ticket_candidate, 0);
                    kv.set(session_tls1_2_ticket_resumed, 0);
                    secrets.assign(tls_secret_t::master, binary_t());
                    secrets.erase(tls_secret_t::tls1_2_resumption_alpn);
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
                    session->reset_session_status();
                    ret = errorcode_t::handshake_failure;
                    __leave2_trace(ret);
                }

                bool accepted =
                    ticket_candidate && session_id_echoed && alpn_matches && ems_matches && etm_matches && (ticket_cipher_suite == protection.get_cipher_suite());
                kv.set(session_tls1_2_ticket_resumed, accepted ? 1 : 0);
                if (false == accepted) {
                    kv.set(session_tls1_2_ticket_candidate, 0);
                    secrets.assign(tls_secret_t::master, binary_t());
                }
                secrets.erase(tls_secret_t::tls1_2_resumption_alpn);
            } else {
                // RFC 8446 uses PSK identities, not the TLS 1.2 SessionTicket
                // extension, for TLS 1.3 resumption.
                kv.set(session_tls1_2_ticket_candidate, 0);
                kv.set(session_tls1_2_ticket_resumed, 0);
                secrets.assign(tls_secret_t::master, binary_t());
            }
        }

        {
            // calculates the hash of all handshake messages to this point (ClientHello and ServerHello).
            binary_t hello_hash;
            switch (protection.get_flow()) {
                case tls_flow_t::one_rtt: {
                    protection.reset_transcript_hash(session);

                    const binary_t& client_hello = secrets.get(tls_secret_t::client_hello);
                    ret = protection.update_transcript_hash(session, client_hello.data(), client_hello.size());  // client_hello
                    if (errorcode_t::success != ret) {
                        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::internal_error);
                        session->reset_session_status();
                        __leave2_trace(ret);
                    }
                } break;
                case tls_flow_t::renegotiation: {
                    // RFC 5746 starts a fresh handshake transcript while the
                    // old directional record states remain active until CCS.
                    protection.reset_transcript_hash(session);
                    const binary_t& client_hello = secrets.get(tls_secret_t::client_hello);
                    ret = protection.update_transcript_hash(session, client_hello.data(), client_hello.size());
                    if (errorcode_t::success != ret) {
                        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::internal_error);
                        session->reset_session_status();
                        __leave2_trace(ret);
                    }
                } break;
                case tls_flow_t::zero_rtt:
                case tls_flow_t::hello_retry_request: {
                    if (server_hello_is_hrr) {
                        protection.set_flow(tls_flow_t::hello_retry_request);
                    } else if (server_selected_psk) {
                        bool after_hrr = (tls_flow_t::hello_retry_request == original_flow);
                        // RFC 8446 4.2.10: early_data is not permitted after
                        // HelloRetryRequest, even when the final ServerHello
                        // selects the same PSK.
                        protection.set_flow((false == after_hrr) ? tls_flow_t::zero_rtt : tls_flow_t::one_rtt);
                        if (false == after_hrr) {
                            // Before ServerHello, the PSK transcript may have
                            // been initialized with identity zero's hash (client)
                            // or the selected credential hash (server). The
                            // negotiated suite is authoritative now: rebuild
                            // ClientHello under its hash before appending SH.
                            protection.reset_transcript_hash(session);
                            const binary_t& client_hello = secrets.get(tls_secret_t::client_hello);
                            ret = protection.update_transcript_hash(session, client_hello.data(), client_hello.size());
                            if (errorcode_t::success != ret) {
                                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::internal_error);
                                session->reset_session_status();
                                __leave2_trace(ret);
                            }
                        }
                    } else if (tls_flow_t::zero_rtt == protection.get_flow()) {
                        protection.set_flow(tls_flow_t::one_rtt);
                    }
                    // For a final ServerHello after HRR without PSK, retain
                    // hello_retry_request through calc() to preserve transcript
                    // hashing and use the zero-PSK early secret.

                    auto session_version = kv.get(session_tls_version);
                    auto version = protection.get_tls_version();

                    bool downgrade = (session_type_t::dtls == session_type) ? (session_version < version) : (session_version > version);
                    if (downgrade) {
                        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::protocol_version);
                        session->reset_session_status();
                        ret = errorcode_t::handshake_failure;
                    }
                } break;
                default:
                    break;
            }
            if (errorcode_t::success != ret) {
                __leave2_trace(ret);
            }

            ret = protection.calc_transcript_hash(session, stream + hspos, size_header_body, hello_hash);  // server_hello
            if (errorcode_t::success != ret) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::internal_error);
                session->reset_session_status();
                // An unusable locally configured cipher suite can prevent
                // transcript-hash initialization before key-schedule processing.
                if ((errorcode_t::not_supported == ret) || (errorcode_t::not_ready == ret)) {
                    ret = errorcode_t::internal_error;
                }
                __leave2_trace(ret);
            }

            auto test = protection.calc(session, tls_handshake_type_t::server_hello, dir);
            if ((errorcode_t::success != test) && (errorcode_t::warn_retry != test)) {
                // A local ServerHello key-schedule failure is terminal. Do not
                // continue into HRR pending-record processing, which could
                // otherwise overwrite the original error with success.
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::internal_error);
                session->reset_session_status();
                // An unsupported locally selected cipher suite is not a
                // peer-facing TLS alert description. Report the RFC alert's
                // corresponding local failure instead of leaking not_supported.
                if ((errorcode_t::not_supported == test) || (errorcode_t::not_ready == test)) {
                    ret = errorcode_t::internal_error;
                } else {
                    ret = test;
                }
                __leave2_trace(ret);
            }

            // TLS 1.2 abbreviated handshakes omit ClientKeyExchange. Reuse
            // the authenticated ticket Master Secret to derive the record
            // key block at the ServerHello boundary instead.
            if ((errorcode_t::success == test) && protection.is_kindof_tls1_2() && (0 != kv.get(session_tls1_2_ticket_resumed))) {
                bool previous_pre_master_secret = protection.use_pre_master_secret();
                protection.use_pre_master_secret(true);
                ret = protection.calc(session, tls_handshake_type_t::client_key_exchange, dir);
                protection.use_pre_master_secret(previous_pre_master_secret);
                if (errorcode_t::success != ret) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::internal_error);
                    session->reset_session_status();
                    __leave2_trace(ret);
                }
                session->update_session_status(session_status_server_key_exchange);
                session->update_session_status(session_status_client_key_exchange);
            }
            if ((errorcode_t::success == test) && (tls_flow_t::hello_retry_request == protection.get_flow()) && (false == server_hello_is_hrr) &&
                (false == server_selected_psk)) {
                protection.set_flow(tls_flow_t::one_rtt);
            }

            if ((errorcode_t::success == test) && (from_server == dir) && (tls_io_operation_t::write == opdir) && protection.is_kindof_tls1_3() &&
                (false == server_hello_is_hrr) && (tls_flow_t::zero_rtt == protection.get_flow())) {
                const auto& early_state = session->get_session_info(from_server).get_keyvalue();
                if ((0 != early_state.get(session_early_data_offered)) && (0 == early_state.get(session_early_data_limit))) {
                    // The server already knows 0-RTT is ineligible (e.g. the
                    // selected PSK was not identity zero or its parameters
                    // differ). Switch to handshake keys immediately so
                    // rejected records can be trial-decrypted after ServerHello.
                    protection.set_flow(tls_flow_t::one_rtt);
                }
            }

            // Do not advance either handshake cursor when key-schedule
            // calculation failed. warn_retry is different: it is the expected
            // signal that this ServerHello must be converted into HRR.
            if ((errorcode_t::success == test) || (errorcode_t::warn_retry == test)) {
                session->get_session_info(dir).set_status(get_type());
                session->get_session_info(from_client).set_status(get_type());
            }

            if (errorcode_t::warn_retry == test) {
                if (errorcode_t::warn_retry == ret) {
#if defined DEBUG
                    if (istraceable(trace_category_t::trace_category_net)) {
                        // CLIENT_RANDOM
                        trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_protection,
                                          [&](basic_stream& dbs) -> void { dbs.println("* " ANSI_ESCAPE "1;33mHelloRetryRequest" ANSI_ESCAPE "0m"); });
                    }
#endif
                }

                // if warn_retry, do HRR

                // RFC 8446 2.1
                // If the client has not provided a sufficient "key_share" extension, the server corrects the mismatch with a
                // HelloRetryRequest and the client needs to restart the handshake with an appropriate "key_share" extension.

                protection.set_flow(tls_flow_t::hello_retry_request);
                if (tls_io_operation_t::read == opdir) {
                    // ClientHello2 is sent in a plaintext Handshake record.
                    // The client may still have 0-RTT write protection enabled
                    // for the client-to-server direction after ClientHello1.
                    // Retire that protection when HRR is accepted; early data
                    // is rejected and cannot continue past HelloRetryRequest.
                    session->get_session_info(from_client).reset_protection();
                    uint32 status = session->get_session_status();
                    if (session_status_hello_retry_request & status) {
                        // RFC 8446 4.1.4.  Hello Retry Request
                        // If a client receives a second HelloRetryRequest in the same connection
                        // (i.e., where the ClientHello was itself in response to a HelloRetryRequest),
                        // it MUST abort the handshake with an "unexpected_message" alert.
                        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
                        session->reset_session_status();
                        ret = errorcode_t::handshake_failure;
                        __leave2_trace(ret);
                        // Leaving this entirely to the client is problematic.
                        // However, defensive handling on the server is also difficult to standardize,
                        // as the TLS specification does not define how a server should handle an attempt to generate a second HelloRetryRequest.
                    }
                }
                session->update_session_status(session_status_hello_retry_request);

                session->clear_session_status(session_status_client_hello);

                /**
                 *    RFC 8446 4.4.1.  The Transcript Hash
                 *
                 *       As an exception to this general rule, when the server responds to a
                 *       ClientHello with a HelloRetryRequest, the value of ClientHello1 is
                 *       replaced with a special synthetic handshake message of handshake type
                 *       "message_hash" containing Hash(ClientHello1).  I.e.,
                 *
                 *       Transcript-Hash(ClientHello1, HelloRetryRequest, ... Mn) =
                 *           Hash(message_hash ||        // Handshake type
                 *                00 00 Hash.length  ||  // Handshake message length (bytes)
                 *                Hash(ClientHello1) ||  // Hash of ClientHello1
                 *                HelloRetryRequest  || ... || Mn)
                 */

                binary_t handshake_hash;

                protection.reset_transcript_hash(session);

                // client_hello
                const binary_t& client_hello = secrets.get(tls_secret_t::client_hello);
                protection.calc_transcript_hash(session, client_hello.data(), client_hello.size(), handshake_hash);
                uint32 hashsize = t_narrow_cast(handshake_hash.size());
                // uint8(FE) || uint24(hash.size) || hash
                binary_t synthetic_handshake_message;
                synthetic_handshake_message << uint8(tls_handshake_type_t::message_hash)  //
                                            << uint24_t(hashsize)                         //
                                            << handshake_hash;

                // RFC 9846 4.2.11.2: the synthetic message_hash payload uses
                // the HRR-selected suite hash, while the outer binder transcript
                // may need to be hashed with the PSK's associated hash. Preserve
                // the canonical transcript prefix so calc_context_hash() can
                // rebuild it with the requested algorithm.
                binary_t binder_transcript_prefix = synthetic_handshake_message;
                const byte_t* hrr_message = stream + hspos;
                if (protection.is_kindof_dtls()) {
                    // Keep the TLS-style handshake header and body, excluding
                    // DTLS 1.3 message_seq / fragment_offset / fragment_length.
                    constexpr size_t offset_reconstruction = 12;
                    binder_transcript_prefix.insert(binder_transcript_prefix.end(), hrr_message, hrr_message + sizeof(tls_handshake_t));
                    if (size_header_body > offset_reconstruction) {
                        binder_transcript_prefix.insert(binder_transcript_prefix.end(), hrr_message + offset_reconstruction, hrr_message + size_header_body);
                    }
                } else {
                    binder_transcript_prefix.insert(binder_transcript_prefix.end(), hrr_message, hrr_message + size_header_body);
                }
                secrets.assign(tls_secret_t::hello_retry_request_transcript_prefix, std::move(binder_transcript_prefix));

                protection.reset_transcript_hash(session);

                protection.update_transcript_hash(session, synthetic_handshake_message.data(), synthetic_handshake_message.size());

                // server_hello
                protection.calc_transcript_hash(session, stream + hspos, size_header_body, hello_hash);

                secrets.erase(tls_secret_t::client_hello);
            } else {
                ret = test;
                activate_tls13_protection = (errorcode_t::success == test) && (session_type_t::tls == session_type) && protection.is_kindof_tls1_3();
            }
        }
        if ((session_type_t::quic == session_type) || (session_type_t::quic2 == session_type)) {
            session->reset_recordno(from_server);
        }

        kv.set(session_tls_version, protection.get_tls_version());
        // A failed key-schedule calculation must not commit ServerHello to
        // the aggregate handshake status. HRR's warn_retry is a valid
        // ServerHello outcome and continues through the normal status path.
        if ((errorcode_t::success == ret) || (errorcode_t::warn_retry == ret)) {
            session->update_session_status(session_status_server_hello);
        }
        if ((tls_flow_t::hello_retry_request == protection.get_flow()) && (from_server == dir) && (tls_io_operation_t::write == opdir) &&
            (session_type_t::tls == session_type) && (0 != session->get_session_info(from_server).get_keyvalue().get(session_early_data_offered_initial))) {
            // HRR irrevocably rejects 0-RTT. Drain ClientHello1's already-buffered
            // application_data records now, while the HRR flow tells the record
            // reader to skip their external application_data content type.
            ret = session->get_secure_prosumer()->resume_pending_records(session, from_client);
        }
        if (activate_tls13_protection) {
            // Defer activation until the containing ServerHello record has been read/written.
            // On write, this keeps ServerHello itself in the clear; on read, it activates
            // the handshake traffic keys before the next record is processed.
            session->schedule(this);
        }
        if ((errorcode_t::success == ret || errorcode_t::warn_retry == ret) && (from_server == dir) && (session_type_t::tls == session_type) &&
            protection.is_kindof_tls1_3()) {
            auto cookie_extension = static_cast<tls_extension_cookie*>(get_extensions().get(tls_extension_type_t::cookie));
            if (server_hello_is_hrr && (nullptr != cookie_extension)) {
                secrets.assign(tls_secret_t::tls13_hrr_cookie, cookie_extension->get_cookie());
            } else {
                // No Cookie in this HRR, or a final ServerHello: do not carry
                // an earlier retry token into another ClientHello.
                secrets.erase_secure(tls_secret_t::tls13_hrr_cookie);
            }
        }
    }
    __finally2 {
        // A valid HRR is a non-fatal retry result; every other failed
        // ServerHello must discard provisional PSK state.
        if ((from_server == dir) && (errorcode_t::success != ret) && (errorcode_t::warn_retry != ret)) {
            auto session = get_session();
            rollback_server_hello_psk_state(session, original_flow);
            if (_server_hello_state_snapshot) {
                auto& protection = session->get_tls_protection();
                protection.set_tls_version(_original_tls_version);
                protection.set_cipher_suite(_original_cipher_suite);
                session->get_keyvalue().set(session_tls_version, _original_session_tls_version);
                _server_hello_state_snapshot = false;
            }
        } else if ((from_server == dir) && ((errorcode_t::success == ret) || (errorcode_t::warn_retry == ret))) {
            _server_hello_state_snapshot = false;
        }
    }
    if ((errorcode_t::success == ret) && (from_server == dir) && (session_type_t::tls == get_session()->get_type()) &&
        get_session()->get_tls_protection().is_kindof_tls1_2()) {
        get_session()->get_keyvalue().set(session_tls12_status_response_received, 0);
        get_session()->get_keyvalue().set(session_tls12_status_response_pending, 0);
        get_session()->get_keyvalue().set(session_tls12_status_request_acknowledged, nullptr != get_extensions().get(tls_extension_type_t::status_request) ? 1 : 0);
    }
    return ret;
}

void tls_handshake_server_hello::run_scheduled(tls_direction_t dir) {
    (void)dir;
    auto session = get_session();
    auto& protection = session->get_tls_protection();
    if ((session_type_t::tls != session->get_type()) || (false == protection.is_kindof_tls1_3()) || (tls_flow_t::hello_retry_request == protection.get_flow())) {
        return;
    }

    // TLS 1.3 handshake traffic keys become active after ServerHello, independently
    // of the optional compatibility ChangeCipherSpec record. In 0-RTT, however,
    // the client direction may still be using its early traffic key until
    // EndOfEarlyData; preserve that direction's protection and sequence number.
    auto& client_info = session->get_session_info(from_client);
    bool client_early_data_active = (tls_flow_t::zero_rtt == protection.get_flow()) && client_info.apply_protection();
    if (false == client_early_data_active) {
        client_info.begin_protection();
        session->reset_recordno(from_client);
    }
    auto& server_info = session->get_session_info(from_server);
    server_info.begin_protection();
    session->reset_recordno(from_server);
}

return_t tls_handshake_server_hello::do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    tls_flow_t original_flow = tls_flow_t::one_rtt;
    __try2 {
        if (nullptr == stream) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        {
            /* RFC 8446 4.1.3.  Server Hello */

            tls_advisor* tlsadvisor = tls_advisor::get_instance();
            auto session = get_session();
            auto& protection = session->get_tls_protection();
            original_flow = protection.get_flow();
            auto& secrets = protection.get_secrets();
            auto& kv = session->get_keyvalue();
            if ((from_server == dir) && (false == _server_hello_state_snapshot)) {
                _original_tls_version = protection.get_tls_version();
                _original_cipher_suite = protection.get_cipher_suite();
                _original_session_tls_version = session->get_keyvalue().get(session_tls_version);
                _server_hello_state_snapshot = true;
            }
            const size_t body_end = offsetof_body() + get_body_size();
            if ((body_end > size) || (pos > body_end)) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                session->reset_session_status();
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }
            if ((from_server == dir) && protection.is_kindof_tls1_2() && (tls_flow_t::renegotiation == protection.get_flow())) {
                // The peer has accepted the renegotiation by sending ServerHello.
                // Retire the previous negotiated ALPN/record-size values now,
                // rather than before ClientHello, so no_renegotiation can
                // preserve the still-active connection.
                secrets.assign(tls_secret_t::alpn, binary_t());
                session->get_session_info(from_client).get_keyvalue().set(session_record_size_limit, 0);
                session->get_session_info(from_server).get_keyvalue().set(session_record_size_limit, 0);
                kv.set(session_tls1_2_ticket_resumed, 0);
            }
            auto legacy_version = protection.get_lagacy_version();
            uint16 version = 0;

            binary_t random;
            binary_t session_id;
            // uint8 session_ids = 0;
            uint16 cipher_suite = 0;
            uint8 compression_method = 0;
            uint16 extension_len = 0;

            binary_t bin_server_hello;

            {
                payload pl;
                pl << new payload_member(uint16(0), true, constexpr_version)       //
                   << new payload_member(binary_t(), constexpr_random)             //
                   << new payload_member(uint8(0), constexpr_session_id_len)       //
                   << new payload_member(binary_t(), constexpr_session_id)         //
                   << new payload_member(uint16(0), true, constexpr_cipher_suite)  //
                   << new payload_member(uint8(0), constexpr_compression_method);  //

                pl.set_group(constexpr_group_dtls, tlsadvisor->is_kindof_dtls(legacy_version));

                pl.reserve(constexpr_random, 32);
                pl.set_reference_value(constexpr_session_id, constexpr_session_id_len);
                ret = pl.read(stream, body_end, pos);
                if (errorcode_t::success != ret) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                    session->reset_session_status();
                    ret = errorcode_t::bad_format;
                    __leave2_trace(ret);
                }

                // RFC 8446 4.1.1.  Cryptographic Negotiation
                // If PSK is being used, ... "pre_shared_key" extension indicating the selected key
                // When (EC)DHE is in use, ... "key_share" extension
                // When authenticating via a certificate, ... Certificate (Section 4.4.2) and CertificateVerify (Section 4.4.3)

                version = pl.t_value_of<uint16>(constexpr_version);

                pl.get_binary(constexpr_random, random);
                // Make the parsed Random available to extension codecs; Cookie must
                // distinguish the fixed HelloRetryRequest Random before parsing its body.
                _random = random;

                // RFC 8446 4.1.4: a second HelloRetryRequest is forbidden.
                // Check the fixed HRR random before parsing extensions: an invalid
                // key_share in the second HRR must not mask the required alert.
                if (is_hello_retry_request_random(random) && (session_status_hello_retry_request & session->get_session_status())) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
                    session->reset_session_status();
                    ret = errorcode_t::handshake_failure;
                    __leave2_trace(ret);
                }

                // session_ids = pl.t_value_of<uint8>(constexpr_session_id_len);
                pl.get_binary(constexpr_session_id, session_id);
                if (session_id.size() > 32) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                    session->reset_session_status();
                    ret = errorcode_t::bad_format;
                    __leave2_trace(ret);
                }
                _session_id = session_id;
                cipher_suite = pl.t_value_of<uint16>(constexpr_cipher_suite);
                // RFC 8446 4.1.4: a final ServerHello after HRR MUST retain
                // the exact cipher suite selected by the HelloRetryRequest.
                if ((tls_flow_t::hello_retry_request == protection.get_flow()) && (false == is_hello_retry_request_random(random)) &&
                    (cipher_suite != protection.get_cipher_suite())) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                    session->reset_session_status();
                    ret = errorcode_t::handshake_failure;
                    __leave2_trace(ret);
                }
                compression_method = pl.t_value_of<uint8>(constexpr_compression_method);
                _compression_method = compression_method;
            }

            // RFC 5246 7.4.1.3: this implementation offered only
            // CompressionMethod.null(0), so any other peer selection is
            // an unoffered compression method.
            if (0 != compression_method) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }

            // RFC 5246 7.4.1.3: ServerHello extensions are optional. Detect
            // the field from bytes remaining after compression_method; when
            // present, a zero-length vector is valid.
            if (pos < body_end) {
                if (body_end - pos < sizeof(uint16)) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                    session->reset_session_status();
                    ret = errorcode_t::bad_format;
                    __leave2_trace(ret);
                }
                extension_len = t_binary_to_integer<uint16>(stream + pos, sizeof(uint16));
                pos += sizeof(uint16);
                if (extension_len != body_end - pos) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                    session->reset_session_status();
                    ret = errorcode_t::bad_format;
                    __leave2_trace(ret);
                }
            }

            t_enum_type<tls_version_t> etversion(version);

#if defined DEBUG
            if (istraceable(trace_category_t::trace_category_net)) {
                trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
                    dbs.autoindent(1);
                    dbs.println(" > %s 0x%04x (%s)", constexpr_version, etversion, tlsadvisor->nameof_tls_version(etversion).c_str());
                    dbs.println(" > %s", constexpr_random);
                    if (random.size()) {
                        // dump_memory(random, s, 16, 3, 0x0, dump_notrunc);
                        dbs.println("   %s", base16_encode(random).c_str());
                    }
                    dbs.println(" > %s", constexpr_session_id);
                    if (session_id.size()) {
                        dbs.println("   %s", base16_encode(session_id).c_str());
                    }
                    dbs.println(" > %s 0x%04x %s", constexpr_cipher_suite, cipher_suite, tlsadvisor->nameof_tls_cipher_suite(cipher_suite).c_str());
                    dbs.println(" > %s %i %s", constexpr_compression_method, compression_method, tlsadvisor->nameof_compression_method(compression_method).c_str());
                    dbs.println(" > %s 0x%02x(%i)", constexpr_extension_len, extension_len, extension_len);
                    dbs.autoindent(0);
                });
            }
#endif

            if ((pos > body_end) || (extension_len != (body_end - pos))) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                session->reset_session_status();
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }

            // TLS 1.2 ServerHello may omit extensions entirely. In
            // particular, RFC 5746 permits a server that did not negotiate
            // secure renegotiation to omit renegotiation_info on the initial
            // handshake. A zero-length extension vector is therefore valid.
            // This marker describes only the current ServerHello. session_hrr retains
            // the selected group across HRR and ClientHello2 processing.
            session->get_session_info(from_server).get_keyvalue().set(session_hrr_key_share_group_only, 0);
            if (0 != extension_len) {
                ret = get_extensions().read(this, dir, stream, body_end, pos);
                if (errorcode_t::no_more == ret) {
                    // The ServerHello body is already complete and bounded by
                    // body_end. A short trailing extension header is malformed
                    // wire input, not an incomplete transport fragment.
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                    session->reset_session_status();
                    ret = errorcode_t::bad_format;
                    __leave2_trace(ret);
                }
                if (errorcode_t::success != ret) {
                    __leave2_trace(ret);
                }
            }
            if (pos != body_end) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                session->reset_session_status();
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }

            // RFC 8446 4.1.3-4.1.4: the fixed Random distinguishes a
            // HelloRetryRequest from a final ServerHello. The key_share
            // extension uses a different wire shape in each message.
            auto key_share_extension = get_extensions().get(tls_extension_type_t::key_share);
            bool hrr_random = is_hello_retry_request_random(random);
            bool hrr_key_share = (0 != session->get_session_info(from_server).get_keyvalue().get(session_hrr_key_share_group_only));
            if ((key_share_extension && (hrr_random != hrr_key_share)) || (!key_share_extension && hrr_key_share)) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }

            // RFC 5246 §7.4.1.4: a TLS 1.2 ServerHello may only contain
            // extension types offered in the corresponding ClientHello. The
            // RFC 5746 SCSV exception is already represented in the retained
            // offer set as an allowed renegotiation_info response.
            if ((session_type_t::tls == session->get_type()) && (tls1_2 == static_cast<tls_version_t>(version)) &&
                (nullptr == get_extensions().get(tls_extension_type_t::supported_versions))) {
                auto& client_hello_offer = protection.get_protection_context();
                if (client_hello_offer.has_client_hello_extension_offer()) {
                    bool unoffered_extension = false;
                    get_extensions().for_each([&](tls_extension* extension) -> return_t {
                        if (extension && (false == client_hello_offer.is_client_hello_extension_type_offered(static_cast<uint16>(extension->get_type())))) {
                            unoffered_extension = true;
                        }
                        return errorcode_t::success;
                    });
                    if (unoffered_extension) {
                        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unsupported_extension);
                        session->reset_session_status();
                        ret = errorcode_t::handshake_failure;
                        __leave2_trace(ret);
                    }
                }
            }

            // RFC 8449: TLS 1.3 carries record_size_limit in EncryptedExtensions, not ServerHello.
            if (get_extensions().get(tls_extension_type_t::record_size_limit) && get_extensions().get(tls_extension_type_t::supported_versions) &&
                session->get_tls_protection().is_kindof_tls1_3()) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }

            // encrypt_then_mac
            {
                auto request_etm = kv.get(session_encrypt_then_mac);
                auto ext_etm = get_extensions().get(tls_extension_type_t::encrypt_then_mac);
                if (request_etm) {
                    // client_hello.get_extensions.has(etm extension) && server_hello.get_extensions.has(etm extension)
                    session->get_keyvalue().set(session_encrypt_then_mac, (request_etm && ext_etm) ? 1 : 0);
                } else {
                    if (ext_etm) {
                        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
                        session->reset_session_status();
                        ret = errorcode_t::handshake_failure;
                        __leave2_trace(ret);
                    }
                }
            }
            // extended master secret
            {
                auto request_ems = kv.get(session_extended_master_secret);
                auto ext_ems = get_extensions().get(tls_extension_type_t::extended_master_secret);
                if (request_ems) {
                    // client_hello.get_extensions.has(ems extension) && server_hello.get_extensions.has(ems extension)
                    session->get_keyvalue().set(session_extended_master_secret, (request_ems && ext_ems) ? 1 : 0);
                } else {
                    if (ext_ems) {
                        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
                        session->reset_session_status();
                        ret = errorcode_t::handshake_failure;
                        __leave2_trace(ret);
                    }
                }
            }

            // RFC 5246 §7.4.1.3 and RFC 8446: the selected ServerHello
            // cipher suite must be present in the corresponding ClientHello offer.
            {
                if (false == server_hello_cipher_suite_offered(session, cipher_suite)) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                    session->reset_session_status();
                    ret = errorcode_t::handshake_failure;
                    __leave2_trace(ret);
                }
            }

            // cipher_suite
            ret = set_cipher_suite(cipher_suite);
            if (errorcode_t::success != ret) {
                // A peer-selected suite that cannot be resolved or enabled
                // must not be silently replaced by the session's prior suite.
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }

            // server_key_update
            secrets.assign(tls_secret_t::server_hello_random, std::move(random));

            _version = etversion;
        }
    }
    __finally2 {
        if ((from_server == dir) && (errorcode_t::success != ret) && (errorcode_t::no_more != ret)) {
            auto session = get_session();
            rollback_server_hello_psk_state(session, original_flow);
            if (_server_hello_state_snapshot) {
                auto& protection = session->get_tls_protection();
                protection.set_tls_version(_original_tls_version);
                protection.set_cipher_suite(_original_cipher_suite);
                session->get_keyvalue().set(session_tls_version, _original_session_tls_version);
                _server_hello_state_snapshot = false;
            }
        }
    }
    return ret;
}

return_t tls_handshake_server_hello::do_write_body(tls_direction_t dir, binary_t& bin) {
    return_t ret = errorcode_t::success;
    tls_flow_t original_flow = tls_flow_t::one_rtt;
    tls_advisor* tlsadvisor = tls_advisor::get_instance();
    __try2 {
        auto session = get_session();
        auto& protection = session->get_tls_protection();
        original_flow = protection.get_flow();
        auto& secrets = protection.get_secrets();
        auto& kv = session->get_keyvalue();
        auto legacy_version = protection.get_lagacy_version();
        auto cs = get_cipher_suite();
        auto hint = tlsadvisor->hintof_cipher_suite(cs);
        // Defense in depth for callers that set protection state without using set_cipher_suite().
        if (tlsadvisor->is_rfc10015_rsa_cipher_suite(cs) || tlsadvisor->is_rfc10015_static_ecdh_cipher_suite(cs) || is_rfc10015_ffdh_cipher_suite(hint)) {
            ret = errorcode_t::bad_request;
            __leave2;
        }
        if (protection.is_kindof_tls1_3() && get_extensions().get(tls_extension_type_t::renegotiation_info)) {
            ret = errorcode_t::bad_request;
            __leave2;
        }

        // RFC 5077 §3.2: acknowledge a ClientHello SessionTicket offer
        // with an empty ServerHello extension. This only negotiates ticket
        // support; issuance and resumption state are handled separately.
        if ((nullptr != hint) && (tls1_2 == hint->spec) && (0 != kv.get(session_client_session_ticket_offered)) &&
            (false == secrets.get(tls_secret_t::new_session_ticket).empty()) && (nullptr == get_extensions().get(tls_extension_type_t::session_ticket))) {
            get_extensions().add(tls_extension_type_t::session_ticket, dir, this, nullptr);
        }

        // RFC 6066 §8: acknowledge status_request only when the client offered
        // it and this session has an application-provided OCSP response to staple.
        if ((nullptr != hint) && (tls1_2 == hint->spec) && (0 == session->get_keyvalue().get(session_tls1_2_ticket_resumed))) {
            auto& client_hello_offer = protection.get_protection_context();
            bool status_request_offered = client_hello_offer.has_client_hello_extension_offer() &&
                                          client_hello_offer.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::status_request));
            bool has_local_response = false == session->get_local_ocsp_response().empty();
            auto status_request = get_extensions().get(tls_extension_type_t::status_request);
            if (status_request && ((false == status_request_offered) || (false == has_local_response))) {
                ret = errorcode_t::bad_request;
                __leave2;
            }
            if (status_request_offered && has_local_response && (nullptr == status_request)) {
                get_extensions().add(tls_extension_type_t::status_request, dir, this, nullptr);
                ret = get_extensions().get_returncode();
                if (errorcode_t::success != ret) {
                    __leave2;
                }
            }
        } else if (get_extensions().get(tls_extension_type_t::status_request)) {
            ret = errorcode_t::bad_request;
            __leave2;
        }

        // RFC 5246 §7.4.1.3 and RFC 8446: never emit a cipher suite
        // that was not offered by the peer's corresponding ClientHello.
        {
            if (false == server_hello_cipher_suite_offered(session, cs)) {
                ret = errorcode_t::bad_request;
                __leave2;
            }
        }

        // RFC 8446 4.2.9 and 4.2.11: enforce the server-side selection
        // before serializing a ServerHello. The client performs the same
        // checks on receipt, but that cannot prevent this server from emitting
        // a selection that its peer did not offer.
        if (get_extensions().get(tls_extension_type_t::psk_key_exchange_modes)) {
            ret = errorcode_t::bad_request;
            __leave2;
        }
        auto ext_selected_psk = get_extensions().get(tls_extension_type_t::pre_shared_key);
        auto ext_cert_with_extern_psk = get_extensions().get(tls_extension_type_t::cert_with_extern_psk);
        if (ext_cert_with_extern_psk) {
            bool cert_with_extern_psk_offered = (0 != kv.get(session_client_cert_with_extern_psk_offered));
            bool server_has_key_share = (nullptr != get_extensions().get(tls_extension_type_t::key_share));
            bool offered_psk_dhe_ke = (0 != kv.get(session_client_psk_modes_present)) && (0 != (kv.get(session_client_psk_modes) & (1u << 1)));
            bool external_psk_selected =
                (nullptr != ext_selected_psk) && (0 == kv.get(session_server_psk_is_resumption)) && (0xffff != kv.get(session_server_psk_selected_identity));
            bool acknowledgement_valid = protection.is_kindof_tls1_3() && (false == is_hello_retry_request_random(_random)) && cert_with_extern_psk_offered &&
                                         external_psk_selected && server_has_key_share && offered_psk_dhe_ke;
            if (false == acknowledgement_valid) {
                ret = errorcode_t::bad_request;
                __leave2;
            }
        }
        if (ext_selected_psk) {
            if ((false == protection.is_kindof_tls1_3()) || is_hello_retry_request_random(_random)) {
                ret = errorcode_t::bad_request;
                __leave2;
            }

            auto selected_psk = static_cast<tls_extension_server_psk*>(ext_selected_psk);
            uint16 offered_identity_count = kv.get(session_client_psk_identity_count);
            uint16 selected_identity = selected_psk->get_selected_identity();
            uint16 validated_identity = t_narrow_cast(kv.get(session_server_psk_selected_identity));
            if ((0 == offered_identity_count) || (selected_identity >= offered_identity_count) || (selected_identity != validated_identity)) {
                ret = errorcode_t::bad_request;
                __leave2;
            }

            uint8 offered_psk_modes = kv.get(session_client_psk_modes);
            bool offered_psk_modes_extension = (0 != kv.get(session_client_psk_modes_present));
            bool server_has_key_share = (nullptr != get_extensions().get(tls_extension_type_t::key_share));
            bool cert_with_extern_psk_offered = (0 != kv.get(session_client_cert_with_extern_psk_offered));
            bool mode_matches = offered_psk_modes_extension;
            if (cert_with_extern_psk_offered) {
                mode_matches = mode_matches && server_has_key_share && (0 != (offered_psk_modes & (1u << 1)));
            } else if (server_has_key_share) {
                mode_matches = mode_matches && (0 != (offered_psk_modes & (1u << 1)));
            } else {
                mode_matches = mode_matches && (0 != (offered_psk_modes & (1u << 0)));
            }
            if ((false == mode_matches)) {
                ret = errorcode_t::bad_request;
                __leave2;
            }

            // The selected PSK's binder hash must match the hash of the
            // cipher suite that this ServerHello will actually negotiate.
            uint16 selected_psk_cipher_suite = t_narrow_cast(kv.get(session_server_psk_cipher_suite));
            const tls_cipher_suite_t* selected_psk_suite = tlsadvisor->hintof_cipher_suite(selected_psk_cipher_suite);
            if ((nullptr == hint) || (tls1_3 != hint->spec) || (nullptr == selected_psk_suite) || (tls1_3 != selected_psk_suite->spec) ||
                (selected_psk_suite->mac != hint->mac)) {
                ret = errorcode_t::bad_request;
                __leave2;
            }
        }

        {
            // encrypt_then_mac
            auto request_etm = kv.get(session_encrypt_then_mac);
            if (request_etm) {
                if (tlsadvisor->is_kindof_cbc(cs)) {
                    auto ext_etm = get_extensions().get(tls_extension_type_t::encrypt_then_mac);
                    if (nullptr == ext_etm) {
                        get_extensions().add(tls_extension_type_t::encrypt_then_mac, dir, this, nullptr);
                    }
                }
            }
            auto ext_etm = get_extensions().get(tls_extension_type_t::encrypt_then_mac);
            // test session_conf_etm && client_hello.get_extensions.has(etm extension) && server_hello.get_extensions.has(etm extension)
            session->get_keyvalue().set(session_encrypt_then_mac, (request_etm && ext_etm) ? 1 : 0);
        }
        {
            // extended master secret
            auto request_ems = kv.get(session_extended_master_secret);
            if (tls1_2 == hint->spec) {
                if (request_ems) {
                    auto ext_ems = get_extensions().get(tls_extension_type_t::extended_master_secret);
                    if (nullptr == ext_ems) {
                        get_extensions().add(tls_extension_type_t::extended_master_secret, dir, this, nullptr);
                    }
                }
            }
            auto ext_ems = get_extensions().get(tls_extension_type_t::extended_master_secret);
            // test session_conf_ems && client_hello.get_extensions.has(ems extension) && server_hello.get_extensions.has(ems extension)
            session->get_keyvalue().set(session_extended_master_secret, (request_ems && ext_ems) ? 1 : 0);
        }
        if (tls1_2 == hint->spec) {
            // RFC 5746: answer the initial ClientHello SCSV or empty extension,
            // and preserve the binding extension on an established secure renegotiation.
            auto ext_renego = get_extensions().get(tls_extension_type_t::renegotiation_info);
            bool secure_renegotiation_offered = (0 != session->get_keyvalue().get(session_tls12_secure_renegotiation_offered));
            if (secure_renegotiation_offered) {
                if (nullptr == ext_renego) {
                    get_extensions().add(tls_extension_type_t::renegotiation_info, dir, this, nullptr);
                }
            } else if (nullptr != ext_renego) {
                ret = errorcode_t::bad_request;
                __leave2;
            }

            // TLS 1.2 server_hello
            // TLS 1.3 encrypted_extensions
            session->select_into_scheduled_extension(&get_extensions(), tls_extension_type_t::alpn, this);
        }

        // RFC 8449: TLS 1.3 record_size_limit responses belong in EncryptedExtensions.
        if (protection.is_kindof_tls1_3() && get_extensions().get(tls_extension_type_t::record_size_limit)) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        binary_t extensions;
        ret = get_extensions().write(dir, extensions);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        // RFC 5246 §7.4.1.4: validate the actual serialized TLS 1.2
        // ServerHello extension set after all automatic response additions.
        // Inspect the local extension buffer before any ServerHello bytes are
        // appended to the caller's output; configured extensions suppressed
        // by the extension writer are therefore not treated as responses.
        if ((session_type_t::tls == session->get_type()) && hint && (tls1_2 == hint->spec)) {
            auto& client_hello_offer = protection.get_protection_context();
            if (client_hello_offer.has_client_hello_extension_offer()) {
                size_t extension_pos = 0;
                bool unoffered_extension = false;
                while (extension_pos < extensions.size()) {
                    if (extensions.size() - extension_pos < 2 * sizeof(uint16)) {
                        ret = errorcode_t::bad_format;
                        __leave2;
                    }
                    uint16 extension_type = t_binary_to_integer<uint16>(extensions.data() + extension_pos, sizeof(uint16));
                    uint16 extension_length = t_binary_to_integer<uint16>(extensions.data() + extension_pos + sizeof(uint16), sizeof(uint16));
                    extension_pos += 2 * sizeof(uint16);
                    if (extension_length > extensions.size() - extension_pos) {
                        ret = errorcode_t::bad_format;
                        __leave2;
                    }
                    if (false == client_hello_offer.is_client_hello_extension_type_offered(extension_type)) {
                        unoffered_extension = true;
                    }
                    extension_pos += extension_length;
                }
                if (unoffered_extension) {
                    ret = errorcode_t::bad_request;
                    __leave2;
                }
            }
        }

        // A resumed TLS 1.2 session retains the ALPN protocol negotiated by
        // the ticket. If this ClientHello negotiates a different protocol,
        // decline resumption and continue with a full handshake.
        if (hint && (tls1_2 == hint->spec) && (0 != kv.get(session_tls1_2_ticket_candidate))) {
            const binary_t& ticket_alpn = secrets.get(tls_secret_t::tls1_2_resumption_alpn);
            const binary_t& selected_alpn = secrets.get(tls_secret_t::alpn);
            bool alpn_matches = (ticket_alpn == selected_alpn);
            bool ems_matches = (kv.get(session_extended_master_secret) == kv.get(session_tls1_2_ticket_ems));
            bool etm_matches = (kv.get(session_encrypt_then_mac) == kv.get(session_tls1_2_ticket_etm));
            if ((false == alpn_matches) || (false == ems_matches) || (false == etm_matches)) {
                kv.set(session_tls1_2_ticket_candidate, 0);
                secrets.assign(tls_secret_t::master, binary_t());
            }
        }

        // RFC 8446
        // If there is no overlap between the received "supported_groups" and the groups supported by the server, then the
        // server MUST abort the handshake with a "handshake_failure" or an "insufficient_security" alert.
        auto ext_sg = get_extensions().get(tls_extension_type_t::supported_groups);
        if (ext_sg) {
            tls_extension_supported_groups* ext_sg_casted = (tls_extension_supported_groups*)ext_sg;
            if (0 == ext_sg_casted->numberof_groups()) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }
        }

        bool ticket_identity_present = (0 != kv.get(session_tls1_2_ticket_identity_present));
        if (hint && (tls1_2 == hint->spec) && ticket_identity_present) {
            bool ticket_candidate = (0 != kv.get(session_tls1_2_ticket_candidate));
            uint16 ticket_cipher_suite = t_narrow_cast(kv.get(session_tls1_2_ticket_cipher_suite));
            const binary_t& client_session_id = secrets.get(tls_secret_t::session_id);
            bool accept_ticket = ticket_candidate && (ticket_cipher_suite == cs) && (false == client_session_id.empty());
            if (accept_ticket) {
                // RFC 5077 §3.4 requires the exact non-empty Session ID echo.
                _session_id = client_session_id;
            } else {
                // A rejected non-empty ticket must not be mistaken for a
                // resumed session by echoing its Session ID.
                _session_id.clear();
                secrets.assign(tls_secret_t::master, binary_t());
                kv.set(session_tls1_2_ticket_candidate, 0);
            }
        } else if (32 != _random.size()) {
            // Preserve the legacy behavior for ordinary (non-ticket) handshakes.
            _session_id = secrets.get(tls_secret_t::session_id);
        }

        uint16 retry_group = t_narrow_cast(session->get_session_info(from_server).get_keyvalue().get(session_hrr));
        auto cookie_extension = get_extensions().get(tls_extension_type_t::cookie);
        auto key_share_extension = get_extensions().get(tls_extension_type_t::key_share);
        if ((nullptr != cookie_extension) && ((from_server != dir) || (session_type_t::tls != session->get_type()) || (false == protection.is_kindof_tls1_3()))) {
            ret = errorcode_t::bad_request;
            __leave2;
        }
        if ((nullptr != cookie_extension) && (nullptr == key_share_extension)) {
            // RFC 9846 permits a Cookie-only HRR. Use a reserved, non-NamedGroup
            // marker so the TLS 1.3 key schedule takes the retry path without
            // attempting to derive a shared secret from ClientHello1.
            constexpr uint16 cookie_only_hrr_marker = 0xffff;
            retry_group = cookie_only_hrr_marker;
            session->get_session_info(from_server).get_keyvalue().set(session_hrr, retry_group);
        } else if ((nullptr != cookie_extension) && (0 == retry_group)) {
            // A Cookie extension cannot be added to an ordinary ServerHello.
            ret = errorcode_t::bad_request;
            __leave2;
        }
        if ((from_server == dir) && protection.is_kindof_tls1_3() && (0 != retry_group)) {
            // RFC 8446 4.1.3: the fixed ServerHello.random identifies HelloRetryRequest.
            static const byte_t hello_retry_request_random[32] = {
                0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
                0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
            };
            _random.assign(hello_retry_request_random, hello_retry_request_random + sizeof(hello_retry_request_random));
        }

        if (32 != _random.size()) {
            openssl_prng prng;
            binary_t random;
            ret = prng.random(random, 32);
            if (errorcode_t::success != ret) {
                __leave2_trace(ret);
            }
            _random = std::move(random);
        }

        // RFC 8446 4.1.3: a server that supports TLS 1.3 marks an initial
        // lower-version ServerHello, independently of the peer's version offer.
        // Renegotiation retains the already-established TLS version.
        if ((session_type_t::tls == session->get_type()) && (tls_flow_t::renegotiation != protection.get_flow()) && (tls1_2 == hint->spec) &&
            local_tls13_supported(tlsadvisor)) {
            static const byte_t downgrade_tls12[8] = {0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01};
            for (size_t i = 0; i < 8; ++i) {
                _random[24 + i] = downgrade_tls12[i];
            }
        }

        // RFC 5246 / RFC 8446: legacy_session_id is limited to 32 bytes.
        if (_session_id.size() > 32) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        {
            payload pl;
            pl << new payload_member(uint16(_version ? _version : legacy_version), true, constexpr_version)  //
               << new payload_member(_random, constexpr_random)                                              //
               << new payload_member(uint8(_session_id.size()), constexpr_session_id_len)                    //
               << new payload_member(_session_id, constexpr_session_id)                                      //
               << new payload_member(uint16(cs), true, constexpr_cipher_suite)                               //
               << new payload_member(uint8(0), constexpr_compression_method)                                 //
               << new payload_member(uint16(extensions.size()), true, constexpr_extension_len);              //

            pl.set_group(constexpr_group_dtls, tlsadvisor->is_kindof_dtls(legacy_version));
            ret = pl.write(bin);
            if (errorcode_t::success != ret) {
                __leave2;
            }
        }

        secrets.assign(tls_secret_t::server_hello_random, _random);  // copy

        binary_append(bin, extensions);

        // The server commits RFC 9973 negotiation only after the final
        // ServerHello has been serialized successfully. The read path commits
        // the peer's acknowledgement independently during postprocessing.
        if (protection.is_kindof_tls1_3()) {
            bool server_hello_is_hrr = (from_server == dir) && (0 != retry_group);
            bool cert_with_extern_psk_acknowledged = (false == server_hello_is_hrr) && (nullptr != get_extensions().get(tls_extension_type_t::cert_with_extern_psk));
            if (false == server_hello_is_hrr) {
                kv.set(session_client_cert_with_extern_psk_negotiated, cert_with_extern_psk_acknowledged ? 1 : 0);
            }
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
                dbs.println("> encrypt_then_mac %i", kv.get(session_encrypt_then_mac) ? 1 : 0);
                dbs.println("> extended master secret %i", kv.get(session_extended_master_secret));
            });
        }
#endif
    }
    __finally2 {
        if ((from_server == dir) && (errorcode_t::success != ret) && (errorcode_t::warn_retry != ret)) {
            auto session = get_session();
            auto& protection = session->get_tls_protection();
            // A failed TLS 1.3 ServerHello must discard provisional PSK state.
            if (protection.is_kindof_tls1_3()) {
                rollback_server_hello_psk_state(session, original_flow);
            }
            // set_cipher_suite() commits the local choice before serialization.
            // Restore the prior negotiated state if serialization fails.
            if (_server_hello_state_snapshot) {
                protection.set_tls_version(_original_tls_version);
                protection.set_cipher_suite(_original_cipher_suite);
                session->get_keyvalue().set(session_tls_version, _original_session_tls_version);
                _server_hello_state_snapshot = false;
            }
        }
    }
    return ret;
}

}  // namespace net
}  // namespace hotplace
