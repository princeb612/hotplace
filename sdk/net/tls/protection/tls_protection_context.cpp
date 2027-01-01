/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_protection_context.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <algorithm>
#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/crypto/advisor/crypto_advisor.hpp>
#include <hotplace/sdk/crypto/basic/evp_pkey.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_protection.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

protection_context::protection_context()
    : _certificate_signature_algorithms_offered(false), _signature_algorithms_offered(false), _client_hello_extension_offer_observed(false), _cipher_suite(0) {}

return_t protection_context::negotiate(tls_session* session, tls_version_t minspec, tls_version_t maxspec, uint16& cs, tls_version_t& tlsver) {
    return_t ret = errorcode_t::success;
    if (session) {
        cs = 0;
        tlsver = tls_version_t{};

        // tls_advisor* tlsadvisor = tls_advisor::get_instance();
        auto& protection = session->get_tls_protection();
        auto& prot_context = protection.get_protection_context();
        auto nego_context = protection.get_protection_context();  // copy

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            auto tlsadvisor = tls_advisor::get_instance();
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_protection, [&](basic_stream& dbs) -> void {
                dbs.println(
                    " > negotiate begin session=%p type=%u version-range=0x%04x..0x%04x offers: versions=%u cipher_suites=%u groups=%u key_shares=%u "
                    "signature_algorithms=%u",
                    static_cast<void*>(session), static_cast<uint32>(session->get_type()), static_cast<uint16>(minspec), static_cast<uint16>(maxspec),
                    static_cast<uint32>(nego_context._supported_versions.size()), static_cast<uint32>(nego_context._cipher_suites.size()),
                    static_cast<uint32>(nego_context._supported_groups.size()), static_cast<uint32>(nego_context._keyshare_groups.size()),
                    static_cast<uint32>(nego_context._signature_algorithms.size()));
                for (const auto& version : nego_context._supported_versions) {
                    dbs.println("   offered supported_version=0x%04x", static_cast<uint16>(version));
                }
                for (const auto& cipher_suite : nego_context._cipher_suites) {
                    auto hint = tlsadvisor->hintof_cipher_suite(cipher_suite);
                    dbs.println("   offered cipher_suite=0x%04x(%u) %s", cipher_suite, cipher_suite, hint ? hint->name_iana : "unknown");
                }
                for (const auto& group : nego_context._supported_groups) {
                    dbs.println("   offered supported_group=0x%04x(%u) %s", static_cast<uint16>(group), static_cast<uint16>(group),
                                tlsadvisor->nameof_group(group).c_str());
                }
                for (const auto& group : nego_context._keyshare_groups) {
                    dbs.println("   offered key_share=0x%04x(%u) %s", static_cast<uint16>(group), static_cast<uint16>(group), tlsadvisor->nameof_group(group).c_str());
                }
            });
        }
#endif

        ret = prot_context.select_from(nego_context, session, minspec, maxspec);

        cs = prot_context.get0_cipher_suite();
        tlsver = prot_context.get0_supported_version();

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            auto tlsadvisor = tls_advisor::get_instance();
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_protection, [&](basic_stream& dbs) -> void {
                dbs.println(" < negotiate end ret=0x%08x cipher_suite=0x%04x(%u) version=0x%04x selected: cipher_suites=%u groups=%u key_shares=%u",
                            static_cast<uint32>(ret), cs, cs, static_cast<uint16>(tlsver), static_cast<uint32>(prot_context._cipher_suites.size()),
                            static_cast<uint32>(prot_context._supported_groups.size()), static_cast<uint32>(prot_context._keyshare_groups.size()));
                for (const auto& group : prot_context._supported_groups) {
                    dbs.println("   selected supported_group=0x%04x(%u) %s", static_cast<uint16>(group), static_cast<uint16>(group),
                                tlsadvisor->nameof_group(group).c_str());
                }
                for (const auto& group : prot_context._keyshare_groups) {
                    dbs.println("   selected key_share=0x%04x(%u) %s", static_cast<uint16>(group), static_cast<uint16>(group), tlsadvisor->nameof_group(group).c_str());
                }
            });
        }
#endif
    } else {
        ret = errorcode_t::invalid_parameter;
#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_protection,
                              [&](basic_stream& dbs) -> void { dbs.println(" < negotiate end ret=0x%08x invalid session", static_cast<uint32>(ret)); });
        }
#endif
    }
    return ret;
}

protection_context& protection_context::add_cipher_suite(uint16 cs) {
    _cipher_suites.push_back(cs);
    return *this;
}

protection_context& protection_context::add_signature_algorithm(tls_sigscheme_t sa) {
    _signature_algorithms.push_back(sa);
    _signature_algorithms_offered = true;
    return *this;
}

protection_context& protection_context::add_certificate_signature_algorithm(tls_sigscheme_t sa) {
    _certificate_signature_algorithms.push_back(sa);
    return *this;
}

protection_context& protection_context::add_certificate_request_certificate_signature_algorithm(tls_sigscheme_t sa) {
    _certificate_request_certificate_signature_algorithms.push_back(sa);
    return *this;
}

protection_context& protection_context::add_supported_group(tls_group_t sg) {
    _supported_groups.push_back(sg);
    return *this;
}

protection_context& protection_context::add_supported_version(tls_version_t sv) {
    _supported_versions.push_back(sv);
    return *this;
}

protection_context& protection_context::add_ec_point_format(uint8 epf) {
    _ec_point_formats.push_back(epf);
    return *this;
}

protection_context& protection_context::add_keyshare_group(tls_group_t group) {
    auto inserted = _keyshare_set.insert(group);
    if (inserted.second) {
        _keyshare_groups.push_back(group);
    }
    return *this;
}

void protection_context::clear_client_hello_extension_offer() {
    _client_hello_extension_types.clear();
    _client_hello_extension_offer_observed = false;
    _client_hello_alpn_protocols.clear();
}

void protection_context::begin_client_hello_extension_offer() {
    clear_client_hello_extension_offer();
    _client_hello_extension_offer_observed = true;
}

protection_context& protection_context::add_client_hello_extension_type(uint16 type) {
    _client_hello_extension_types.insert(type);
    return *this;
}

bool protection_context::is_client_hello_extension_type_offered(uint16 type) const {
    return _client_hello_extension_types.end() != _client_hello_extension_types.find(type);
}

bool protection_context::has_client_hello_extension_offer() const { return _client_hello_extension_offer_observed; }

void protection_context::set_client_hello_alpn_protocols(const binary_t& protocols) { _client_hello_alpn_protocols = protocols; }

const binary_t& protection_context::get_client_hello_alpn_protocols() const { return _client_hello_alpn_protocols; }

void protection_context::clear_cipher_suites() { _cipher_suites.clear(); }

void protection_context::clear_signature_algorithms() {
    _signature_algorithms.clear();
    _signature_algorithms_offered = false;
}

void protection_context::set_signature_algorithms_offered(bool offered) { _signature_algorithms_offered = offered; }

void protection_context::clear_certificate_signature_algorithms() {
    _certificate_signature_algorithms.clear();
    _certificate_signature_algorithms_offered = false;
}

void protection_context::set_certificate_signature_algorithms_offered(bool offered) { _certificate_signature_algorithms_offered = offered; }

void protection_context::add_certificate_request_signature_algorithm(tls_sigscheme_t sa) { _certificate_request_signature_algorithms.push_back(sa); }

void protection_context::clear_certificate_request_signature_algorithms() { _certificate_request_signature_algorithms.clear(); }

void protection_context::clear_certificate_request_certificate_signature_algorithms() { _certificate_request_certificate_signature_algorithms.clear(); }

void protection_context::clear_supported_groups() { _supported_groups.clear(); }

void protection_context::clear_supported_versions() { _supported_versions.clear(); }

void protection_context::clear_ec_point_formats() { _ec_point_formats.clear(); }

void protection_context::clear_keyshare_groups() {
    _keyshare_groups.clear();
    _keyshare_set.clear();
}

void protection_context::for_each_cipher_suites(std::function<void(uint16, bool*)> fn) const {
    bool cont = false;
    for (const auto& item : _cipher_suites) {
        fn(item, &cont);
        if (cont) {
            break;
        }
    }
}

void protection_context::for_each_signature_algorithms(std::function<void(tls_sigscheme_t, bool*)> fn) const {
    if (false == _signature_algorithms_offered) {
        return;
    }
    bool cont = false;
    for (const auto& item : _signature_algorithms) {
        fn(item, &cont);
        if (cont) {
            break;
        }
    }
}

void protection_context::for_each_supported_groups(std::function<void(tls_group_t, bool*)> fn) const {
    bool cont = false;
    for (const auto& item : _supported_groups) {
        fn(item, &cont);
        if (cont) {
            break;
        }
    }
}

void protection_context::for_each_supported_versions(std::function<void(tls_version_t, bool*)> fn) const {
    bool cont = false;
    for (const auto& item : _supported_versions) {
        fn(item, &cont);
        if (cont) {
            break;
        }
    }
}

void protection_context::for_each_ec_point_formats(std::function<void(uint8, bool*)> fn) const {
    bool cont = false;
    for (const auto& item : _ec_point_formats) {
        fn(item, &cont);
        if (cont) {
            break;
        }
    }
}

void protection_context::for_each_keyshare_groups(std::function<void(tls_group_t, bool*)> fn) const {
    bool cont = false;
    for (const auto& item : _keyshare_groups) {
        fn(item, &cont);
        if (cont) {
            break;
        }
    }
}

void protection_context::clear() {
    clear_client_hello_extension_offer();
    clear_cipher_suites();
    clear_signature_algorithms();
    clear_certificate_signature_algorithms();
    clear_certificate_request_signature_algorithms();
    clear_certificate_request_certificate_signature_algorithms();
    clear_supported_groups();
    clear_supported_versions();
    clear_ec_point_formats();
    clear_keyshare_groups();
}

static bool tls12_signature_scheme_compatible(const protection_context& peer, const std::set<std::pair<crypto_kty_t, uint32>>& cert_keys, auth_t auth,
                                              crypto_advisor* advisor, tls_advisor* tlsadvisor, uint16 debug_unsupported_scheme) {
    std::set<crypto_kty_t> auth_key_types;
    tls_sigscheme_t default_scheme = tls_sigscheme_t::unknown;
    switch (auth) {
        case auth_t::rsa:
            auth_key_types.insert(kty_rsa);
            auth_key_types.insert(kty_rsapss);
            default_scheme = tls_sigscheme_t::rsa_pkcs1_sha1;
            break;
        case auth_t::dss:
            auth_key_types.insert(kty_dsa);
            default_scheme = static_cast<tls_sigscheme_t>(0x0202);  // dsa_sha1
            break;
        case auth_t::ecdsa:
            auth_key_types.insert(kty_ec);
            default_scheme = tls_sigscheme_t::ecdsa_sha1;
            break;
        default:
            return true;  // PSK and anonymous suites do not carry a signed ServerKeyExchange.
    }

    if (peer.has_signature_algorithms()) {
        bool compatible = false;
        peer.for_each_signature_algorithms([&](tls_sigscheme_t scheme, bool* stop) -> void {
            for (const auto& cert_key : cert_keys) {
                if (auth_key_types.end() == auth_key_types.find(cert_key.first) || tlsadvisor->is_deprecated_tls12_signature_scheme(scheme)) {
                    continue;
                }
                bool allow_unsupported = (static_cast<uint16>(scheme) == debug_unsupported_scheme);
                if (peer.is_signature_algorithm_compatible(scheme, cert_key.first, cert_key.second, false, allow_unsupported)) {
                    compatible = true;
                    *stop = true;
                    break;
                }
            }
        });
        return compatible;
    }

    if (tlsadvisor->is_deprecated_tls12_signature_scheme(default_scheme)) {
        return false;
    }
    auto default_hint = advisor->hintof_sigscheme(default_scheme);
    if (nullptr == default_hint) {
        return false;
    }
    for (const auto& cert_key : cert_keys) {
        if ((auth_key_types.end() != auth_key_types.find(cert_key.first)) && (default_hint->kty == cert_key.first) &&
            ((0 == default_hint->nid) || (default_hint->nid == cert_key.second))) {
            return true;
        }
    }
    return false;
}

return_t protection_context::select_from(const protection_context& other, tls_session* session, tls_version_t minspec, tls_version_t maxspec) {
    return_t ret = errorcode_t::success;
    __try2 {
        // Keep the corresponding ClientHello offer while replacing the
        // unselected capabilities with the negotiated protection state.
        auto client_hello_extension_types = other._client_hello_extension_types;
        bool client_hello_extension_offer_observed = other._client_hello_extension_offer_observed;
        auto client_hello_alpn_protocols = other._client_hello_alpn_protocols;
        clear();
        _client_hello_extension_types = std::move(client_hello_extension_types);
        _client_hello_extension_offer_observed = client_hello_extension_offer_observed;
        _client_hello_alpn_protocols = std::move(client_hello_alpn_protocols);

        if (nullptr == session) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto session_type = session->get_type();

        // RFC 8996: TLS 1.0/1.1 and the corresponding DTLS 1.0/1.1
        // versions are not eligible for negotiation. Version hints map DTLS
        // wire values to their TLS specification level; keep that mapping
        // separate from the transport-family check below.
        const bool tls_transport = (session_type_t::tls == session_type) || (session_type_t::quic == session_type) || (session_type_t::quic2 == session_type);
        const bool dtls_transport = (session_type_t::dtls == session_type);
        const tls_version_t selection_minspec = ((tls_transport || dtls_transport) && (minspec < tls1_2)) ? tls1_2 : minspec;

        crypto_advisor* advisor = crypto_advisor::get_instance();
        tls_advisor* tlsadvisor = tls_advisor::get_instance();
        auto is_supported_transport_version = [session_type, tlsadvisor](tls_version_t version) -> bool {
            auto hint = tlsadvisor->hintof_tls_version(version);
            if (nullptr == hint || (0 == (hint->support & tls_flag_support))) {
                return false;
            }
            return (session_type_t::dtls == session_type) ? tlsadvisor->is_kindof_dtls(version) : tlsadvisor->is_kindof_tls(version);
        };

        std::set<tls_version_t> clispecs;
        std::set<tls_version_t> specs;
        std::set<crypto_kty_t> certkty_set;
        std::set<std::pair<crypto_kty_t, uint32>> cert_key_set;
        std::map<uint16, std::list<uint16>> cs_map;

        // TLS specification
        for (auto t : other._supported_versions) {
            clispecs.insert((tls_version_t)t);
        }
        for (uint16 t = tls1_0; t <= tls1_3; t++) {
            if ((selection_minspec <= t) && (t <= maxspec)) {
                specs.insert((tls_version_t)t);
            }
        }

        // Distinguish a missing protocol-version intersection from later
        // cipher-suite or authentication negotiation failures. TLS 1.3
        // ClientHello uses supported_versions; legacy ClientHello parsing
        // records legacy_version in the same offer set.
        bool version_overlap = false;
        for (const auto server_version : specs) {
            for (const auto client_version : clispecs) {
                if (is_supported_transport_version(client_version) && tlsadvisor->is_kindof(client_version, server_version)) {
                    version_overlap = true;
                    break;
                }
            }
            if (version_overlap) {
                break;
            }
        }
        if (false == version_overlap) {
            ret = errorcode_t::low_version;
            __leave2_trace(ret);
        }

        {
            // check certificate type(s), see load_certificate
            auto& keys = tlsadvisor->get_certs();
            auto lambda = [&advisor, &certkty_set, &cert_key_set](const crypto_key_object* k, void* param) -> void {
                auto pkey = k->get_pkey();
                hint_advisor_t hint;
                advisor->hintof_pkey(pkey, hint);
                certkty_set.insert(hint.kty);  // EC, RSA, DH, OKP, MLDSA
                cert_key_set.insert(std::make_pair(hint.kty, hint.nid));
#if defined DEBUG
                if (istraceable(trace_category_t::trace_category_net)) {
                    trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_protection, [&](basic_stream& dbs) -> void {
                        std::string wellknown = namesof(&hint);
                        dbs.println(" ! " ANSI_ESCAPE "1;33m#certificate 0x%04x(%04u) %-7s %-5s %s" ANSI_ESCAPE "0m", hint.nid, hint.nid, k->get_desc().get_kid_cstr(),
                                    hint.hint_kty->name, wellknown.c_str());
                    });
                }
#endif
            };
            // Server identity lookup uses only the designated private signing key with signing usage.
            // Apply the same identity filter to both stores before building cipher-suite candidates.
            auto server_signing_key = [&lambda](const crypto_key_object* k, void* param) -> void {
                if (nullptr == k) {
                    return;
                }
                const auto& desc = k->get_desc();
                if ((desc.get_kid_str() != KID_TLS_SERVER_CERTIFICATE_PRIVATE) || (0 == (desc.get_use() & crypto_use_t::use_sig))) {
                    return;
                }
                lambda(k, param);
            };
            auto& local_keys = session->get_tls_protection().get_key();
            local_keys.for_each(server_signing_key);
            keys.for_each(server_signing_key);
        }

        {
            for (const auto& cs : other._cipher_suites) {  // request
                auto hint = tlsadvisor->hintof_cipher_suite(cs);
                const bool rfc10015_transport = (session_type_t::tls == session_type) || (session_type_t::dtls == session_type);
                const bool rfc10015_rsa_suite = rfc10015_transport && tlsadvisor->is_rfc10015_rsa_cipher_suite(cs);
                const bool rfc10015_static_ecdh_suite = rfc10015_transport && tlsadvisor->is_rfc10015_static_ecdh_cipher_suite(cs);
                if (hint && (tls_flag_support & hint->flags) && (false == rfc10015_rsa_suite) && (false == rfc10015_static_ecdh_suite)) {
                    {
                        // enforce minspec~maxspec
                        auto it = specs.find(hint->spec);
                        if (specs.end() == it) {
                            continue;
                        }
                    }
                    if (false == tlsadvisor->test_ciphersuite(cs)) {  // see set_ciphersuites
                        continue;
                    }

                    // RFC 9325 §4.2: a TLS 1.2 CBC suite is eligible only when
                    // the ClientHello offered Encrypt-then-MAC. The ServerHello
                    // path echoes the extension for an eligible CBC selection.
                    if ((session_type_t::tls == session->get_type()) && (tls1_2 == hint->spec) && tlsadvisor->is_kindof_cbc(cs) &&
                        (0 == session->get_keyvalue().get(session_encrypt_then_mac))) {
                        continue;
                    }

                    if (tls1_3 != hint->spec) {
                        if (certkty_set.empty()) {
                            continue;
                        }
                        switch (hint->auth) {
                            case auth_t::rsa: {
                                // Allow RSA-authenticated suites with RSA or RSASSA-PSS certificates.
                                if ((certkty_set.end() == certkty_set.find(kty_rsa)) && (certkty_set.end() == certkty_set.find(kty_rsapss))) {
                                    continue;
                                }
                            } break;
                            case auth_t::dss: {
                                if (certkty_set.end() == certkty_set.find(kty_dsa)) {
                                    continue;
                                }
                            } break;
                            case auth_t::ecdsa: {
                                // allow TLS_ECDHE_ECDSA if EC certificate exist
                                auto iter = certkty_set.find(kty_ec);
                                if (certkty_set.end() == iter) {
                                    continue;
                                }
                            } break;
                            default:
                                break;
                        }
                    }
                    if ((tls1_2 == hint->spec) && ((auth_t::rsa == hint->auth) || (auth_t::dss == hint->auth) || (auth_t::ecdsa == hint->auth))) {
                        if (false == tls12_signature_scheme_compatible(other, cert_key_set, hint->auth, advisor, tlsadvisor,
                                                                       static_cast<uint16>(session->get_keyvalue().get(session_debug_unsupported_signature_scheme)))) {
                            continue;
                        }
                    }
#if defined DEBUG
                    if (istraceable(trace_category_t::trace_category_net)) {
                        trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_protection, [&](basic_stream& dbs) -> void {
                            dbs.println(" ? " ANSI_ESCAPE "1;33m#ciphersuite 0x%04x(%04u) %s" ANSI_ESCAPE "0m", cs, cs, hint->name_iana);
                        });
                    }
#endif
                    cs_map[hint->spec].push_back(cs);
                }
            }
        }

        tls_version_t spec = unknown;
        {
            // A verified external PSK carries a hash constraint before the
            // connection cipher suite is negotiated. Prefer the first
            // ClientHello-offered, locally enabled TLS 1.3 suite recorded for
            // that PSK. Ticket resumption and ordinary handshakes retain the
            // normal peer-offer order; HRR has already fixed the suite.
            const auto& session_keyvalue = session->get_keyvalue();
            const bool external_psk_selected =
                (0xffff != session_keyvalue.get(session_server_psk_selected_identity)) && (0 == session_keyvalue.get(session_server_psk_is_resumption));
            const uint16 external_psk_cipher_suite = t_narrow_cast<uint16>(session_keyvalue.get(session_server_psk_cipher_suite));
            const bool after_hrr = (tls_flow_t::hello_retry_request == session->get_tls_protection().get_flow());

            auto lambda_select_cs = [this, &tlsadvisor, &cs_map, &clispecs, &spec, &is_supported_transport_version, external_psk_selected, external_psk_cipher_suite,
                                     after_hrr](tls_version_t ver) -> bool {
                auto select_suite = [this, &tlsadvisor, &clispecs, &spec, &is_supported_transport_version, ver](uint16 cs) -> bool {
                    auto hint = tlsadvisor->hintof_cipher_suite(cs);
                    spec = ver;
                    bool supported_version = false;
                    for (const auto& t : clispecs) {
                        // Match the selected specification to the peer's
                        // transport-specific version, but never re-enable a
                        // version disabled in the local version-hint table.
                        if (is_supported_transport_version(t) && tlsadvisor->is_kindof(t, ver)) {
                            // RFC 8446 4.2.1. Supported Versions
                            add_supported_version(t);
                            supported_version = true;
                            break;
                        }
                    }
                    if (false == supported_version) {
                        return false;
                    }

                    add_cipher_suite(cs);
                    set_cipher_suite(cs);
#if defined DEBUG
                    if (istraceable(trace_category_t::trace_category_net)) {
                        trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_protection, [&](basic_stream& dbs) -> void {
                            dbs.println(" ! " ANSI_ESCAPE "1;33m#supported version 0x%04x" ANSI_ESCAPE "0m", ver);
                            dbs.println(" ! " ANSI_ESCAPE "1;33m#ciphersuite 0x%04x(%04u) %s" ANSI_ESCAPE "0m", cs, cs, hint->name_iana);
                        });
                    }
#endif
                    return true;
                };

                if ((tls1_3 == ver) && external_psk_selected && (false == after_hrr)) {
                    bool selected_preferred_suite = false;
                    for (const auto& cs : cs_map[ver]) {
                        if (cs == external_psk_cipher_suite) {
                            selected_preferred_suite = select_suite(cs);
                            break;
                        }
                    }
                    if (selected_preferred_suite) {
                        return true;
                    }
                }

                if (tls1_2 == ver) {
                    const auto& suites = cs_map[ver];

                    // RFC 9325 §4.2.1: retain the stronger AES-256 ECDHE
                    // suites ahead of the AES-128 preference suite.
                    for (const auto& cs : suites) {
                        if ((0xc02c == cs) || (0xc030 == cs)) {
                            if (select_suite(cs)) {
                                return true;
                            }
                        }
                    }

                    // ECDHE_ECDSA_AES128_GCM has the same AES-128-GCM
                    // strength as ECDHE_RSA_AES128_GCM. Preserve their
                    // relative ClientHello order, but move the RSA suite
                    // ahead of weaker suites when it is eligible.
                    bool ecdsa_aes128_precedes_rsa = false;
                    for (const auto& cs : suites) {
                        if (0xc02b == cs) {
                            ecdsa_aes128_precedes_rsa = true;
                            break;
                        }
                        if (0xc02f == cs) {
                            break;
                        }
                    }
                    auto rsa_aes128 = std::find(suites.begin(), suites.end(), static_cast<uint16>(0xc02f));
                    if (suites.end() != rsa_aes128) {
                        if (ecdsa_aes128_precedes_rsa && select_suite(0xc02b)) {
                            return true;
                        }
                        if (select_suite(*rsa_aes128)) {
                            return true;
                        }
                    }
                }

                bool selected_suite = false;
                for (const auto& cs : cs_map[ver]) {
                    selected_suite = select_suite(cs);
                    if (selected_suite) {
                        break;
                    }
                }
                return selected_suite;
            };

            bool test = false;
            test = lambda_select_cs(tls1_3);
            if ((session_type_t::tls == session_type) || (session_type_t::dtls == session_type)) {  // not QUIC, QUIC2
                if ((false == test) && (tls1_2 >= selection_minspec)) {
                    test = lambda_select_cs(tls1_2);
                }
                if ((false == test) && (tls1_1 >= selection_minspec)) {
                    test = lambda_select_cs(tls1_1);
                }
                if ((false == test) && (tls1_0 >= selection_minspec)) {
                    test = lambda_select_cs(tls1_0);
                }
            }

            if (false == test) {
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }
        }

        {
            // Keep PQC groups ahead of classical groups without changing the
            // peer's preference order within either class.
            std::list<tls_group_t> pqc_groups;
            std::list<tls_group_t> classical_groups;
            other.for_each_supported_groups([&](tls_group_t group, bool*) -> void {
                auto hint = advisor->hintof_tls_group(group);
                // RFC 7027 Brainpool identifiers are for TLS 1.2 and earlier;
                // RFC 8734 defines separate identifiers for TLS 1.3.
                bool version_eligible = true;
                switch (group) {
                    case tls_group_t::brainpoolP256r1:
                    case tls_group_t::brainpoolP384r1:
                    case tls_group_t::brainpoolP512r1:
                        version_eligible = (tls1_3 != spec);
                        break;
                    case tls_group_t::brainpoolP256r1tls13:
                    case tls_group_t::brainpoolP384r1tls13:
                    case tls_group_t::brainpoolP512r1tls13:
                        version_eligible = (tls1_3 == spec);
                        break;
                    default:
                        break;
                }
                if (hint && version_eligible && (tls_flag_support & hint->flags) && tlsadvisor->test_tls_group(group)) {
                    bool cond = true;
                    if (0 != (tls_flag_pqc & hint->flags)) {
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
                        cond = (tls1_3 == spec);
#else
                        cond = false;
#endif
                    }
                    if (cond) {
                        if (0 != (tls_flag_pqc & hint->flags)) {
                            pqc_groups.push_back(group);
                        } else {
                            classical_groups.push_back(group);
                        }
                    }
                }
            });
            _supported_groups.splice(_supported_groups.end(), pqc_groups);
            _supported_groups.splice(_supported_groups.end(), classical_groups);
        }

        {
            // Preserve the peer's key_share order; server preference is
            // selected from the filtered supported_groups list.
            other.for_each_keyshare_groups([&](tls_group_t group, bool*) -> void {
                auto hint = advisor->hintof_tls_group(group);
                bool locally_enabled = false;
                for (auto supported_group : _supported_groups) {
                    if (supported_group == group) {
                        locally_enabled = true;
                        break;
                    }
                }
                if (hint && (tls_flag_support & hint->flags) && locally_enabled) {
                    _keyshare_groups.push_back(group);
                    _keyshare_set.insert(group);
#if defined DEBUG
                    if (istraceable(trace_category_t::trace_category_net)) {
                        trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_protection, [&](basic_stream& dbs) -> void {
                            dbs.println(" - " ANSI_ESCAPE "1;33m#keyshare 0x%04x(%04u) %s" ANSI_ESCAPE "0m", group, group, tlsadvisor->nameof_group(group).c_str());
                        });
                    }
#endif
                }
            });
        }

        auto client_hello_signature_algorithms = other._signature_algorithms;
        auto client_hello_certificate_signature_algorithms = other._certificate_signature_algorithms;
        auto certificate_request_signature_algorithms = other._certificate_request_signature_algorithms;
        auto certificate_request_certificate_signature_algorithms = other._certificate_request_certificate_signature_algorithms;
        _signature_algorithms = client_hello_signature_algorithms;
        _signature_algorithms_offered = other._signature_algorithms_offered;
        _certificate_signature_algorithms = client_hello_certificate_signature_algorithms;
        _certificate_signature_algorithms_offered = other._certificate_signature_algorithms_offered;
        _certificate_request_signature_algorithms = certificate_request_signature_algorithms;
        _certificate_request_certificate_signature_algorithms = certificate_request_certificate_signature_algorithms;
    }
    __finally2 {}
#if defined DEBUG
    if (istraceable(trace_category_t::trace_category_net)) {
        trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_protection, [&](basic_stream& dbs) -> void {
            dbs.println(" < select_from end ret=0x%08x version=0x%04x cipher_suite=0x%04x(%u) groups=%u key_shares=%u", static_cast<uint32>(ret),
                        static_cast<uint16>(get0_supported_version()), get0_cipher_suite(), get0_cipher_suite(), static_cast<uint32>(_supported_groups.size()),
                        static_cast<uint32>(_keyshare_groups.size()));
        });
    }
#endif
    return ret;
}

bool protection_context::select_keyshare(tls_group_t group) { return _keyshare_set.count(group) > 0; }

void protection_context::set_cipher_suite(uint16 cs) { _cipher_suite = cs; }

uint16 protection_context::get0_cipher_suite() {
    uint16 ret_value = 0;
    if (false == _cipher_suites.empty()) {
        ret_value = *_cipher_suites.begin();
    }
    return ret_value;
}

tls_version_t protection_context::get0_supported_version() {
    tls_version_t ret_value = tls_version_t{};
    if (false == _supported_versions.empty()) {
        ret_value = *_supported_versions.begin();
    }
    return ret_value;
}

tls_group_t protection_context::get0_supported_group() {
    tls_group_t ret_value = tls_group_t{};
    if (false == _supported_groups.empty()) {
        ret_value = *_supported_groups.begin();
    }
    return ret_value;
}

tls_group_t protection_context::get0_keyshare_group() {
    tls_group_t ret_value = tls_group_t{};
    if (false == _keyshare_groups.empty()) {
        ret_value = *_keyshare_groups.begin();
    }
    return ret_value;
}

tls_sigscheme_t protection_context::select_signature_algorithm(crypto_kty_t kty) { return select_signature_algorithm(kty, 0, false); }

tls_sigscheme_t protection_context::select_signature_algorithm(crypto_kty_t kty, uint32 nid, bool tls13) {
    if (false == _signature_algorithms_offered) {
        return tls_sigscheme_t::unknown;
    }
    for (const auto& item : _signature_algorithms) {
        if (is_signature_algorithm_compatible(item, kty, nid, tls13)) {
            return item;
        }
    }
    return tls_sigscheme_t::unknown;
}

bool protection_context::has_signature_algorithms() const { return _signature_algorithms_offered; }

bool protection_context::has_certificate_signature_algorithms() const { return _certificate_signature_algorithms_offered; }

bool protection_context::has_certificate_request_certificate_signature_algorithms() const {
    return false == _certificate_request_certificate_signature_algorithms.empty();
}

bool protection_context::is_signature_algorithm_offered(tls_sigscheme_t scheme) const {
    return _signature_algorithms_offered && (_signature_algorithms.end() != std::find(_signature_algorithms.begin(), _signature_algorithms.end(), scheme));
}

bool protection_context::is_certificate_signature_algorithm_offered(tls_sigscheme_t scheme) const {
    if (_certificate_signature_algorithms_offered) {
        return _certificate_signature_algorithms.end() != std::find(_certificate_signature_algorithms.begin(), _certificate_signature_algorithms.end(), scheme);
    }
    return is_signature_algorithm_offered(scheme);
}

tls_sigscheme_t protection_context::select_certificate_request_signature_algorithm(crypto_kty_t kty, uint32 nid, bool tls13) {
    for (const auto& item : _certificate_request_signature_algorithms) {
        if (is_signature_algorithm_compatible(item, kty, nid, tls13)) {
            return item;
        }
    }
    return tls_sigscheme_t::unknown;
}

bool protection_context::has_certificate_request_signature_algorithms() const { return false == _certificate_request_signature_algorithms.empty(); }

bool protection_context::is_certificate_request_signature_algorithm_offered(tls_sigscheme_t scheme) const {
    return _certificate_request_signature_algorithms.end() !=
           std::find(_certificate_request_signature_algorithms.begin(), _certificate_request_signature_algorithms.end(), scheme);
}

bool protection_context::is_certificate_request_certificate_signature_algorithm_offered(tls_sigscheme_t scheme) const {
    if (false == _certificate_request_certificate_signature_algorithms.empty()) {
        return _certificate_request_certificate_signature_algorithms.end() !=
               std::find(_certificate_request_certificate_signature_algorithms.begin(), _certificate_request_certificate_signature_algorithms.end(), scheme);
    }
    return is_certificate_request_signature_algorithm_offered(scheme);
}

bool protection_context::is_signature_algorithm_compatible(tls_sigscheme_t scheme, crypto_kty_t kty, uint32 nid, bool tls13, bool allow_unsupported) const {
    auto advisor = crypto_advisor::get_instance();
    auto hint = advisor->hintof_sigscheme(scheme);
    if (nullptr == hint || (false == allow_unsupported && 0 == (tls_flag_support & hint->flags)) || hint->kty != kty) {
        return false;
    }
    // TLS 1.2 SignatureAndHashAlgorithm identifies the hash and signature
    // primitive; ECDSA schemes do not bind the certificate key to one curve.
    // TLS 1.3 uses curve-specific ECDSA scheme identifiers, so retain the NID
    // check there (and for other intrinsically key-specific signature schemes).
    bool scheme_binds_curve = (tls13 || sig_category_t::ecdsa != hint->category);
    if (nid && hint->nid && scheme_binds_curve &&
        (sig_category_t::ecdsa == hint->category || sig_category_t::brainpool == hint->category || sig_category_t::eddsa == hint->category ||
         sig_category_t::mldsa == hint->category || sig_category_t::slhdsa == hint->category) &&
        hint->nid != nid) {
        return false;
    }
    if (tls13 && (sig_category_t::rsassa_pkcs15 == hint->category || hash_algorithm_t::sha1 == hint->dgst)) {
        return false;
    }
    return true;
}

bool protection_context::is_certificate_signature_algorithm_compatible(tls_sigscheme_t scheme, crypto_kty_t kty, uint32 nid, bool tls13) const {
    auto advisor = crypto_advisor::get_instance();
    auto hint = advisor->hintof_sigscheme(scheme);
    if (nullptr == hint || (0 == (tls_flag_support & hint->flags)) || hint->kty != kty) {
        return false;
    }
    // TLS 1.3 permits RSA PKCS#1 v1.5 for certificate signatures, but not for CertificateVerify.
    bool scheme_binds_curve = (tls13 || sig_category_t::ecdsa != hint->category);
    if (nid && hint->nid && scheme_binds_curve &&
        (sig_category_t::ecdsa == hint->category || sig_category_t::brainpool == hint->category || sig_category_t::eddsa == hint->category ||
         sig_category_t::mldsa == hint->category || sig_category_t::slhdsa == hint->category) &&
        hint->nid != nid) {
        return false;
    }
    if (tls13 && hash_algorithm_t::sha1 == hint->dgst) {
        return false;
    }
    return true;
}

bool protection_context::is_signature_algorithm_allowed(tls_sigscheme_t scheme, crypto_kty_t kty, uint32 nid, bool tls13) const {
    return is_signature_algorithm_offered(scheme) && is_signature_algorithm_compatible(scheme, kty, nid, tls13);
}

bool protection_context::is_certificate_signature_algorithm_allowed(tls_sigscheme_t scheme, crypto_kty_t kty, uint32 nid, bool tls13) const {
    return is_certificate_signature_algorithm_offered(scheme) && is_certificate_signature_algorithm_compatible(scheme, kty, nid, tls13);
}

bool protection_context::is_certificate_request_signature_algorithm_allowed(tls_sigscheme_t scheme, crypto_kty_t kty, uint32 nid, bool tls13) const {
    return is_certificate_request_signature_algorithm_offered(scheme) && is_signature_algorithm_compatible(scheme, kty, nid, tls13);
}

bool protection_context::is_certificate_request_certificate_signature_algorithm_allowed(tls_sigscheme_t scheme, crypto_kty_t kty, uint32 nid, bool tls13) const {
    return is_certificate_request_certificate_signature_algorithm_offered(scheme) && is_certificate_signature_algorithm_compatible(scheme, kty, nid, tls13);
}

}  // namespace net
}  // namespace hotplace
