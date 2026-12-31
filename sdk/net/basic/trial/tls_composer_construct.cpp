/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_composer_construct.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/nostd/exception.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/crypto/advisor/crypto_advisor.hpp>
#include <hotplace/sdk/crypto/basic/openssl_prng.hpp>
#include <hotplace/sdk/net/basic/trial/tls_composer.hpp>
#include <hotplace/sdk/net/tls/dtls_record_publisher.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_ec_point_formats.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_key_share.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_pre_shared_key.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_psk_key_exchange_modes.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_signature_algorithms.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_supported_groups.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_supported_versions.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_builder.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_client_hello.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_server_hello.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_builder.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_records.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_protection.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>
#include <vector>

namespace hotplace {
namespace net {

return_t tls_composer::construct_client_hello(tls_handshake** handshake, tls_session* session, std::function<return_t(tls_handshake*, tls_direction_t)> hook,
                                              tls_version_t minspec, tls_version_t maxspec) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == handshake || nullptr == session) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        tls_advisor* tlsadvisor = tls_advisor::get_instance();
        {
            auto hint_minspec = tlsadvisor->hintof_tls_version(minspec);  // DTLS 1.2
            minspec = hint_minspec->spec;                                 // TLS 1.2
            auto hint_maxspec = tlsadvisor->hintof_tls_version(maxspec);  // DTLS 1.3
            maxspec = hint_maxspec->spec;                                 // TLS 1.3
        }

        crypto_advisor* advisor = crypto_advisor::get_instance();
        uint32 session_status = 0;
        auto session_type = session->get_type();
        auto& protection = session->get_tls_protection();
        bool is_dtls = (session_type_t::dtls == session_type);
        auto dir = from_client;

        tls_handshake_builder builder;
        *handshake = builder.build(tls_handshake_type_t::client_hello, session, [&](tls_handshake* h) -> return_t {
            auto hs = (tls_handshake_client_hello*)h;

            // random
            {
                openssl_prng prng;
                binary_t bin_rand;
                bin_rand.reserve(32);
                if (tls1_3 == minspec) {
                    prng.random(bin_rand, 32);
                } else {
                    // time_t: uint64
                    // gmt_unix_time(4 bytes) + random(28 bytes)
                    time_t t64 = time(nullptr);
                    uint32 t32 = t_justdoit(t64);
                    binary_append(bin_rand, t32, hton32);
                    binary_t temp;
                    prng.random(temp, 28);
                    binary_append(bin_rand, temp);
                }
                hs->set_random(bin_rand);
            }

            // cookie
            {
                session_status = session->get_session_status();
                if (session_status_hello_verify_request & session_status) {
                    const auto& cookie = protection.get_secrets().get(tls_secret_t::cookie);
                    if (false == cookie.empty()) {
                        hs->set_cookie(cookie);
                    }
                }
            }

            {
                // cipher suites
                uint8 mask = tls_flag_secure | tls_flag_support;
                bool has_tls12_cbc = false;
                std::vector<const tls_cipher_suite_t*> offered_suites;
                auto lambda_cs = [&minspec, &maxspec, &tlsadvisor, &mask, &has_tls12_cbc, &offered_suites](const tls_cipher_suite_t* cs) -> void {
                    if ((mask & cs->flags) && (cs->spec >= minspec) && (cs->spec <= maxspec)) {
                        if (tlsadvisor->test_ciphersuite(cs->code)) {
                            offered_suites.push_back(cs);
                            if ((tls1_2 == cs->spec) && tlsadvisor->is_kindof_cbc(cs->code)) {
                                has_tls12_cbc = true;
                            }
                        }
                    }
                };
                tlsadvisor->enum_cipher_suites(lambda_cs);

                // RFC 9325 4.2.1: prefer TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                // among TLS 1.2 cipher suites, without changing TLS 1.3 order.
                const tls_cipher_suite_t* preferred_tls12 = nullptr;
                if (session_type_t::tls == session_type) {
                    for (const auto* cs : offered_suites) {
                        if ((tls1_2 == cs->spec) && (0xc02f == cs->code)) {
                            preferred_tls12 = cs;
                            break;
                        }
                    }
                }
                bool preferred_tls12_emitted = false;
                for (const auto* cs : offered_suites) {
                    if ((session_type_t::tls == session_type) && (tls1_2 == cs->spec)) {
                        if (false == preferred_tls12_emitted) {
                            if (nullptr != preferred_tls12) {
                                hs->add_ciphersuite(preferred_tls12->code);
                            }
                            preferred_tls12_emitted = true;
                        }
                        if (cs != preferred_tls12) {
                            hs->add_ciphersuite(cs->code);
                        }
                    } else {
                        hs->add_ciphersuite(cs->code);
                    }
                }

                // RFC 7366: when a TLS 1.2 CBC suite is offered, advertise
                // Encrypt-then-MAC so the server can safely select that suite.
                // Keep the explicit session option for callers that want to
                // offer EtM independently of the currently enabled suite list.
                if ((session_type_t::tls == session_type) && (tls1_2 == minspec) &&
                    (has_tls12_cbc || session->get_keyvalue().get(session_conf_enable_encrypt_then_mac))) {
                    hs->get_extensions().add(tls_extension_type_t::encrypt_then_mac, dir, hs, nullptr);
                }
            }

            hs->get_extensions()
                .add(tls_extension_type_t::ec_point_formats, dir, hs,
                     // ec_point_formats
                     // RFC 9325 4.2.1
                     // Note that [RFC8422] deprecates all but the uncompressed point format.
                     // Therefore, if the client sends an ec_point_formats extension, the ECPointFormatList MUST contain a single element, "uncompressed".
                     [](tls_extension* extension) -> return_t {
                         (*(tls_extension_ec_point_formats*)extension).add("uncompressed");
                         return errorcode_t::success;
                     })
                .add(tls_extension_type_t::supported_groups, dir, hs,
                     [&](tls_extension* extension) -> return_t {
                         auto ext = (tls_extension_supported_groups*)extension;
                         auto& protection_context = protection.get_protection_context();
                         protection_context.clear_supported_groups();
                         // Clients and servers SHOULD support the NIST P-256 (secp256r1) [RFC8422] and X25519 (x25519) [RFC7748] curves.
                         // Keep the local offer in the protection context as well: the client
                         // validates the server's selected key-share group against this list.
                         std::set<tls_group_t> offered_groups;
                         auto add_group = [&](tls_group_t group) -> void {
                             auto hint = advisor->hintof_tls_group(group);
                             bool is_pqc_group = (nullptr != hint) && (0 != (tls_flag_pqc & hint->flags));
                             // RFC 8734's brainpoolP*r1tls13 groups are TLS 1.3-only.
                             bool version_eligible = true;
                             switch (group) {
                                 case tls_group_t::brainpoolP256r1:
                                 case tls_group_t::brainpoolP384r1:
                                 case tls_group_t::brainpoolP512r1:
                                     // RFC 7027 Brainpool identifiers are for TLS 1.2 and earlier.
                                     version_eligible = (tls1_3 != minspec);
                                     break;
                                 case tls_group_t::brainpoolP256r1tls13:
                                 case tls_group_t::brainpoolP384r1tls13:
                                 case tls_group_t::brainpoolP512r1tls13:
                                     // RFC 8734 defines separate Brainpool identifiers for TLS 1.3.
                                     version_eligible = (tls1_3 == maxspec);
                                     break;
                                 case tls_group_t::ffdhe2048:
                                 case tls_group_t::ffdhe3072:
                                 case tls_group_t::ffdhe4096:
                                 case tls_group_t::ffdhe6144:
                                 case tls_group_t::ffdhe8192:
                                     // RFC 7919 §3 recommends pairing an FFDHE group with an FFDHE suite.
                                     // RFC 10015 §3 prohibits FFDHE suites in TLS/DTLS 1.2.
                                     // TLS 1.3 cipher suites select only AEAD/hash; FFDHE is negotiated
                                     // independently through supported_groups and key_share.
                                     // Retain these groups only when TLS/DTLS 1.3 is in the offered range.
                                     version_eligible = (tls1_3 == maxspec);
                                     break;
                                 default:
                                     break;
                             }
                             if (hint && version_eligible && tlsadvisor->test_tls_group(group) && (tls_flag_support & hint->flags) &&
                                 (false == is_pqc_group || tls1_3 == maxspec) && offered_groups.insert(group).second) {
                                 (*ext).add(group);
                                 protection_context.add_supported_group(group);
                             }
                         };
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
                         // Keep the supported_groups order aligned with the ClientHello key_share preference.
                         const tls_group_t preferred_pqc_groups[] = {tls_group_t::x25519mlkem768, tls_group_t::secp256r1mlkem768, tls_group_t::secp384r1mlkem1024,
                                                                     tls_group_t::mlkem768,       tls_group_t::mlkem512,          tls_group_t::mlkem1024};
                         for (const auto group : preferred_pqc_groups) {
                             add_group(group);
                         }
#endif
                         advisor->for_each_tls_group([&](const hint_group_t* hint) -> void { add_group(hint->group); });
                         if (0 == ext->numberof_groups()) {
                             // Do not serialize an invalid empty NamedGroupList when no locally enabled group applies to this version.
                             return errorcode_t::handshake_failure;
                         }
                         return errorcode_t::success;
                     })
                .add(tls_extension_type_t::signature_algorithms, dir, hs, [&](tls_extension* extension) -> return_t {
                    auto ext = (tls_extension_signature_algorithms*)extension;
                    advisor->for_each_sigscheme([&](const hint_sigscheme_t* hint) -> void {
                        if (tls_flag_support & hint->flags) {
                            if (minspec >= hint->spec) {
                                (*ext).add(hint->scheme);
                            }
                        }
                    });
                    return errorcode_t::success;
                });

            if (tls1_3 == maxspec) {
                // TLS 1.3
                hs->get_extensions()
                    .add(tls_extension_type_t::supported_versions, dir, hs,
                         [&](tls_extension* extension) -> return_t {
                             auto ext = (tls_extension_client_supported_versions*)extension;
                             (*ext).add(is_dtls ? dtls1_3 : tls1_3);
                             if (tls1_2 == minspec) {
                                 (*ext).add(is_dtls ? dtls1_2 : tls1_2);
                             }
                             return errorcode_t::success;
                         })
                    .add(tls_extension_type_t::psk_key_exchange_modes, dir, hs,
                         [](tls_extension* extension) -> return_t {
                             (*(tls_extension_psk_key_exchange_modes*)extension).add("psk_dhe_ke");
                             return errorcode_t::success;
                         })
                    .add(tls_extension_type_t::key_share, dir, hs, [&](tls_extension* extension) -> return_t {
                        tls_extension_client_key_share* keyshare = (tls_extension_client_key_share*)extension;
                        if (tls_flow_t::hello_retry_request != protection.get_flow()) {
                            keyshare->clear();

                            std::set<tls_group_t> groups_set;
                            std::list<tls_group_t> groups_list;
                            std::set<tls_group_t> groups_keyshare;

                            advisor->for_each_tls_group([&](const hint_group_t* hint) -> void {
                                auto group = hint->group;
                                bool tls13_eligible = true;
                                switch (group) {
                                    case tls_group_t::brainpoolP256r1:
                                    case tls_group_t::brainpoolP384r1:
                                    case tls_group_t::brainpoolP512r1:
                                        // RFC 7027 identifiers are not used for TLS 1.3 key shares.
                                        tls13_eligible = false;
                                        break;
                                    default:
                                        break;
                                }
                                if (tls13_eligible && tlsadvisor->test_tls_group(group) && (tls_flag_support & hint->flags)) {
                                    auto pib = groups_set.insert(group);
                                    if (pib.second) {
                                        groups_list.push_back(group);
                                    }
                                }
                            });

                            // RFC 8446 4.2.8 permits an empty client_shares vector.
                            // This preserves TLS 1.2 fallback when only legacy groups are enabled locally.
                            if (false == groups_set.empty()) {
                                auto lambda = [&keyshare, &groups_set, &groups_keyshare](std::list<tls_group_t> members) -> return_t {
                                    for (const auto& group : members) {
                                        if (groups_set.count(group)) {
                                            return_t ret = keyshare->add(group);
                                            if (errorcode_t::success != ret) {
                                                return ret;
                                            }
                                            groups_keyshare.insert(group);
                                            break;
                                        }
                                    }
                                    return errorcode_t::success;
                                };

                                // Try the preferred PQC/hybrid share first, then a classical share.
                                return_t ret = errorcode_t::success;
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
                                ret = lambda({tls_group_t::x25519mlkem768, tls_group_t::secp256r1mlkem768, tls_group_t::secp384r1mlkem1024, tls_group_t::mlkem768,
                                              tls_group_t::mlkem512, tls_group_t::mlkem1024});
                                if (errorcode_t::success != ret) {
                                    return ret;
                                }
#endif
                                ret = lambda({tls_group_t::secp256r1, tls_group_t::secp384r1, tls_group_t::secp521r1, tls_group_t::x25519, tls_group_t::x448});
                                if (errorcode_t::success != ret) {
                                    return ret;
                                }

                                // if not added
                                if (groups_keyshare.empty()) {
                                    ret = lambda(groups_list);
                                    if (errorcode_t::success != ret) {
                                        return ret;
                                    }
                                }
                            }
                        }
                        return errorcode_t::success;
                    });
            }

            if ((tls1_3 == maxspec) && session->get_keyvalue().get(session_conf_enable_post_handshake_auth)) {
                // RFC 8446 4.2.6: this empty extension opts the client into PHA.
                // The PSK extension, when present, is appended after the hook below.
                hs->get_extensions().add(tls_extension_type_t::post_handshake_auth, dir, hs, nullptr);
            }

            hs->get_extensions()
                .add(tls_extension_type_t::session_ticket, dir, hs, nullptr)
                .add(tls_extension_type_t::renegotiation_info, dir, hs, nullptr)
                .add(tls_extension_type_t::extended_master_secret, dir, hs, nullptr);

            // Extension add() records callback failures in the collection's sticky return code.
            // Propagate that failure before invoking the caller hook or accepting this ClientHello.
            if (errorcode_t::success == ret) {
                ret = hs->get_extensions().get_returncode();
            }
            const bool cert_with_extern_psk_enabled = (0 != session->get_keyvalue().get(session_conf_enable_cert_with_extern_psk));
            if ((errorcode_t::success == ret) && cert_with_extern_psk_enabled) {
                const bool after_hrr = (tls_flow_t::hello_retry_request == protection.get_flow());
                if ((session_type_t::tls != session_type) || (tls1_3 != maxspec)) {
                    ret = errorcode_t::not_supported;
                } else if ((after_hrr && session->get_offered_psks().empty()) || (false == after_hrr && session->get_external_psks().empty())) {
                    // RFC 9973 type 33 requires an external PSK offer. On ClientHello2,
                    // require the original emitted-PSK snapshot rather than mutable store
                    // contents. Ticket-only or snapshot-less state cannot enable this profile.
                    ret = errorcode_t::bad_request;
                } else {
                    hs->get_extensions().add(tls_extension_type_t::cert_with_extern_psk, dir, hs, nullptr);
                    ret = hs->get_extensions().get_returncode();
                }
            }
            if ((errorcode_t::success == ret) && hook) {
                ret = hook(hs, from_client);
            }
            const bool has_hrr_psk_snapshot = (tls_flow_t::hello_retry_request == protection.get_flow()) && (false == session->get_offered_psks().empty());
            if ((errorcode_t::success == ret) && (tls1_3 == maxspec) &&
                ((false == session->get_resumption_tickets().empty()) || (false == session->get_external_psks().empty()) || has_hrr_psk_snapshot) &&
                (nullptr == hs->get_extensions().get(tls_extension_type_t::pre_shared_key))) {
                // A fresh TLS 1.3 session may carry cached tickets or application-provisioned
                // external PSKs. After HRR, the original emitted-identity snapshot is also
                // sufficient: ClientHello2 must be rebuilt from that snapshot even if the
                // mutable application stores changed while the retry was pending.
                // Append pre_shared_key last as required by RFC 8446.
                hs->get_extensions().add(tls_extension_type_t::pre_shared_key, dir, hs, nullptr);
            }

            return ret;
        });
        if ((nullptr == *handshake) && (errorcode_t::success == ret)) {
            ret = builder.get_returncode();
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_composer::construct_server_hello(tls_handshake** handshake, tls_session* session, std::function<return_t(tls_handshake*, tls_direction_t)> hook,
                                              tls_version_t minspec, tls_version_t maxspec) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == handshake || nullptr == session) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        tls_advisor* tlsadvisor = tls_advisor::get_instance();
        {
            auto hint_minspec = tlsadvisor->hintof_tls_version(minspec);  // DTLS 1.2
            minspec = hint_minspec->spec;                                 // TLS 1.2
            auto hint_maxspec = tlsadvisor->hintof_tls_version(maxspec);  // DTLS 1.3
            maxspec = hint_maxspec->spec;                                 // TLS 1.3
        }

        uint16 cs = 0;
        tls_version_t tlsver = tls_version_t{};
        auto dir = from_server;
        auto& protection = session->get_tls_protection();
        auto decline_psk = [&](const char* reason) -> void {
            // RFC 8446 4.2.11: a server may select its preferred
            // cipher suite, but it MUST decline a PSK whose binder hash
            // differs from that suite's hash. Trace the selection inputs
            // before clearing server-side resumption state.
            tls_flow_t flow = protection.get_flow();
#if defined DEBUG
            if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
                auto& keyvalue = session->get_keyvalue();
                uint16 selected_identity = t_narrow_cast<uint16>(keyvalue.get(session_server_psk_selected_identity));
                uint16 identity_count = t_narrow_cast<uint16>(keyvalue.get(session_client_psk_identity_count));
                uint16 psk_cipher_suite = t_narrow_cast<uint16>(keyvalue.get(session_server_psk_cipher_suite));
                uint16 ticket_cipher_suite = t_narrow_cast<uint16>(keyvalue.get(session_server_psk_ticket_cipher_suite));
                uint16 key_exchange_mode = t_narrow_cast<uint16>(keyvalue.get(session_server_psk_key_exchange_mode));
                uint8 offered_modes = t_narrow_cast<uint8>(keyvalue.get(session_client_psk_modes));
                bool is_resumption = (0 != keyvalue.get(session_server_psk_is_resumption));
                const tls_cipher_suite_t* psk_suite = tlsadvisor->hintof_cipher_suite(psk_cipher_suite);
                const tls_cipher_suite_t* negotiated_suite = tlsadvisor->hintof_cipher_suite(cs);
                std::string psk_suite_name = tlsadvisor->nameof_tls_cipher_suite(psk_cipher_suite);
                std::string negotiated_suite_name = tlsadvisor->nameof_tls_cipher_suite(cs);
                std::string flow_name = tlsadvisor->nameof_tls_flow(flow);
                trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
                    dbs.println(
                        "decline PSK reason=%s flow=%s selected_identity=%u/%u psk_suite=0x%04x(%s) psk_hash=%u "
                        "negotiated_suite=0x%04x(%s) negotiated_hash=%u ticket_suite=0x%04x resumption=%u "
                        "key_exchange_mode=%u offered_modes=0x%02x",
                        reason, flow_name.c_str(), static_cast<uint32>(selected_identity), static_cast<uint32>(identity_count), static_cast<uint32>(psk_cipher_suite),
                        psk_suite_name.c_str(), (nullptr != psk_suite) ? static_cast<uint32>(psk_suite->mac) : 0xffffffffu, static_cast<uint32>(cs),
                        negotiated_suite_name.c_str(), (nullptr != negotiated_suite) ? static_cast<uint32>(negotiated_suite->mac) : 0xffffffffu,
                        static_cast<uint32>(ticket_cipher_suite), static_cast<uint32>(is_resumption), static_cast<uint32>(key_exchange_mode),
                        static_cast<uint32>(offered_modes));
                });
            }
#endif
            if (tls_flow_t::zero_rtt == flow) {
                protection.set_flow(tls_flow_t::one_rtt);
            }
            protection.get_secrets().assign(tls_secret_t::resumption_early, binary_t());
            auto& keyvalue = session->get_keyvalue();
            keyvalue.set(session_server_psk_selected_identity, 0xffff);
            keyvalue.set(session_server_psk_cipher_suite, 0);
            keyvalue.set(session_server_psk_ticket_cipher_suite, 0);
            keyvalue.set(session_server_psk_is_resumption, 0);
            keyvalue.set(session_server_psk_key_exchange_mode, 0xffff);
            auto& early_data = session->get_session_info(from_server).get_keyvalue();
            early_data.set(session_early_data_limit, 0);
            early_data.set(session_early_data_received, 0);
            early_data.set(session_early_data_finished, 0);
            early_data.set(session_early_data_accepted, 0);
        };
        ret = protection.negotiate(session, minspec, maxspec, cs, tlsver);
        if (errorcode_t::success == ret) {
            if (0xffff != session->get_keyvalue().get(session_server_psk_selected_identity)) {
                uint16 psk_cipher_suite = t_narrow_cast(session->get_keyvalue().get(session_server_psk_cipher_suite));
                const tls_cipher_suite_t* psk_suite = tlsadvisor->hintof_cipher_suite(psk_cipher_suite);
                const tls_cipher_suite_t* negotiated_suite = tlsadvisor->hintof_cipher_suite(cs);
                if ((nullptr == psk_suite) || (tls1_3 != psk_suite->spec) || (nullptr == negotiated_suite) || (tls1_3 != negotiated_suite->spec) ||
                    (psk_suite->mac != negotiated_suite->mac)) {
                    // The negotiated suite is authoritative. A verified PSK
                    // with another hash is declined; do not renegotiate or
                    // rewrite the selected suite to accommodate its metadata.
                    decline_psk("negotiated suite is incompatible with selected PSK");
                }
            }

            tls_handshake_builder builder;
            *handshake = builder.build(tls_handshake_type_t::server_hello, session, [&](tls_handshake* h) -> return_t {
                auto hs = (tls_handshake_server_hello*)h;

                hs->set_cipher_suite(cs);

                if (tlsadvisor->is_kindof_tls1_3(tlsver)) {
                    hs->get_extensions().add(tls_extension_type_t::supported_versions, dir, hs, [&](tls_extension* extension) -> return_t {
                        (*(tls_extension_server_supported_versions*)extension).set(tlsver);
                        return errorcode_t::success;
                    });

                    auto& keyvalue = session->get_keyvalue();
                    keyvalue.set(session_server_psk_key_exchange_mode, 0xffff);

                    // A verified PSK offer is acknowledged in the final
                    // ServerHello. Do not put pre_shared_key in the HRR itself;
                    // ClientHello2 is identified by the retained HRR status bit.
                    bool after_hrr = (session_status_hello_retry_request & session->get_session_status()) != 0;
                    bool psk_selection_pending =
                        (tls_flow_t::zero_rtt == protection.get_flow()) || ((tls_flow_t::hello_retry_request == protection.get_flow()) && after_hrr);
                    uint16 selected_identity = t_narrow_cast<uint16>(keyvalue.get(session_server_psk_selected_identity));
                    uint16 identity_count = t_narrow_cast(keyvalue.get(session_client_psk_identity_count));
                    bool psk_ke_selected = false;
                    if (psk_selection_pending && (0xffff != selected_identity)) {
                        if ((0 == identity_count) || (selected_identity >= identity_count)) {
                            return errorcode_t::handshake_failure;
                        }

                        uint16 selected_psk_cipher_suite = t_narrow_cast(keyvalue.get(session_server_psk_cipher_suite));
                        const tls_cipher_suite_t* selected_psk_suite = tlsadvisor->hintof_cipher_suite(selected_psk_cipher_suite);
                        const tls_cipher_suite_t* negotiated_suite = tlsadvisor->hintof_cipher_suite(cs);
                        if ((nullptr == selected_psk_suite) || (tls1_3 != selected_psk_suite->spec) || (nullptr == negotiated_suite) ||
                            (tls1_3 != negotiated_suite->spec) || (selected_psk_suite->mac != negotiated_suite->mac)) {
                            // A TLS 1.3 PSK can only be selected with a TLS 1.3
                            // suite using the hash associated with that PSK.
                            // Decline PSK selection but preserve HRR transcript state.
                            decline_psk("ServerHello PSK acknowledgement suite is incompatible");
                        }

                        uint16 current_selected_identity = t_narrow_cast<uint16>(keyvalue.get(session_server_psk_selected_identity));
                        if (0xffff != current_selected_identity) {
                            uint8 offered_modes = t_narrow_cast(keyvalue.get(session_client_psk_modes));
                            bool offered_psk_ke = (0 != (offered_modes & (1u << 0)));
                            bool offered_psk_dhe_ke = (0 != (offered_modes & (1u << 1)));
                            bool has_client_key_share = (tls_group_t::unknown != protection.get_protection_context().get0_keyshare_group());

                            // Prefer psk_dhe_ke when a compatible ClientHello share is available.
                            // Otherwise use psk_ke only when the client explicitly offered it.
                            if (offered_psk_dhe_ke && has_client_key_share) {
                                keyvalue.set(session_server_psk_key_exchange_mode, 1);
                            } else if (offered_psk_ke) {
                                psk_ke_selected = true;
                                keyvalue.set(session_server_psk_key_exchange_mode, 0);
                            } else {
                                decline_psk("no mutually offered PSK key-exchange mode");
                            }

                            current_selected_identity = t_narrow_cast<uint16>(keyvalue.get(session_server_psk_selected_identity));
                            if (0xffff != current_selected_identity) {
                                hs->get_extensions().add(tls_extension_type_t::pre_shared_key, dir, hs, [selected_identity](tls_extension* extension) -> return_t {
                                    static_cast<tls_extension_server_psk*>(extension)->set_selected_identity(selected_identity);
                                    return errorcode_t::success;
                                });
                            }
                        }
                    }

                    // psk_ke has no (EC)DHE input and MUST NOT carry ServerHello key_share.
                    // A full handshake or psk_dhe_ke continues through the key-share writer.
                    if (false == psk_ke_selected) {
                        hs->get_extensions().add(tls_extension_type_t::key_share, dir, hs, [&](tls_extension* extension) -> return_t {
                            auto keyshare = (tls_extension_server_key_share*)extension;
                            keyshare->clear();
                            auto keyshare_ret = keyshare->add_keyshare();
                            if (errorcode_t::not_supported == keyshare_ret) {
                                // A full TLS 1.3 handshake cannot continue without a mutually
                                // supported key-exchange group. Report a protocol failure,
                                // not an unsupported local capability.
                                session->push_alert(from_server, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
                                session->reset_session_status();
                                return errorcode_t::handshake_failure;
                            }
                            return keyshare_ret;
                        });
                        ret = hs->get_extensions().get_returncode();
                        if (errorcode_t::success != ret) {
                            return ret;
                        }
                    }

                    // RFC 9973: acknowledge certificate authentication with an
                    // external PSK only in the final ServerHello, after the
                    // external identity has been selected with psk_dhe_ke and
                    // the ServerHello key_share has been constructed. The
                    // HRR itself never acknowledges the profile.
                    bool external_psk_selected = (0xffff != keyvalue.get(session_server_psk_selected_identity)) && (0 == keyvalue.get(session_server_psk_is_resumption));
                    bool cert_with_extern_psk_offered = (0 != keyvalue.get(session_client_cert_with_extern_psk_offered));
                    bool selected_dhe_mode = (1 == keyvalue.get(session_server_psk_key_exchange_mode));
                    bool server_has_key_share = (nullptr != hs->get_extensions().get(tls_extension_type_t::key_share));
                    if (psk_selection_pending && cert_with_extern_psk_offered && external_psk_selected && selected_dhe_mode && server_has_key_share) {
                        hs->get_extensions().add(tls_extension_type_t::cert_with_extern_psk, dir, hs, nullptr);
                        ret = hs->get_extensions().get_returncode();
                        if (errorcode_t::success != ret) {
                            return ret;
                        }
                    }
                } else {
                    auto& client_hello_offer = protection.get_protection_context();
                    bool client_hello_offer_observed = client_hello_offer.has_client_hello_extension_offer();

                    // RFC 5246 §7.4.1.4: a TLS 1.2 ServerHello may only
                    // include extension types present in the corresponding
                    // ClientHello (including the recorded RFC 5746 SCSV
                    // exception for renegotiation_info).
                    if ((false == client_hello_offer_observed) ||
                        client_hello_offer.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::renegotiation_info))) {
                        hs->get_extensions().add(tls_extension_type_t::renegotiation_info, dir, hs, nullptr);
                    }

                    if ((false == client_hello_offer_observed) ||
                        client_hello_offer.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::ec_point_formats))) {
                        hs->get_extensions().add(tls_extension_type_t::ec_point_formats, dir, hs, [](tls_extension* extension) -> return_t {
                            (*(tls_extension_ec_point_formats*)extension).add("uncompressed");
                            return errorcode_t::success;
                        });
                    }

                    if ((false == client_hello_offer_observed) ||
                        client_hello_offer.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::supported_groups))) {
                        hs->get_extensions().add(tls_extension_type_t::supported_groups, dir, hs, [&](tls_extension* extension) -> return_t {
                            auto group = protection.get_protection_context().get0_supported_group();
                            (*(tls_extension_supported_groups*)extension).add(group);
                            return errorcode_t::success;
                        });
                    }
                }

                if (hook) {
                    ret = hook(hs, from_server);
                }

                return ret;
            });
            if ((nullptr == *handshake) && (errorcode_t::success == ret)) {
                ret = builder.get_returncode();
            }
        } else {
            // No usable protocol version or cipher suite remains. The
            // handshake will fail, but do not leave a verified ticket's
            // PSK/early-data state attached to a session that may be reused.
            uint16 selected_identity = t_narrow_cast<uint16>(session->get_keyvalue().get(session_server_psk_selected_identity));
            if (0xffff != selected_identity) {
                decline_psk((errorcode_t::low_version == ret) ? "protocol version negotiation failed" : "cipher suite negotiation failed");
            }
            const tls_alertdesc_t alert_desc = (errorcode_t::low_version == ret) ? tls_alertdesc_t::protocol_version : tls_alertdesc_t::handshake_failure;
            session->push_alert(from_server, tls_alertlevel_t::fatal, alert_desc);
            session->reset_session_status();
        }
    }
    __finally2 {}
    return ret;
}

}  // namespace net
}  // namespace hotplace
