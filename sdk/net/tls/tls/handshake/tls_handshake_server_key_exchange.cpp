/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_server_key_exchange.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/nostd/enumclass.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/crypto/advisor/crypto_advisor.hpp>
#include <hotplace/sdk/crypto/basic/crypto_keychain.hpp>
#include <hotplace/sdk/crypto/basic/crypto_sign.hpp>
#include <hotplace/sdk/crypto/basic/evp_pkey.hpp>
#include <hotplace/sdk/crypto/basic/openssl_sign.hpp>
#include <hotplace/sdk/io/basic/payload.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_server_key_exchange.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_protection.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

constexpr char constexpr_curve_info[] = "curve info";
constexpr char constexpr_curve[] = "curve";
constexpr char constexpr_pubkey_len[] = "public key len";
constexpr char constexpr_pubkey[] = "public key";
constexpr char constexpr_signature[] = "signature";
constexpr char constexpr_sig_len[] = "signature len";
constexpr char constexpr_sig[] = "computed signature";

static bool tls12_server_auth_allows_signature(auth_t auth, crypto_kty_t kty) {
    switch (auth) {
        case auth_t::rsa:
            return (kty_rsa == kty) || (kty_rsapss == kty);
        case auth_t::dss:
            return kty_dsa == kty;
        case auth_t::ecdsa:
            return kty_ec == kty;
        default:
            return false;
    }
}

tls_handshake_server_key_exchange::tls_handshake_server_key_exchange(tls_session* session) : tls_handshake(tls_handshake_type_t::server_key_exchange, session) {}

tls_handshake_server_key_exchange::~tls_handshake_server_key_exchange() {}

return_t tls_handshake_server_key_exchange::do_preprocess(tls_direction_t dir, tls_io_operation_t opdir) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (from_server != dir) {
            ret = errorcode_t::bad_request;
            __leave2;
        }

        // TLS 1.2

        auto session = get_session();
        auto& protection = session->get_tls_protection();
        auto session_status = session->get_session_status();

        // A TLS 1.2 ServerKeyExchange follows ServerHello. Reject an invalid
        // local serialization request without mutating the session or queuing an alert.
        if (protection.is_kindof_tls1_2() && (0 == (session_status_server_hello & session_status))) {
            if (tls_io_operation_t::write == opdir) {
                ret = errorcode_t::invalid_parameter;
            } else {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
            }
            __leave2_trace(ret);
        }

        if (0 == (session_status_server_cert & session_status)) {
            if (tls_io_operation_t::write == opdir) {
                ret = errorcode_t::invalid_parameter;
            } else {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
            }
            __leave2_trace(ret);
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_handshake_server_key_exchange::do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto session = get_session();
        auto hspos = offsetof_header();
        auto& protection = session->get_tls_protection();
        auto hssize = get_size();

        ret = protection.update_transcript_hash(session, stream + hspos, hssize);
        if (errorcode_t::success != ret) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::internal_error);
            session->reset_session_status();
            __leave2_trace(ret);
        }
        session->update_session_status(session_status_server_key_exchange);
    }
    __finally2 {}
    return ret;
}

return_t tls_handshake_server_key_exchange::do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == stream) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        {
            auto session = get_session();
            auto& protection = session->get_tls_protection();
            auto& secrets = protection.get_secrets();
            auto& tlskey = protection.get_key();
            const size_t body_end = offsetof_body() + get_body_size();
            if ((body_end > size) || (pos > body_end)) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                session->reset_session_status();
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }
            // crypto_advisor *advisor = crypto_advisor::get_instance();
            tls_advisor* tlsadvisor = tls_advisor::get_instance();

            size_t hspos = pos;
            uint8 curve_info = 0;
            uint16 curve = 0;
            uint8 pubkey_len = 0;
            binary_t pubkey;
            uint16 sigalg = 0;
#if defined DEBUG
            uint16 sig_len = 0;
#endif
            binary_t sig;

            // RFC 5246 7.4.3.  Server Key Exchange Message
            {
                payload pl;
                pl << new payload_member(uint8(0), constexpr_curve_info)        //
                   << new payload_member(uint16(0), true, constexpr_curve)      //
                   << new payload_member(uint8(0), constexpr_pubkey_len)        //
                   << new payload_member(binary_t(), constexpr_pubkey)          //
                   << new payload_member(uint16(0), true, constexpr_signature)  //
                   << new payload_member(uint16(0), true, constexpr_sig_len)    //
                   << new payload_member(binary_t(), constexpr_sig);            //
                pl.set_reference_value(constexpr_pubkey, constexpr_pubkey_len);
                pl.set_reference_value(constexpr_sig, constexpr_sig_len);
                ret = pl.read(stream, body_end, pos);
                if ((errorcode_t::success != ret) || (pos != body_end)) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                    session->reset_session_status();
                    ret = errorcode_t::bad_format;
                    __leave2_trace(ret);
                }

                curve_info = pl.t_value_of<uint8>(constexpr_curve_info);
                curve = pl.t_value_of<uint16>(constexpr_curve);
                pubkey_len = pl.t_value_of<uint8>(constexpr_pubkey_len);
                pl.get_binary(constexpr_pubkey, pubkey);
                sigalg = pl.t_value_of<uint16>(constexpr_signature);
#if defined DEBUG
                sig_len = pl.t_value_of<uint16>(constexpr_sig_len);
#endif
                pl.get_binary(constexpr_sig, sig);
            }

            t_enum_type<tls_sigscheme_t> etsigalg(sigalg);
            t_enum_type<tls_group_t> etcurve(curve);

            auto& protection_context = protection.get_protection_context();
            bool signature_allowed = false;
            if (protection_context.has_signature_algorithms()) {
                signature_allowed = protection_context.is_signature_algorithm_offered(etsigalg);
            } else {
                auto default_scheme = tlsadvisor->get_default_tls12_signature_scheme(protection.get_cipher_suite());
                signature_allowed = (default_scheme == etsigalg);
            }
            if (false == signature_allowed) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }
            auto scheme_hint = crypto_advisor::get_instance()->hintof_sigscheme(etsigalg);
            if (nullptr == scheme_hint) {
                bool deprecated_scheme = tlsadvisor->is_deprecated_tls12_signature_scheme(etsigalg);
                session->push_alert(dir, tls_alertlevel_t::fatal, deprecated_scheme ? tls_alertdesc_t::insufficient_security : tls_alertdesc_t::handshake_failure);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }

            auto suite = tlsadvisor->hintof_cipher_suite(protection.get_cipher_suite());
            if ((nullptr == suite) || (false == tls12_server_auth_allows_signature(suite->auth, scheme_hint->kty))) {
                // RFC 5246: the ServerKeyExchange signature algorithm must be
                // compatible with the authentication algorithm of the cipher suite.
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }

            // The received signature scheme identifies the certificate key type.
            // Do not use the generic RSA-first lookup when RSA and RSA-PSS keys
            // share the same key identifier.
            // The verification key must come from the peer Certificate received
            // in this session. Never substitute a process-wide configured identity.
            auto pkey = tlskey.find(KID_TLS_SERVER_CERTIFICATE_PUBLIC, scheme_hint->kty);
            if (nullptr == pkey) {
                ret = errorcode_t::invalid_context;
                __leave2;
            }

            // RFC 5246 7.4.3: the signature scheme must be compatible with
            // the actual public key from the peer's end-entity certificate,
            // including the named curve for curve-specific ECDSA schemes.
            hint_advisor_t peer_key_hint;
            crypto_advisor::get_instance()->hintof_pkey(pkey, peer_key_hint);
            bool deprecated_scheme = tlsadvisor->is_deprecated_tls12_signature_scheme(etsigalg);
            bool allow_unsupported = deprecated_scheme || (static_cast<uint16>(etsigalg) == session->get_keyvalue().get(session_debug_unsupported_signature_scheme));
            bool signature_compatible = protection_context.is_signature_algorithm_compatible(etsigalg, peer_key_hint.kty, peer_key_hint.nid, false, allow_unsupported);
            if (false == signature_compatible) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }
            if (tlsadvisor->is_deprecated_tls12_signature_scheme(etsigalg)) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::insufficient_security);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }

            {
                // RFC 8422, EC Curve Type, 3, "named_curve"
                // 1 explicit_prime
                // 2 explicit_char2
                // 3 named_curve
                if (3 == curve_info) {
                    crypto_keyexchange keyexchange;
                    ret = keyexchange.keystore(etcurve, &tlskey, KID_TLS_SERVER_KEY_EXCHANGE, pubkey);
                }
            }

            {
                // hash(client_hello_random + server_hello_random + curve_info + public_key)
                binary_t message;
                binary_append(message, secrets.get(tls_secret_t::client_hello_random));
                binary_append(message, secrets.get(tls_secret_t::server_hello_random));
                binary_append(message, stream + hspos, 3);
                binary_append(message, pubkey_len);
                binary_append(message, pubkey);

                crypto_sign_builder builder;
                auto sign = builder.set_tls_sign_scheme(etsigalg).build();
                if (sign) {
                    ret = sign->verify(pkey, message, sig, sign_flag_format_der);
                    sign->release();
                } else {
                    ret = errorcode_t::not_supported;
                }
            }

#if defined DEBUG
            if (istraceable(trace_category_t::trace_category_net)) {
                trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
                    auto advisor = crypto_advisor::get_instance();
                    auto hint = advisor->hintof_sigscheme(etsigalg);
                    std::string name;
                    if (hint) {
                        name = hint->name;
                    }

                    dbs.autoindent(2);
                    dbs.println("> %s %i (%s)", constexpr_curve_info, curve_info, tlsadvisor->nameof_ec_curve_type(curve_info).c_str());
                    dbs.println("> %s 0x%04x %s", constexpr_curve, etcurve, tlsadvisor->nameof_group(etcurve).c_str());
                    dbs.println("> %s", constexpr_pubkey);
                    dbs.println(" > %s %i", constexpr_pubkey_len, pubkey_len);
                    if (check_trace_level(loglevel_t::loglevel_debug)) {
                        dump_memory(pubkey, &dbs, 16, 4, 0x0, dump_notrunc);
                    }
                    dbs.println("> %s " ANSI_ESCAPE "1;33m%s" ANSI_ESCAPE "0m", constexpr_signature, (errorcode_t::success == ret) ? "true" : "false");
                    dbs.println(" > 0x%04x %s", etsigalg, name.c_str());
                    dbs.println(" > %s %i", constexpr_sig_len, sig_len);
                    if (check_trace_level(loglevel_t::loglevel_debug)) {
                        dump_memory(sig, &dbs, 16, 3, 0x0, dump_notrunc);
                    }
                    dbs.autoindent(0);
                });
            }
#endif

            if (errorcode_t::success != ret) {
                __leave2;
            }
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_handshake_server_key_exchange::do_write_body(tls_direction_t dir, binary_t& bin) {
    return_t ret = errorcode_t::success;
    auto session = get_session();
    auto& protection = session->get_tls_protection();
    auto& secrets = protection.get_secrets();
    auto& tlskey = protection.get_key();
    auto& protection_context = protection.get_protection_context();
    auto advisor = crypto_advisor::get_instance();
    auto tlsadvisor = tls_advisor::get_instance();
    uint8 curve_info = 3;  // named curvev
    tls_group_t curve = tls_group_t{};
    binary_t pubkey;
    binary_t sig;
    crypto_keychain keychain;
    crypto_keyexchange keyexchange;

    {
        auto lambda = [&advisor, &keyexchange, &tlskey, &pubkey, &curve](tls_group_t group, bool* ctrl) -> void {
            auto hint = advisor->hintof_curve_tls_group(group);
            if (hint && (hint->tlsgroup != tls_group_t::unknown)) {
                keyexchange.keygen(group, &tlskey, KID_TLS_SERVER_KEY_EXCHANGE);
                keyexchange.keyshare(group, &tlskey, KID_TLS_SERVER_KEY_EXCHANGE, pubkey);
                curve = group;
                *ctrl = true;  // stop
            }
        };
        protection_context.for_each_supported_groups(lambda);
    }

    tls_signature_identity_t identity;
    ret = tlsadvisor->select_tls12_server_signature_identity(session, identity);
    if (errorcode_t::success != ret) {
        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
        return errorcode_t::handshake_failure;
    }
    const EVP_PKEY* pkey_cert = identity.private_key;
    tls_sigscheme_t sigalg = identity.scheme;

    if (nullptr == pkey_cert || tls_sigscheme_t::unknown == sigalg) {
        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
        return errorcode_t::handshake_failure;
    }

    {
        // sign(client_hello_random + server_hello_random + curve_info + public_key)
        binary_t message;
        binary_append(message, secrets.get(tls_secret_t::client_hello_random));
        binary_append(message, secrets.get(tls_secret_t::server_hello_random));
        binary_append(message, uint8(curve_info));
        binary_append(message, uint16(curve), hton16);
        binary_append(message, uint8(pubkey.size()));
        binary_append(message, pubkey);

        crypto_sign_builder builder;
        auto sign = builder.set_tls_sign_scheme(sigalg).build();
        if (nullptr == sign) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
            return errorcode_t::handshake_failure;
        }
        ret = sign->sign(pkey_cert, message, sig, sign_flag_format_der);
        sign->release();
        if (errorcode_t::success != ret) {
            return ret;
        }
    }

    {
        payload pl;
        pl << new payload_member(uint8(curve_info), constexpr_curve_info)      //
           << new payload_member(uint16(curve), true, constexpr_curve)         //
           << new payload_member(uint8(pubkey.size()), constexpr_pubkey_len)   //
           << new payload_member(pubkey, constexpr_pubkey)                     //
           << new payload_member(uint16(sigalg), true, constexpr_signature)    //
           << new payload_member(uint16(sig.size()), true, constexpr_sig_len)  //
           << new payload_member(sig, constexpr_sig);
        ret = pl.write(bin);
        if (errorcode_t::success != ret) {
            return ret;
        }
    }

#if defined DEBUG
    if (istraceable(trace_category_t::trace_category_net)) {
        trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
            auto advisor = crypto_advisor::get_instance();
            auto hint = advisor->hintof_sigscheme(sigalg);
            std::string name;
            if (hint) {
                name = hint->name;
            }

            dbs.autoindent(2);
            dbs.println("> %s %i (%s)", constexpr_curve_info, curve_info, tlsadvisor->nameof_ec_curve_type(curve_info).c_str());
            dbs.println("> %s 0x%04x %s", constexpr_curve, curve, tlsadvisor->nameof_group(curve).c_str());
            dbs.println("> %s", constexpr_pubkey);
            dbs.println(" > %s %zi", constexpr_pubkey_len, pubkey.size());
            if (check_trace_level(loglevel_t::loglevel_debug)) {
                dump_memory(pubkey, &dbs, 16, 4, 0, dump_notrunc);
            }
            dbs.println("> %s", constexpr_signature);
            dbs.println(" > 0x%04x %s", sigalg, name.c_str());
            dbs.println(" > %s %zi", constexpr_sig_len, sig.size());
            if (check_trace_level(loglevel_t::loglevel_debug)) {
                dump_memory(sig, &dbs, 16, 3, 0, dump_notrunc);
            }
            dbs.autoindent(0);
        });
    }
#endif

    return ret;
}

}  // namespace net
}  // namespace hotplace
