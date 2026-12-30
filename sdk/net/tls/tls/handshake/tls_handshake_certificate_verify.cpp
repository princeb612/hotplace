/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_certificate_verify.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/nostd/enumclass.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/crypto/advisor/crypto_advisor.hpp>
#include <hotplace/sdk/crypto/basic/crypto_sign.hpp>
#include <hotplace/sdk/crypto/basic/evp_pkey.hpp>
#include <hotplace/sdk/crypto/basic/openssl_sign.hpp>
#include <hotplace/sdk/crypto/basic/transcript_hash.hpp>
#include <hotplace/sdk/io/basic/payload.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_certificate_verify.hpp>
#include <hotplace/sdk/net/tls/tls/tls.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

constexpr char constexpr_signature_alg[] = "signature algorithm";
constexpr char constexpr_len[] = "len";
constexpr char constexpr_signature[] = "signature";

static return_t construct_certificate_verify_message(tls_session* session, tls_direction_t dir, basic_stream& message);

tls_handshake_certificate_verify::tls_handshake_certificate_verify(tls_session* session) : tls_handshake(tls_handshake_type_t::certificate_verify, session) {}

tls_handshake_certificate_verify::~tls_handshake_certificate_verify() {}

return_t tls_handshake_certificate_verify::do_preprocess(tls_direction_t dir, tls_io_operation_t opdir) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto session = get_session();
        auto& protection = session->get_tls_protection();
        auto session_status = session->get_session_status();

        // TLS 1.2 CertificateVerify is sent only by a client. Reject the
        // opposite direction before evaluating certificate prerequisites.
        if (protection.is_kindof_tls1_2() && (from_server == dir)) {
            if (tls_io_operation_t::write == opdir) {
                ret = errorcode_t::invalid_parameter;
            } else {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
            }
            __leave2_trace(ret);
        }

        // A server CertificateVerify cannot precede ServerHello in TLS 1.3.
        // Treat a peer message as a protocol violation, but reject a local
        // serialization request without changing the session or queuing an alert.
        if (protection.is_kindof_tls1_3() && (from_server == dir) && (0 == (session_status_server_hello & session_status))) {
            if (tls_io_operation_t::write == opdir) {
                ret = errorcode_t::invalid_parameter;
            } else {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
            }
            __leave2_trace(ret);
        }

        if (protection.is_kindof_tls1_3() && (from_client == dir) && (0 == (session_status_client_finished & session_status)) &&
            (0 != session->get_keyvalue().get(session_tls13_main_handshake_certificate_request)) &&
            (0 == session->get_keyvalue().get(session_tls13_main_handshake_client_certificate_present))) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
            ret = errorcode_t::handshake_failure;
            __leave2_trace(ret);
        }
        if (protection.is_kindof_tls1_3() && (from_client == dir) && session->is_pha_certificate_response_active() &&
            (false == session->pha_certificate_response_has_certificate())) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
            ret = errorcode_t::handshake_failure;
            __leave2_trace(ret);
        }
        // In TLS 1.2 client authentication, CertificateVerify follows ClientKeyExchange.
        // Reject a peer message as a protocol violation and reject local serialization
        // before attempting signature generation when that prerequisite is absent.
        if (protection.is_kindof_tls1_2() && (from_client == dir) && (0 != (session_status_client_cert & session_status)) &&
            (0 == (session_status_client_key_exchange & session_status))) {
            if (tls_io_operation_t::write == opdir) {
                ret = errorcode_t::invalid_parameter;
            } else {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
            }
            __leave2_trace(ret);
        }

        uint32 session_status_prerequisite = 0;
        if (from_client == dir) {
            session_status_prerequisite = session_status_client_cert;
        } else {
            session_status_prerequisite = session_status_server_cert;
        }
        if (session_status_prerequisite != (session_status_prerequisite & session_status)) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::certificate_required);
            session->reset_session_status();
            ret = errorcode_t::handshake_failure;
            __leave2_trace(ret);
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_handshake_certificate_verify::do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto session = get_session();
        auto hspos = offsetof_header();
        auto& protection = session->get_tls_protection();

        protection.update_transcript_hash(session, stream + hspos, get_size());

        if (from_client == dir) {
            session->update_session_status(session_status_client_cert_verified);
            if (protection.is_kindof_tls1_3() && session->is_pha_certificate_response_active()) {
                session->mark_pha_certificate_response_certificate_verified();
            }
        } else {
            session->update_session_status(session_status_server_cert_verified);
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_handshake_certificate_verify::sign_certverify(const EVP_PKEY* pkey, tls_direction_t dir, tls_sigscheme_t& scheme, binary_t& signature) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == pkey) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto session = get_session();
        tls_protection& protection = session->get_tls_protection();
        auto& base_context = protection.get_protection_context();
        protection_context response_context = base_context;
        protection_context* selected_context = &base_context;
        if ((from_client == dir) && protection.is_kindof_tls1_3() && session->is_pha_certificate_response_active()) {
            std::vector<tls_sigscheme_t> algorithms;
            if (false == session->get_pha_certificate_response_signature_algorithms(algorithms)) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::internal_error);
                ret = errorcode_t::internal_error;
                __leave2;
            }
            response_context.clear_certificate_request_signature_algorithms();
            for (const auto& algorithm : algorithms) {
                response_context.add_certificate_request_signature_algorithm(algorithm);
            }
            selected_context = &response_context;
        }
        // tls_advisor* tlsadvisor = tls_advisor::get_instance();

        auto advisor = crypto_advisor::get_instance();
        hint_advisor_t key_hint;
        advisor->hintof_pkey(pkey, key_hint);
        if (from_client == dir) {
            if (tls_sigscheme_t::unknown == scheme) {
                scheme = selected_context->select_certificate_request_signature_algorithm(key_hint.kty, key_hint.nid, protection.is_kindof_tls1_3());
            } else if (false == selected_context->is_certificate_request_signature_algorithm_allowed(scheme, key_hint.kty, key_hint.nid, protection.is_kindof_tls1_3())) {
                ret = errorcode_t::not_supported;
                __leave2;
            }
        } else if (tls_sigscheme_t::unknown == scheme) {
            scheme = selected_context->select_signature_algorithm(key_hint.kty, key_hint.nid, protection.is_kindof_tls1_3());
        } else if (false == selected_context->is_signature_algorithm_allowed(scheme, key_hint.kty, key_hint.nid, protection.is_kindof_tls1_3())) {
            ret = errorcode_t::not_supported;
            __leave2;
        }
        if (tls_sigscheme_t::unknown == scheme) {
            ret = errorcode_t::not_supported;
            __leave2;
        }

        crypto_sign_builder builder;
        auto sign = builder.set_tls_sign_scheme(scheme).build();
        if (sign) {
            basic_stream tosign;
            construct_certificate_verify_message(session, dir, tosign);

            ret = sign->sign(pkey, tosign.data(), tosign.size(), signature, sign_flag_format_der);

            sign->release();
        } else {
            ret = errorcode_t::not_supported;
        }
    }
    __finally2 {}

    return ret;
}

return_t tls_handshake_certificate_verify::verify_certverify(const EVP_PKEY* pkey, tls_direction_t dir, tls_sigscheme_t scheme, const binary_t& signature) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == pkey) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto session = get_session();
        auto& protection = session->get_tls_protection();
        auto& base_context = protection.get_protection_context();
        protection_context response_context = base_context;
        protection_context* selected_context = &base_context;
        if ((from_client == dir) && protection.is_kindof_tls1_3() && session->is_pha_certificate_response_active()) {
            std::vector<tls_sigscheme_t> algorithms;
            if (false == session->get_pha_certificate_response_signature_algorithms(algorithms)) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::missing_extension);
                // Preserve TLS 1.3 record protection until the socket layer flushes
                // the protected fatal alert and retires the PHA/session state.
                ret = errorcode_t::bad_format;
                __leave2;
            }
            response_context.clear_certificate_request_signature_algorithms();
            for (const auto& algorithm : algorithms) {
                response_context.add_certificate_request_signature_algorithm(algorithm);
            }
            selected_context = &response_context;
        }

        if (protection.is_kindof_tls1_2() && (from_client == dir)) {
            // RFC 9155 Section 5: a server MUST abort when a client CertificateVerify
            // uses MD5 or SHA-1. The scheme must also have been offered in the
            // CertificateRequest and match the public key from the client certificate.
            if (tls_advisor::get_instance()->is_deprecated_tls12_signature_scheme(scheme)) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                ret = errorcode_t::bad_format;
                __leave2;
            }

            auto advisor = crypto_advisor::get_instance();
            hint_advisor_t key_hint;
            advisor->hintof_pkey(pkey, key_hint);
            if (false == selected_context->is_certificate_request_signature_algorithm_allowed(scheme, key_hint.kty, key_hint.nid, false)) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                ret = errorcode_t::bad_format;
                __leave2;
            }
        }

        if (protection.is_kindof_tls1_3()) {
            bool has_offer = (from_client == dir) ? selected_context->has_certificate_request_signature_algorithms() : selected_context->has_signature_algorithms();
            if (false == has_offer) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::missing_extension);
                ret = errorcode_t::bad_format;
                __leave2;
            }

            auto advisor = crypto_advisor::get_instance();
            hint_advisor_t key_hint;
            advisor->hintof_pkey(pkey, key_hint);
            bool scheme_valid = false;
            if (from_client == dir) {
                // A client CertificateVerify MUST use a scheme in the CertificateRequest correlated to this PHA response.
                scheme_valid = selected_context->is_certificate_request_signature_algorithm_allowed(scheme, key_hint.kty, key_hint.nid, true);
            } else {
                // The client cannot establish the §4.4.3 certificate-chain exception here because
                // chain validation is external. Accept an unoffered server scheme only if it is
                // locally supported, TLS 1.3-valid, and compatible with the certificate key.
                scheme_valid = selected_context->is_signature_algorithm_compatible(scheme, key_hint.kty, key_hint.nid, true);
            }
            if (false == scheme_valid) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                // Keep the TLS 1.3 record-protection state intact until the socket layer
                // flushes the protected fatal alert; it retires the PHA/session state afterward.
                ret = errorcode_t::bad_format;
                __leave2;
            }
        }

        crypto_sign_builder builder;
        auto sign = builder.set_tls_sign_scheme(scheme).build();
        if (sign) {
            /**
             * RFC 8446 4.4.  Authentication Messages
             *
             *  CertificateVerify:  A signature over the value
             *     Transcript-Hash(Handshake Context, Certificate).
             *
             * RFC 8446 4.4.3.  Certificate Verify
             *
             * https://tls13.xargs.org/#server-certificate-verify/annotated
             */

            basic_stream tosign;
            construct_certificate_verify_message(session, dir, tosign);

            /**
             * RSASSA-PSS     | RSA     |
             * ECDSA          | ECDSA   | ASN.1 DER (30 || length || 02 || r_length || r || 02 || s_length || s)
             * EdDSA          | Ed25519 | 64 bytes
             * EdDSA          | Ed448   | 114 bytes
             * RSA-PCKS1 v1.5 | RSA     |
             *
             * ECDSA signature
             * hash     | R  | S  | R||S
             * sha2-256 | 32 | 32 | 64
             * sha2-384 | 48 | 48 | 96
             * sha2-512 | 66 | 66 | 132
             *
             * RFC 3279 2.2.3 ECDSA Signature Algorithm
             *   When signing, the ECDSA algorithm generates two values.  These values
             *   are commonly referred to as r and s.  To easily transfer these two
             *   values as one signature, they MUST be ASN.1 encoded using the
             *   following ASN.1 structure:
             *
             *      Ecdsa-Sig-Value  ::=  SEQUENCE  {
             *           r     INTEGER,
             *           s     INTEGER  }
             */

            auto msgdata = tosign.data();
            auto msgsize = tosign.size();
            ret = sign->verify(pkey, msgdata, msgsize, signature, sign_flag_format_der);
            if (errorcode_t::success != ret) {
                // RFC 8446 4.4.3: a failed CertificateVerify signature MUST abort
                // the handshake with a fatal decrypt_error alert.
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decrypt_error);
            }

            sign->release();
        } else {
            ret = errorcode_t::not_supported;
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_handshake_certificate_verify::do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == stream) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        // RFC 8446 2.  Protocol Overview
        // CertificateVerify:  A signature over the entire handshake using the
        //    private key corresponding to the public key in the Certificate
        //    message.  This message is omitted if the endpoint is not
        //    authenticating via a certificate.  [Section 4.4.3]

        // RFC 4346 7.4.8. Certificate verify

        tls_advisor* tlsadvisor = tls_advisor::get_instance();
        auto session = get_session();
        const size_t body_end = offsetof_body() + get_body_size();
        if ((body_end > size) || (pos > body_end)) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
            session->reset_session_status();
            ret = errorcode_t::bad_format;
            __leave2_trace(ret);
        }
        // tls_protection& protection = session->get_tls_protection();

        uint16 scheme = 0;
#if defined DEBUG
        uint16 len = 0;
#endif
        binary_t signature;
        {
            payload pl;
            pl << new payload_member(uint16(0), true, constexpr_signature_alg)  //
               << new payload_member(uint16(0), true, constexpr_len)            //
               << new payload_member(binary_t(), constexpr_signature);
            pl.set_reference_value(constexpr_signature, constexpr_len);
            ret = pl.read(stream, body_end, pos);
            if ((errorcode_t::success != ret) || (pos != body_end)) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                session->reset_session_status();
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }

            scheme = pl.t_value_of<uint16>(constexpr_signature_alg);
#if defined DEBUG
            len = pl.t_value_of<uint16>(constexpr_len);
#endif
            pl.get_binary(constexpr_signature, signature);
        }

        // $ openssl x509 -pubkey -noout -in server.crt > server.pub
        // public key from server certificate or handshake 0x11 certificate
        const char* kid = nullptr;
        if (from_server == dir) {
            kid = KID_TLS_SERVER_CERTIFICATE_PUBLIC;  // Server Certificate
        } else {
            kid = KID_TLS_CLIENT_CERTIFICATE_PUBLIC;  // Client Certificate (Client Authentication, optional)
        }

        crypto::X509_ptr peer_certificate;
        crypto::EVP_PKEY_ptr peer_public_key;
        const EVP_PKEY* pkey = nullptr;
        if (session->get_tls_protection().is_kindof_tls1_3()) {
            auto peer_chain = session->get_tls13_peer_certificate_chain(dir);
            if (peer_chain.empty()) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::certificate_required);
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }

            const auto& leaf_der = peer_chain.front();
            const unsigned char* cursor = leaf_der.data();
            peer_certificate.reset(d2i_X509(nullptr, &cursor, static_cast<long>(leaf_der.size())));
            if ((false == static_cast<bool>(peer_certificate)) || (cursor != leaf_der.data() + leaf_der.size())) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::bad_certificate);
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }

            peer_public_key.reset(X509_get_pubkey(peer_certificate.get()));
            if (false == static_cast<bool>(peer_public_key)) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::bad_certificate);
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }
            pkey = peer_public_key.get();
        } else {
            pkey = tlsadvisor->get_key(session, kid);
        }

        t_enum_type<tls_sigscheme_t> etscheme(scheme);
        ret = verify_certverify(pkey, dir, etscheme, signature);

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
                auto advisor = crypto_advisor::get_instance();
                auto hint = advisor->hintof_sigscheme(etscheme);
                std::string name;
                if (hint) {
                    name = hint->name;
                }
                dbs.autoindent(1);
                dbs.println(" > %s 0x%04x %s", constexpr_signature_alg, etscheme, name.c_str());
                dbs.println(" > %s 0x%04x(%i)", constexpr_len, len, len);
                // dbs.println(" > tosign");
                // dump_memory(tosign, &dbs, 16, 3, 0x00, dump_notrunc);
                dbs.println(" > %s " ANSI_ESCAPE "1;33m%s" ANSI_ESCAPE "0m", constexpr_signature, (errorcode_t::success == ret) ? "true" : "false");
                if (check_trace_level(loglevel_t::loglevel_debug)) {
                    dump_memory(signature, &dbs, 16, 3, 0x00, dump_notrunc);
                }
                dbs.autoindent(0);
            });
        }
#endif
    }
    __finally2 {}
    return ret;
}

return_t tls_handshake_certificate_verify::do_write_body(tls_direction_t dir, binary_t& bin) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto session = get_session();
        tls_advisor* tlsadvisor = tls_advisor::get_instance();

        const char* kid = (from_server == dir) ? KID_TLS_SERVER_CERTIFICATE_PRIVATE : KID_TLS_CLIENT_CERTIFICATE_PRIVATE;
        const bool tls13 = session->get_tls_protection().is_kindof_tls1_3();
        const uint32 session_status = session->get_session_status();
        const bool post_handshake_auth =
            tls13 && (from_client == dir) && (0 != (session_status_server_finished & session_status)) && (0 != (session_status_client_finished & session_status));
        const bool main_handshake_client_certificate =
            tls13 && (from_client == dir) && (false == post_handshake_auth) && (0 != session->get_keyvalue().get(session_tls13_main_handshake_certificate_request));
        std::shared_ptr<const tls13_server_signature_identity_t> server_identity;
        std::shared_ptr<const tls13_client_signature_identity_t> client_identity;
        const EVP_PKEY* pkey = nullptr;
        tls_sigscheme_t scheme = tls_sigscheme_t::unknown;
        if ((from_server == dir) && tls13) {
            server_identity = session->get_tls13_server_signature_identity();
            if (server_identity) {
                pkey = server_identity->private_key.get();
                scheme = server_identity->scheme;
            }
        } else if (post_handshake_auth) {
            client_identity = session->get_pha_certificate_response_client_signature_identity();
            if (client_identity) {
                pkey = client_identity->private_key.get();
                scheme = client_identity->scheme;
            }
        } else if (main_handshake_client_certificate) {
            client_identity = session->get_tls13_client_signature_identity();
            if (client_identity) {
                pkey = client_identity->private_key.get();
                scheme = client_identity->scheme;
            }
        } else {
            pkey = tlsadvisor->get_key(session, kid);
        }
        if (nullptr == pkey) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::no_certificate);
            session->reset_session_status();
            ret = errorcode_t::missing_certificate;
            __leave2;
        }

        binary_t signature;
        ret = sign_certverify(pkey, dir, scheme, signature);
        if (errorcode_t::success != ret) {
            if (errorcode_t::not_supported == ret) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
            }
            __leave2;
        }

        payload pl;
        pl << new payload_member(uint16(scheme), true, constexpr_signature_alg)  //
           << new payload_member(uint16(signature.size()), true, constexpr_len)  //
           << new payload_member(signature, constexpr_signature);
        ret = pl.write(bin);
        if (errorcode_t::success != ret) {
            __leave2;
        }
    }
    __finally2 {}
    return ret;
}

static return_t construct_certificate_verify_message(tls_session* session, tls_direction_t dir, basic_stream& message) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto& protection = session->get_tls_protection();

        binary_t transcripthash;
        auto hash = protection.get_transcript_hash();  // hash(client_hello .. certificate)
        if (hash) {
            hash->digest(transcripthash);
            hash->release();
        }

        constexpr char constexpr_context_server[] = "TLS 1.3, server CertificateVerify";
        constexpr char constexpr_context_client[] = "TLS 1.3, client CertificateVerify";
        message.fill(64, 0x20);  // octet 32 (0x20) repeated 64 times
        if (from_server == dir) {
            message << constexpr_context_server;  // context string
        } else {
            message << constexpr_context_client;
        }
        message.fill(1, 0x00);                                        // single 0 byte
        message.write(transcripthash.data(), transcripthash.size());  // content to be signed
    }
    __finally2 {}
    return ret;
}

}  // namespace net
}  // namespace hotplace
