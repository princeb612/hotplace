/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_certificate.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/crypto/advisor/crypto_advisor.hpp>
#include <hotplace/sdk/crypto/basic/crypto_keychain.hpp>
#include <hotplace/sdk/crypto/basic/evp_pkey.hpp>
#include <hotplace/sdk/io/basic/payload.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_status_request.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_certificate.hpp>
#include <hotplace/sdk/net/tls/tls/tls.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

constexpr char constexpr_request_context_len[] = "request context len";
constexpr char constexpr_request_context[] = "request context";
constexpr char constexpr_certificates_len[] = "certificates len";
constexpr char constexpr_certificates[] = "certificates";
constexpr char constexpr_certificate_len[] = "certificate len";
constexpr char constexpr_certificate[] = "certificate";
constexpr char constexpr_group_tls13[] = "tls1.3";
constexpr char constexpr_certificate_extensions_len[] = "certificate extensions len";

static bool tls_server_certificate_key_size_is_acceptable(const X509* certificate) {
    if (nullptr == certificate) {
        return false;
    }
    crypto::EVP_PKEY_ptr public_key(X509_get_pubkey(const_cast<X509*>(certificate)));
    if (nullptr == public_key.get()) {
        return false;
    }
    const crypto_kty_t key_type = crypto::ktyof_evp_pkey(public_key.get());
    if ((kty_rsa != key_type) && (kty_rsapss != key_type)) {
        return true;
    }
    return EVP_PKEY_get_bits(public_key.get()) >= 2048;
}
constexpr char constexpr_certificate_extensions[] = "certificate extensions";
constexpr char constexpr_record_type[] = "record type";

// RFC 10015 Section 2 / Table 5: a TLS 1.2 client certificate must not use
// fixed-DH or fixed-ECDH authentication. DH public keys are unambiguous. EC
// certificates use the same SubjectPublicKeyInfo OID for ECDSA and ECDH, so
// KeyUsage distinguishes an ECDH-only key from a signing-capable ECDSA key.
// If KeyUsage is absent, X.509 does not restrict the key to key agreement.
static bool tls12_client_certificate_uses_fixed_dh_type(const X509* certificate) {
    if (nullptr == certificate) {
        return false;
    }

    crypto::EVP_PKEY_ptr public_key(X509_get_pubkey(const_cast<X509*>(certificate)));
    if (nullptr == public_key.get()) {
        return false;
    }

    const crypto_kty_t key_type = crypto::ktyof_evp_pkey(public_key.get());
    if (kty_dh == key_type) {
        return true;
    }
    if (kty_ec != key_type) {
        return false;
    }

    if (X509_get_ext_by_NID(const_cast<X509*>(certificate), NID_key_usage, -1) < 0) {
        return false;
    }

    int critical = -1;
    std::unique_ptr<ASN1_BIT_STRING, decltype(&ASN1_BIT_STRING_free)> key_usage(
        static_cast<ASN1_BIT_STRING*>(X509_get_ext_d2i(const_cast<X509*>(certificate), NID_key_usage, &critical, nullptr)), ASN1_BIT_STRING_free);
    if (nullptr == key_usage.get()) {
        // A present but undecodable KeyUsage extension is not a usable credential.
        return true;
    }

    const bool digital_signature = (1 == ASN1_BIT_STRING_get_bit(key_usage.get(), 0));
    const bool key_agreement = (1 == ASN1_BIT_STRING_get_bit(key_usage.get(), 4));
    return key_agreement && (false == digital_signature);
}

static bool is_valid_tls13_peer_certificate(const binary_t& der, bool leaf) {
    if (der.empty()) {
        return false;
    }

    const unsigned char* cursor = der.data();
    crypto::X509_ptr certificate(d2i_X509(nullptr, &cursor, static_cast<long>(der.size())));
    if ((false == static_cast<bool>(certificate)) || (cursor != der.data() + der.size())) {
        return false;
    }

    if (leaf) {
        // RFC 8446 4.4.2.2: TLS 1.3 certificate authentication requires X.509v3.
        if (2 != X509_get_version(certificate.get())) {
            return false;
        }

        // RFC 8446 4.4.2.2: if KeyUsage is present, digitalSignature is required.
        if (X509_get_ext_by_NID(certificate.get(), NID_key_usage, -1) >= 0) {
            int critical = -1;
            std::unique_ptr<ASN1_BIT_STRING, decltype(&ASN1_BIT_STRING_free)> key_usage(
                static_cast<ASN1_BIT_STRING*>(X509_get_ext_d2i(certificate.get(), NID_key_usage, &critical, nullptr)), ASN1_BIT_STRING_free);
            if ((false == static_cast<bool>(key_usage)) || (1 != ASN1_BIT_STRING_get_bit(key_usage.get(), 0))) {
                return false;
            }
        }
    }

    return true;
}

tls_handshake_certificate::tls_handshake_certificate(tls_session* session) : tls_handshake(tls_handshake_type_t::certificate, session) {}

tls_handshake_certificate::~tls_handshake_certificate() {}

void tls_handshake_certificate::set_certificate_entry_index(uint16 index) { _certificate_entry_index = index; }

uint16 tls_handshake_certificate::get_certificate_entry_index() const { return _certificate_entry_index; }

const binary_t& tls_handshake_certificate::get_request_context() const { return _request_context; }

void tls_handshake_certificate::set_request_context(const binary_t& context) { _request_context = context; }

void tls_handshake_certificate::set_empty_certificate(bool empty) { _empty_certificate = empty; }

return_t tls_handshake_certificate::do_preprocess(tls_direction_t dir, tls_io_operation_t opdir) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto session = get_session();
        auto& protection = session->get_tls_protection();
        auto session_status = session->get_session_status();
        uint32 session_status_prerequisite = session_status_client_hello | session_status_server_hello;
        if (protection.is_kindof_tls1_3()) {
            session_status_prerequisite |= session_status_encrypted_extensions;
        }
        if (session_status_prerequisite != (session_status_prerequisite & session_status)) {
            // An invalid peer message is a protocol violation; a locally
            // requested message in the same state is a serialization error.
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

return_t tls_handshake_certificate::do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size) {
    return_t ret = errorcode_t::success;
    __try2 {
        // tls_advisor* tlsadvisor = tls_advisor::get_instance();
        auto session = get_session();
        auto hspos = offsetof_header();
        auto& protection = session->get_tls_protection();
        auto hssize = get_size();

        {
            ret = protection.update_transcript_hash(session, stream + hspos, hssize);
            if (errorcode_t::success != ret) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::internal_error);
                session->reset_session_status();
                __leave2_trace(ret);
            }
            if (from_server == dir) {
                session->update_session_status(session_status_server_cert);
                if (protection.is_kindof_tls1_2()) {
                    session->get_keyvalue().set(session_tls12_status_response_pending,
                                                0 != session->get_keyvalue().get(session_tls12_status_request_acknowledged) ? 1 : 0);
                }
            } else if (from_client == dir) {
                session->update_session_status(session_status_client_cert);
                uint32 session_status = session->get_session_status();
                bool post_handshake_auth =
                    protection.is_kindof_tls1_3() && (0 != (session_status_server_finished & session_status)) && (0 != (session_status_client_finished & session_status));
                if (post_handshake_auth) {
                    session->set_pha_certificate_response(_request_context, _certificate_present);
                    session->mark_pha_certificate_response_certificate();
                } else if (protection.is_kindof_tls1_3() && (0 != session->get_keyvalue().get(session_tls13_main_handshake_certificate_request))) {
                    session->get_keyvalue().set(session_tls13_main_handshake_client_certificate_present, _certificate_present ? 1 : 0);
                }
            }
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_handshake_certificate::do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == stream) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        // RFC 8446 2.  Protocol Overview
        // Certificate:  The certificate of the endpoint and any per-certificate
        //    extensions.  This message is omitted by the server if not
        //    authenticating with a certificate and by the client if the server
        //    did not send CertificateRequest (thus indicating that the client
        //    should not authenticate with a certificate).  Note that if raw
        //    public keys [RFC7250] or the cached information extension
        //    [RFC7924] are in use, then this message will not contain a
        //    certificate but rather some other value corresponding to the
        //    server's long-term key.  [Section 4.4.2]

        // RFC 4346 7.4.2. Server Certificate
        //  opaque ASN.1Cert<1..2^24-1>;
        //  struct {
        //      ASN.1Cert certificate_list<0..2^24-1>;
        //  } Certificate;
        // RFC 4346 7.4.3. Server Key Exchange Message
        // RFC 4346 7.4.6. Client certificate
        // RFC 4346 7.4.7. Client Key Exchange Message

        tls_advisor* tlsadvisor = tls_advisor::get_instance();
        auto session = get_session();
        auto& protection = session->get_tls_protection();
        auto tls_version = protection.get_tls_version();
        auto is_tls13 = tlsadvisor->is_kindof_tls1_3(tls_version);
        uint32 session_status = session->get_session_status();
        const bool post_handshake_auth =
            is_tls13 && (from_client == dir) && (0 != (session_status_server_finished & session_status)) && (0 != (session_status_client_finished & session_status));
        const bool main_handshake_client_certificate = is_tls13 && (from_client == dir) && (false == post_handshake_auth);
        if (main_handshake_client_certificate && (0 == session->get_keyvalue().get(session_tls13_main_handshake_certificate_request))) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
            session->reset_session_status();
            ret = errorcode_t::handshake_failure;
            __leave2_trace(ret);
        }
        const auto reset_session_status_on_failure = [&]() -> void {
            if (false == post_handshake_auth) {
                session->reset_session_status();
            }
        };

        const size_t body_end = offsetof_body() + get_body_size();
        if ((body_end > size) || (pos > body_end)) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
            reset_session_status_on_failure();
            ret = errorcode_t::bad_format;
            __leave2_trace(ret);
        }

        crypto_keychain keychain;
#if defined DEBUG
        uint8 request_context_len = 0;
#endif
        uint32 certificates_len = 0;
        binary_t certificates;
        {
            payload pl;
            pl << new payload_member(uint8(0), constexpr_request_context_len, constexpr_group_tls13)  // TLS 1.3
               << new payload_member(binary_t(), constexpr_request_context, constexpr_group_tls13)    // TLS 1.3
               << new payload_member(uint24_t(0), constexpr_certificates_len)                         //
               << new payload_member(binary_t(), constexpr_certificates);                             //
            pl.set_group(constexpr_group_tls13, is_tls13);
            pl.set_reference_value(constexpr_request_context, constexpr_request_context_len);
            pl.set_reference_value(constexpr_certificates, constexpr_certificates_len);
            pl.set_reference_value(constexpr_certificate_extensions, constexpr_certificate_extensions_len);
            ret = pl.read(stream, body_end, pos);
            if ((errorcode_t::success != ret) || (pos != body_end)) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                reset_session_status_on_failure();
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }

#if defined DEBUG
            request_context_len = pl.t_value_of<uint8>(constexpr_request_context_len);
#endif
            certificates_len = pl.t_value_of<uint32>(constexpr_certificates_len);
            _certificate_present = (0 != certificates_len);
            pl.get_binary(constexpr_request_context, _request_context);
            pl.get_binary(constexpr_certificates, certificates);
        }

        if (is_tls13) {
            if (from_client == dir) {
                if (post_handshake_auth) {
                    if (false == session->has_pending_certificate_request_context(_request_context)) {
                        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                        // Preserve TLS 1.3 one-RTT protection until the socket
                        // layer flushes the protected fatal alert and retires the session.
                        ret = errorcode_t::bad_format;
                        __leave2_trace(ret);
                    }
                } else if (false == _request_context.empty()) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                    ret = errorcode_t::bad_format;
                    __leave2_trace(ret);
                }
            } else if (false == _request_context.empty()) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }
        }

        // RFC 8446 4.4.2.4: a server Certificate message must contain at least one certificate.
        // An empty client Certificate message remains valid when client authentication is requested.
        if (is_tls13 && (from_server == dir) && (0 == certificates_len)) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
            reset_session_status_on_failure();
            ret = errorcode_t::bad_format;
            __leave2_trace(ret);
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
                dbs.autoindent(1);
                dbs.println(" > %s %i", constexpr_request_context_len, request_context_len);
                dbs.println(" > %s 0x%04x(%i)", constexpr_certificates_len, certificates_len, certificates_len);
                dbs.autoindent(0);
            });
        }
#endif

        auto& servercert = protection.get_key();
        keydesc desc(use_sig);
        if (from_server == dir) {
            desc.set_kid(KID_TLS_SERVER_CERTIFICATE_PUBLIC);
        } else {
            desc.set_kid(KID_TLS_CLIENT_CERTIFICATE_PUBLIC);
        }

        std::vector<binary_t> peer_certificate_chain;
        uint16 idx = 0;
        size_t cpos = 0;
        while (cpos < certificates_len) {
            if (certificates_len - cpos < 3) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                reset_session_status_on_failure();
                ret = errorcode_t::bad_format;
                break;
            }

            const size_t certificate_entry_start = cpos;
            // [0] server certificate                 ex. Issuer: C=US, O=Google Trust Services, CN=WE2
            // [1] intermediate certificate authority ex. Issuer: C=US, O=Google Trust Services LLC, CN=GTS Root R4
            // [2] root certificate authority         ex. Issuer: C=BE, O=GlobalSign nv-sa, OU=Root CA, CN=GlobalSign Root CA

            payload pl;
            pl << new payload_member(uint24_t(0), constexpr_certificate_len)                                        //
               << new payload_member(binary_t(), constexpr_certificate)                                             //
               << new payload_member(uint16(0), true, constexpr_certificate_extensions_len, constexpr_group_tls13)  //
               << new payload_member(binary_t(), constexpr_certificate_extensions, constexpr_group_tls13);          //
            pl.set_group(constexpr_group_tls13, is_tls13);
            pl.set_reference_value(constexpr_certificate, constexpr_certificate_len);
            pl.set_reference_value(constexpr_certificate_extensions, constexpr_certificate_extensions_len);

            ret = pl.read(certificates.data(), certificates.size(), cpos);
            if ((errorcode_t::success != ret) || (cpos <= certificate_entry_start)) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                reset_session_status_on_failure();
                ret = errorcode_t::bad_format;
                break;
            }

            binary_t cert;

#if defined DEBUG
            uint32 certificate_len = pl.t_value_of<uint32>(constexpr_certificate_len);
#endif
            pl.get_binary(constexpr_certificate, cert);
            if (cert.empty()) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                reset_session_status_on_failure();
                ret = errorcode_t::bad_format;
                break;
            }

            // Only the leaf client certificate determines ClientCertificateType.
            // Do not apply this check to intermediates or to server certificates.
            if ((0 == idx) && (from_client == dir) && protection.is_kindof_tls1_2()) {
                const unsigned char* cursor = cert.data();
                crypto::X509_ptr peer_certificate(d2i_X509(nullptr, &cursor, static_cast<long>(cert.size())));
                if (peer_certificate && (cursor == cert.data() + cert.size()) && tls12_client_certificate_uses_fixed_dh_type(peer_certificate.get())) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unsupported_certificate);
                    reset_session_status_on_failure();
                    ret = errorcode_t::bad_format;
                    break;
                }
            }

#if defined DEBUG
            uint16 extensions_len = 0;
#endif
            binary_t cert_extensions;

            if (is_tls13) {
#if defined DEBUG
                extensions_len = pl.t_value_of<uint16>(constexpr_certificate_extensions_len);
#endif
                pl.get_binary(constexpr_certificate_extensions, cert_extensions);
            }

#if defined DEBUG
            if (istraceable(trace_category_t::trace_category_net)) {
                trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
                    dbs.println("   > %s [%i] 0x%04x(%i)", constexpr_certificate_len, idx, certificate_len, certificate_len);
                    if (is_tls13) {
                        dbs.println("   > %s [%i] 0x%04x(%i)", constexpr_certificate_extensions_len, idx, extensions_len, extensions_len);
                    }
                });
            }
#endif

            if (is_tls13) {
                if (false == is_valid_tls13_peer_certificate(cert, 0 == idx)) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::bad_certificate);
                    reset_session_status_on_failure();
                    ret = errorcode_t::bad_format;
                    break;
                }
                peer_certificate_chain.emplace_back(cert);
            }

            keydesc kd(desc);
            if (0 == idx) {
                ret = keychain.load_der(&servercert, cert.data(), cert.size(), std::move(kd));
                if (errorcode_t::success != ret) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::bad_certificate);
                    reset_session_status_on_failure();
                    ret = errorcode_t::bad_format;
                    break;
                }
            } else {
#if defined DEBUG
                if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
                    crypto_key temp;
                    keychain.load_der(&temp, cert.data(), cert.size(), std::move(kd));
                }
#endif
            }

            if (is_tls13 && (false == cert_extensions.empty())) {
                set_certificate_entry_index(idx);
                tls_extensions extensions;
                ret = extensions.read(this, dir, cert_extensions);
                if (errorcode_t::success != ret) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                    reset_session_status_on_failure();
                    ret = errorcode_t::bad_format;
                    break;
                }
            }

            idx++;
        }

        if (errorcode_t::success != ret) {
            __leave2_trace(ret);
        }

        if (cpos != certificates_len) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
            reset_session_status_on_failure();
            ret = errorcode_t::bad_format;
            __leave2_trace(ret);
        }

        if (is_tls13) {
            // An empty client Certificate deliberately clears the peer identity.
            session->set_tls13_peer_certificate_chain(dir, peer_certificate_chain);
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
                dbs.autoindent(1);
                auto dump_crypto_key = [&](const crypto_key_object* item, void*) -> void {
                    if (item->get_desc().get_kid_str() == desc.get_kid_str()) {
                        dbs.println(R"(> kid "%s")", item->get_desc().get_kid_cstr());
                        dump_key(item->get_pkey(), &dbs, 16, 3, dump_notrunc);
                    }
                };
                servercert.for_each(dump_crypto_key, nullptr);
                dbs.autoindent(0);
            });
        }
#endif
    }
    __finally2 {}
    return ret;
}

return_t tls_handshake_certificate::do_write_body(tls_direction_t dir, binary_t& bin) {
    return_t ret = errorcode_t::success;
    __try2 {
#ifdef DEBUG
        auto trace_certificate_write = [](const char* event, return_t result, size_t chain_size, bool has_identity, bool has_certificate) -> void {
            if (istraceable(trace_category_t::trace_category_net)) {
                trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
                    dbs.println("TLS Certificate write: %s ret=%i chain=%i identity=%i certificate=%i", event, static_cast<int>(result), static_cast<int>(chain_size),
                                has_identity ? 1 : 0, has_certificate ? 1 : 0);
                });
            }
        };
#endif
        tls_advisor* tlsadvisor = tls_advisor::get_instance();
        auto session = get_session();

        auto tls_version = session->get_tls_protection().get_tls_version();
        bool is_tls13 = tlsadvisor->is_kindof_tls1_3(tls_version);
        uint32 session_status = session->get_session_status();
        bool post_handshake_auth = is_tls13 && (0 != (session_status_server_finished & session_status)) && (0 != (session_status_client_finished & session_status));
        bool main_handshake_client_certificate =
            is_tls13 && (from_client == dir) && (false == post_handshake_auth) && (0 != session->get_keyvalue().get(session_tls13_main_handshake_certificate_request));
        if (is_tls13 && (from_client == dir) && (false == post_handshake_auth) && (false == main_handshake_client_certificate)) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (_request_context.size() > 255) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (_empty_certificate && ((false == is_tls13) || (from_client != dir) || ((false == post_handshake_auth) && (false == main_handshake_client_certificate)))) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (is_tls13) {
            if ((from_client == dir) && post_handshake_auth) {
                if (false == session->has_pending_certificate_request_context(_request_context)) {
                    ret = errorcode_t::invalid_parameter;
                    __leave2;
                }
            } else if (false == _request_context.empty()) {
                ret = errorcode_t::invalid_parameter;
                __leave2;
            }
        } else if (false == _request_context.empty()) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        const char* kid = nullptr;
        if (from_server == dir) {
            kid = KID_TLS_SERVER_CERTIFICATE_PUBLIC;
        } else {
            kid = KID_TLS_CLIENT_CERTIFICATE_PUBLIC;
        }

        std::vector<const X509*> certificate_chain;
        if (false == _empty_certificate) {
            if ((from_server == dir) && is_tls13) {
                auto identity = session->get_tls13_server_signature_identity();
#ifdef DEBUG
                trace_certificate_write("cached identity", ret, 0, static_cast<bool>(identity), identity && static_cast<bool>(identity->certificate));
#endif
                if (false == static_cast<bool>(identity)) {
                    ret = tlsadvisor->select_tls13_server_signature_identity(session, identity);
#ifdef DEBUG
                    trace_certificate_write("identity selection", ret, 0, static_cast<bool>(identity), identity && static_cast<bool>(identity->certificate));
#endif
                    if (errorcode_t::success != ret) {
                        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
                        session->reset_session_status();
                        ret = errorcode_t::handshake_failure;
                        __leave2;
                    }
                    session->set_tls13_server_signature_identity(identity);
                    identity = session->get_tls13_server_signature_identity();
                }
#ifdef DEBUG
                trace_certificate_write("identity cached", ret, 0, static_cast<bool>(identity), identity && static_cast<bool>(identity->certificate));
#endif
                if ((false == static_cast<bool>(identity)) || (false == static_cast<bool>(identity->certificate))) {
#ifdef DEBUG
                    trace_certificate_write("identity or certificate missing", ret, 0, static_cast<bool>(identity), identity && static_cast<bool>(identity->certificate));
#endif
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
                    session->reset_session_status();
                    ret = errorcode_t::handshake_failure;
                    __leave2;
                }
                if (identity->certificate_chain.empty()) {
                    certificate_chain.emplace_back(identity->certificate.get());
                } else {
                    for (const auto& certificate : identity->certificate_chain) {
                        if (certificate) {
                            certificate_chain.emplace_back(certificate.get());
                        }
                    }
                }
#ifdef DEBUG
                trace_certificate_write("certificate chain built", ret, certificate_chain.size(), true, true);
#endif
            } else if ((from_server == dir) && (false == is_tls13)) {
                tls_signature_identity_t identity;
                ret = tlsadvisor->select_tls12_server_signature_identity(session, identity);
                if (errorcode_t::success != ret) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
                    session->reset_session_status();
                    ret = errorcode_t::handshake_failure;
                    __leave2;
                }
                if (nullptr != identity.certificate) {
                    certificate_chain.emplace_back(identity.certificate);
                }
            } else if (post_handshake_auth && (from_client == dir)) {
                auto identity = session->get_tls13_pha_client_signature_identity(_request_context);
                if (false == static_cast<bool>(identity)) {
                    protection_context request_policy = session->get_tls_protection().get_protection_context();
                    request_policy.clear_certificate_request_signature_algorithms();
                    request_policy.clear_certificate_request_certificate_signature_algorithms();
                    std::vector<tls_sigscheme_t> signature_algorithms;
                    std::vector<tls_sigscheme_t> certificate_signature_algorithms;
                    if (false == session->get_certificate_request_signature_algorithms(_request_context, signature_algorithms)) {
                        // A locally composed response without a retained request policy can only decline.
                        // Do not turn an empty Certificate into an internal error.
                        ret = errorcode_t::success;
                    } else {
                        // The accessor applies the RFC 9846 fallback to signature_algorithms when
                        // signature_algorithms_cert was omitted from this CertificateRequest.
                        session->get_certificate_request_certificate_signature_algorithms(_request_context, certificate_signature_algorithms);
                        for (const auto& algorithm : signature_algorithms) {
                            request_policy.add_certificate_request_signature_algorithm(algorithm);
                        }
                        for (const auto& algorithm : certificate_signature_algorithms) {
                            request_policy.add_certificate_request_certificate_signature_algorithm(algorithm);
                        }
                        ret = tlsadvisor->select_tls13_client_signature_identity(session, request_policy, identity);
                        if (errorcode_t::success == ret) {
                            session->set_tls13_pha_client_signature_identity(_request_context, identity);
                            identity = session->get_tls13_pha_client_signature_identity(_request_context);
                        } else if (errorcode_t::handshake_failure == ret) {
                            // No identity satisfies this request; an empty PHA Certificate is a valid decline.
                            ret = errorcode_t::success;
                        } else {
                            __leave2;
                        }
                    }
                }
                if (identity) {
                    if (identity->certificate_chain.empty()) {
                        certificate_chain.emplace_back(identity->certificate.get());
                    } else {
                        for (const auto& certificate : identity->certificate_chain) {
                            if (certificate) {
                                certificate_chain.emplace_back(certificate.get());
                            }
                        }
                    }
                }
            } else if (main_handshake_client_certificate) {
                auto identity = session->get_tls13_client_signature_identity();
                if (false == static_cast<bool>(identity)) {
                    ret = tlsadvisor->select_tls13_client_signature_identity(session, identity);
                    if (errorcode_t::success == ret) {
                        session->set_tls13_client_signature_identity(identity);
                        identity = session->get_tls13_client_signature_identity();
                    } else if (errorcode_t::handshake_failure == ret) {
                        // No CertificateRequest-compatible identity is a normal TLS 1.3 empty-Certificate response.
                        ret = errorcode_t::success;
                    } else {
                        __leave2;
                    }
                }
                if (identity) {
                    if (identity->certificate_chain.empty()) {
                        certificate_chain.emplace_back(identity->certificate.get());
                    } else {
                        for (const auto& certificate : identity->certificate_chain) {
                            if (certificate) {
                                certificate_chain.emplace_back(certificate.get());
                            }
                        }
                    }
                }
            } else {
                const X509* x509 = tlsadvisor->get_cert(session, kid);
                if (nullptr != x509) {
                    certificate_chain.emplace_back(x509);
                }
            }
        }

        if ((from_client == dir) && session->get_tls_protection().is_kindof_tls1_2() && (false == certificate_chain.empty()) &&
            tls12_client_certificate_uses_fixed_dh_type(certificate_chain.front())) {
            // A local client must not emit a fixed-DH / fixed-ECDH certificate.
            ret = errorcode_t::not_supported;
            __leave2;
        }

        if (certificate_chain.empty() && ((false == is_tls13) || (from_server == dir))) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::no_certificate);
            session->reset_session_status();
            ret = errorcode_t::missing_certificate;
            __leave2;
        }

        if ((from_server == dir) && (false == certificate_chain.empty())) {
            const bool acceptable_key_size = tls_server_certificate_key_size_is_acceptable(certificate_chain.front());
#ifdef DEBUG
            trace_certificate_write(acceptable_key_size ? "server certificate key size accepted" : "server certificate key size rejected", ret, certificate_chain.size(),
                                    true, true);
#endif
            if (false == acceptable_key_size) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2;
            }
        }

        crypto_keychain keychain;
        binary_t certificate;
        binary_t certificate_entries;
        uint32 certificates_len = 0;
        if (is_tls13 && (from_server == dir)) {
            auto& protection_context = session->get_tls_protection().get_protection_context();
            const bool status_requested = protection_context.has_client_hello_extension_offer() &&
                                          protection_context.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::status_request));
            if (status_requested && (false == session->get_local_ocsp_response().empty()) && (nullptr == get_extensions().get(tls_extension_type_t::status_request))) {
                get_extensions().add(new tls_extension_status_request(this));
                ret = get_extensions().get_returncode();
                if (errorcode_t::success != ret) {
                    __leave2;
                }
            }
        }
        for (size_t i = 0; i < certificate_chain.size(); ++i) {
            binary_t encoded;
            ret = keychain.write_der(certificate_chain[i], encoded);
#ifdef DEBUG
            trace_certificate_write("certificate DER serialization", ret, certificate_chain.size(), true, true);
#endif
            if (errorcode_t::success != ret) {
                break;
            }
            if (encoded.empty() || (encoded.size() > 0xffffff)) {
                ret = errorcode_t::invalid_parameter;
                break;
            }

            binary_t extensions;
            if (is_tls13 && (0 == i)) {
                set_certificate_entry_index(static_cast<uint16>(i));
                ret = get_extensions().write(dir, extensions);
#ifdef DEBUG
                trace_certificate_write("certificate extensions serialization", ret, certificate_chain.size(), true, true);
#endif
                if (errorcode_t::success != ret) {
                    break;
                }
                if (extensions.size() > 0xffff) {
                    ret = errorcode_t::invalid_parameter;
                    break;
                }
            }

            const uint32 encoded_size = static_cast<uint32>(encoded.size());
            const uint32 extensions_size = static_cast<uint32>(extensions.size());
            const uint32 entry_size = 3 + encoded_size + (is_tls13 ? (2 + extensions_size) : 0);
            if ((certificates_len > 0xffffff) || (entry_size > (0xffffff - certificates_len))) {
                ret = errorcode_t::invalid_parameter;
                break;
            }
            certificates_len += entry_size;

            payload entry;
            entry << new payload_member(uint24_t(encoded_size), constexpr_certificate_len) << new payload_member(encoded, constexpr_certificate);
            if (is_tls13) {
                entry << new payload_member(uint16(extensions_size), true, constexpr_certificate_extensions_len, constexpr_group_tls13);
            }
            entry.set_group(constexpr_group_tls13, is_tls13);
            ret = entry.write(certificate_entries);
            if (errorcode_t::success != ret) {
                break;
            }
            if (is_tls13 && (false == extensions.empty())) {
                binary_append(certificate_entries, extensions);
            }
            if (0 == i) {
                certificate = std::move(encoded);
            }
        }

        if (errorcode_t::success != ret) {
            __leave2;
        }

#ifdef DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
                dbs.autoindent(1);
                dbs.println("> %s", constexpr_certificate);
                if (check_trace_level(loglevel_t::loglevel_debug)) {
                    dump_memory(certificate, &dbs, 16, 3, 0x0, dump_notrunc);
                }
                dbs.autoindent(0);
            });
        }
#endif

        _certificate_present = (false == certificate_chain.empty());
        {
            payload pl;
            pl << new payload_member(uint8(_request_context.size()), constexpr_request_context_len, constexpr_group_tls13)
               << new payload_member(_request_context, constexpr_request_context, constexpr_group_tls13)
               << new payload_member(uint24_t(certificates_len), constexpr_certificates_len);
            pl.set_group(constexpr_group_tls13, is_tls13);
            ret = pl.write(bin);
#ifdef DEBUG
            trace_certificate_write("certificate body serialization", ret, certificate_chain.size(), false, _certificate_present);
#endif
            if (errorcode_t::success != ret) {
                __leave2;
            }
            if (false == certificate_entries.empty()) {
                binary_append(bin, certificate_entries);
            }
        }
    }
    __finally2 {}
    return ret;
}

}  // namespace net
}  // namespace hotplace
