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
constexpr char constexpr_certificate_extensions[] = "certificate extensions";
constexpr char constexpr_record_type[] = "record type";

tls_handshake_certificate::tls_handshake_certificate(tls_session* session) : tls_handshake(tls_handshake_type_t::certificate, session) {}

tls_handshake_certificate::~tls_handshake_certificate() {}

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

            keydesc kd(desc);
            if (0 == idx) {
                keychain.load_der(&servercert, cert.data(), cert.size(), std::move(kd));
            } else {
#if defined DEBUG
                if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
                    crypto_key temp;
                    keychain.load_der(&temp, cert.data(), cert.size(), std::move(kd));
                }
#endif
            }

            if (is_tls13 && (false == cert_extensions.empty())) {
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

        const X509* x509 = nullptr;
        if (false == _empty_certificate) {
            if ((from_server == dir) && is_tls13) {
                auto identity = session->get_tls13_server_signature_identity();
                if (!identity) {
                    ret = tlsadvisor->select_tls13_server_signature_identity(session, identity);
                    if (errorcode_t::success != ret) {
                        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
                        session->reset_session_status();
                        ret = errorcode_t::handshake_failure;
                        __leave2;
                    }
                    session->set_tls13_server_signature_identity(identity);
                    identity = session->get_tls13_server_signature_identity();
                }
                if (!identity || !identity->certificate) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
                    session->reset_session_status();
                    ret = errorcode_t::handshake_failure;
                    __leave2;
                }
                x509 = identity->certificate.get();
            } else if ((from_server == dir) && (false == is_tls13)) {
                tls_signature_identity_t identity;
                ret = tlsadvisor->select_tls12_server_signature_identity(session, identity);
                if (errorcode_t::success != ret) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
                    session->reset_session_status();
                    ret = errorcode_t::handshake_failure;
                    __leave2;
                }
                x509 = identity.certificate;
            } else {
                x509 = tlsadvisor->get_cert(session, kid);
            }
        }
        binary_t certificate;
        if (nullptr == x509) {
            if ((false == is_tls13) || (from_server == dir)) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::no_certificate);
                session->reset_session_status();
                ret = errorcode_t::missing_certificate;
                __leave2;
            }
        } else {
            crypto_keychain keychain;
            keychain.write_der(x509, certificate);
        }

#if defined DEBUG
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

        _certificate_present = (false == certificate.empty());
        {
            binary_t extensions;
            uint32 certificate_len = t_narrow_cast(certificate.size());
            uint32 certificates_len = 0;
            if (false == certificate.empty()) {
                certificates_len = 3 /* uint24 */ + certificate_len;  // TLS 1.2
                if (is_tls13) {
                    ret = get_extensions().write(dir, extensions);
                    if (errorcode_t::success != ret) {
                        __leave2;
                    }
                    if (extensions.size() > 0xffff) {
                        ret = errorcode_t::invalid_parameter;
                        __leave2;
                    }
                    uint32 extensions_len = t_narrow_cast(extensions.size());
                    certificates_len += static_cast<uint32>(sizeof(uint16)) + extensions_len;
                }
            }

            payload pl;
            pl << new payload_member(uint8(_request_context.size()), constexpr_request_context_len, constexpr_group_tls13)
               << new payload_member(_request_context, constexpr_request_context, constexpr_group_tls13)
               << new payload_member(uint24_t(certificates_len), constexpr_certificates_len);
            if (false == certificate.empty()) {
                pl << new payload_member(uint24_t(certificate_len), constexpr_certificate_len) << new payload_member(certificate, constexpr_certificate);
                if (is_tls13) {
                    pl << new payload_member(uint16(extensions.size()), true, constexpr_certificate_extensions_len, constexpr_group_tls13);
                }
            }

            pl.set_group(constexpr_group_tls13, is_tls13);
            ret = pl.write(bin);
            if (errorcode_t::success != ret) {
                __leave2;
            }

            if (is_tls13 && (false == certificate.empty())) {
                binary_append(bin, extensions);
            }
        }
    }
    __finally2 {}
    return ret;
}

}  // namespace net
}  // namespace hotplace
