/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_certificate_request.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 */

#include <hotplace/sdk/base/nostd/binary.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/io/basic/payload.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_signature_algorithms.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_signature_algorithms_cert.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_certificate_request.hpp>
#include <hotplace/sdk/net/tls/tls_protection.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

constexpr char constexpr_request_context_len[] = "request context len";
constexpr char constexpr_request_context[] = "request context";
constexpr char constexpr_extensions_len[] = "extensions len";
constexpr char constexpr_extensions[] = "extensions";

static bool tls13_main_handshake_certificate_request_in_order(tls_session* session) {
    uint32 session_status = session->get_session_status();
    uint32 session_status_prerequisite = session_status_client_hello | session_status_server_hello | session_status_encrypted_extensions;
    uint32 session_status_finished = session_status_server_finished | session_status_client_finished;
    uint32 session_status_server_certificate = session_status_server_cert | session_status_server_cert_verified;
    return (session_status_prerequisite == (session_status_prerequisite & session_status)) && (0 == (session_status_finished & session_status)) &&
           (0 == (session_status_server_certificate & session_status));
}

static bool tls13_psk_identity_selected(tls_session* session) {
    auto& keyvalue = session->get_keyvalue();
    uint16 offered_identity_count = keyvalue.get(session_client_psk_identity_count);
    uint16 selected_identity = keyvalue.get(session_server_psk_selected_identity);
    return (0 != offered_identity_count) && (selected_identity < offered_identity_count);
}

static bool tls13_external_psk_certificate_authentication_is_negotiated(tls_session* session) {
    return 0 != session->get_keyvalue().get(session_client_cert_with_extern_psk_negotiated);
}

static bool tls13_main_handshake_certificate_request_is_allowed(tls_session* session) {
    auto& keyvalue = session->get_keyvalue();
    const bool selected_psk = tls13_psk_identity_selected(session);
    const bool selected_resumption_psk = (0 != keyvalue.get(session_server_psk_is_resumption));
    const bool external_psk_certificate_authentication = tls13_external_psk_certificate_authentication_is_negotiated(session);

    // RFC 9973 permits client certificate authentication with an external PSK
    // only when the type-33 profile was negotiated. Ticket PSKs remain excluded
    // from main-handshake CertificateRequest by RFC 8446.
    if (selected_psk) {
        return (false == selected_resumption_psk) && external_psk_certificate_authentication;
    }
    return (false == selected_resumption_psk) && (false == external_psk_certificate_authentication);
}

static bool tls13_pha_certificate_request_is_allowed(tls_session* session) {
    auto& keyvalue = session->get_keyvalue();
    const bool selected_psk = tls13_psk_identity_selected(session);
    const bool selected_resumption_psk = (0 != keyvalue.get(session_server_psk_is_resumption));
    const bool external_psk_certificate_authentication = tls13_external_psk_certificate_authentication_is_negotiated(session);

    // RFC 9846 permits PHA after ticket resumption. RFC 9973 additionally
    // permits it after external-PSK authentication when type 33 was negotiated.
    if (selected_psk) {
        return (selected_resumption_psk && (false == external_psk_certificate_authentication)) ||
               ((false == selected_resumption_psk) && external_psk_certificate_authentication);
    }
    return (false == selected_resumption_psk) && (false == external_psk_certificate_authentication);
}

tls_handshake_certificate_request::tls_handshake_certificate_request(tls_session* session) : tls_handshake(tls_handshake_type_t::certificate_request, session) {}

tls_handshake_certificate_request::~tls_handshake_certificate_request() {}

return_t tls_handshake_certificate_request::do_preprocess(tls_direction_t dir, tls_io_operation_t opdir) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto session = get_session();
        auto& protection = session->get_tls_protection();
        auto& protection_context = protection.get_protection_context();
        protection_context.clear_certificate_request_signature_algorithms();
        protection_context.clear_certificate_request_certificate_signature_algorithms();
        if (((session_type_t::tls == session->get_type()) || (session_type_t::dtls == session->get_type())) && protection.is_kindof_tls1_2() && (from_server == dir) &&
            (0 == (session->get_session_status() & session_status_server_hello))) {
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

const binary_t& tls_handshake_certificate_request::get_request_context() const { return _request_context; }

void tls_handshake_certificate_request::set_request_context(const binary_t& context) { _request_context = context; }

return_t tls_handshake_certificate_request::do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size) {
    auto session = get_session();
    auto& protection = session->get_tls_protection();

    return_t ret = protection.update_transcript_hash(session, stream + offsetof_header(), get_size());
    if (errorcode_t::success != ret) {
        return ret;
    }

    if ((session_type_t::tls == session->get_type()) && protection.is_kindof_tls1_3() && (from_server == dir)) {
        uint32 session_status = session->get_session_status();
        bool server_finished = (0 != (session_status_server_finished & session_status));
        bool client_finished = (0 != (session_status_client_finished & session_status));
        const bool post_handshake_certificate_request = session->has_pending_certificate_request_context(_request_context);
        // The pending-context registry classifies a PHA request independently
        // of Finished bookkeeping. This also covers parsers/composers that
        // process the request before their test or embedding code advances the
        // synthetic session status to both Finished states.
        if (false == post_handshake_certificate_request) {
            if ((false == server_finished) && (false == client_finished)) {
                session->get_keyvalue().set(session_tls13_main_handshake_certificate_request, 1);
            }
        } else {
            auto extension = get_extensions().get(tls_extension_type_t::signature_algorithms);
            if (nullptr == extension) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::missing_extension);
                return errorcode_t::bad_format;
            }

            auto signature_algorithms = static_cast<tls_extension_signature_algorithms*>(extension)->get_algorithms();
            std::vector<tls_sigscheme_t> algorithms(signature_algorithms.begin(), signature_algorithms.end());
            if (false == session->set_certificate_request_signature_algorithms(_request_context, algorithms)) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::internal_error);
                return errorcode_t::internal_error;
            }

            auto certificate_extension = get_extensions().get(tls_extension_type_t::signature_algorithms_cert);
            if (nullptr != certificate_extension) {
                auto certificate_signature_algorithms = static_cast<tls_extension_signature_algorithms_cert*>(certificate_extension)->get_algorithms();
                std::vector<tls_sigscheme_t> certificate_algorithms(certificate_signature_algorithms.begin(), certificate_signature_algorithms.end());
                if (false == session->set_certificate_request_certificate_signature_algorithms(_request_context, certificate_algorithms)) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::internal_error);
                    return errorcode_t::internal_error;
                }
            }
        }
    }
    return ret;
}

return_t tls_handshake_certificate_request::do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == stream || pos > size) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto session = get_session();
        auto& protection = session->get_tls_protection();
        bool post_handshake_certificate_request = false;

        if ((session_type_t::tls == session->get_type()) && protection.is_kindof_tls1_3() && (from_client == dir)) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
            ret = errorcode_t::handshake_failure;
            __leave2_trace(ret);
        }

        // RFC 9846 4.7.2 / RFC 8446 Verified EID 8795:
        // A CertificateRequest received under the server application traffic
        // keys is post-handshake. The client must have offered post_handshake_auth.
        if ((session_type_t::tls == session->get_type()) && protection.is_kindof_tls1_3() && (from_server == dir)) {
            // Preserve TLS 1.3 traffic-protection state on receive-side fatal
            // paths; secure_client_socket flushes the queued alert before reset.
            uint32 session_status = session->get_session_status();
            bool server_finished = (0 != (session_status_server_finished & session_status));
            bool client_finished = (0 != (session_status_client_finished & session_status));
            if (server_finished && (false == client_finished)) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }
            post_handshake_certificate_request = server_finished && client_finished;
            // RFC 9846 Section 4.4.2: a main-handshake CertificateRequest is only
            // valid after the server's EncryptedExtensions message.
            if ((false == post_handshake_certificate_request) && (false == tls13_main_handshake_certificate_request_in_order(session))) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }
            // RFC 8446 excludes CertificateRequest after ticket-PSK selection.
            // RFC 9973 permits it after external-PSK selection only when the
            // certificate-authenticated external-PSK profile was negotiated.
            if ((false == post_handshake_certificate_request) && (false == tls13_main_handshake_certificate_request_is_allowed(session))) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }
            if (post_handshake_certificate_request && (false == tls13_pha_certificate_request_is_allowed(session))) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }
            if (post_handshake_certificate_request && (0 == session->get_keyvalue().get(session_client_post_handshake_auth))) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }
        }

        auto fail_decode = [&]() -> void {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
            ret = errorcode_t::bad_format;
        };

        size_t body_end = offsetof_body() + get_body_size();
        if (body_end > size || pos > body_end || body_end - pos < 3) {
            fail_decode();
            __leave2;
        }

        binary_t extensions;
        {
            payload pl;
            pl << new payload_member(uint8(0), constexpr_request_context_len)    //
               << new payload_member(binary_t(), constexpr_request_context)      //
               << new payload_member(uint16(0), true, constexpr_extensions_len)  //
               << new payload_member(binary_t(), constexpr_extensions);          //
            pl.set_reference_value(constexpr_request_context, constexpr_request_context_len);
            pl.set_reference_value(constexpr_extensions, constexpr_extensions_len);

            ret = pl.read(stream, body_end, pos);
            if (errorcode_t::success != ret) {
                fail_decode();
                __leave2;
            }
            pl.get_binary(constexpr_request_context, _request_context);
            pl.get_binary(constexpr_extensions, extensions);
        }

        // RFC 8446 4.4.2: the context is empty in the main handshake.
        // Post-handshake authentication may use a context; the RFC does not
        // require its length to be non-zero.
        if ((session_type_t::tls == session->get_type()) && protection.is_kindof_tls1_3() && (from_server == dir) && (false == post_handshake_certificate_request) &&
            (false == _request_context.empty())) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
            ret = errorcode_t::bad_format;
            __leave2;
        }

        size_t extensions_pos = 0;
        const byte_t* extensions_stream = extensions.empty() ? stream + body_end : extensions.data();
        ret = get_extensions().read(this, dir, extensions_stream, extensions.size(), extensions_pos);
        if (errorcode_t::success != ret) {
            __leave2;
        }
        if ((extensions_pos != extensions.size()) || (pos != body_end)) {
            fail_decode();
            __leave2;
        }

        if (nullptr == get_extensions().get(tls_extension_type_t::signature_algorithms)) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::missing_extension);
            ret = errorcode_t::bad_format;
            __leave2;
        }

        // RFC 9846 4.4.2: request_context values are unique within a connection.
        if ((session_type_t::tls == session->get_type()) && protection.is_kindof_tls1_3() && (from_server == dir) &&
            (false == session->register_certificate_request_context(_request_context, post_handshake_certificate_request))) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
            ret = errorcode_t::bad_format;
            __leave2;
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_handshake_certificate_request::do_write_body(tls_direction_t dir, binary_t& bin) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (_request_context.size() > 255 || nullptr == get_extensions().get(tls_extension_type_t::signature_algorithms)) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        binary_t extensions;
        ret = get_extensions().write(dir, extensions);
        if (errorcode_t::success != ret) {
            __leave2;
        }
        if (extensions.size() > 0xffff) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto session = get_session();
        auto& protection = session->get_tls_protection();
        if ((session_type_t::tls == session->get_type()) && protection.is_kindof_tls1_3() && (from_client == dir)) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if ((session_type_t::tls == session->get_type()) && protection.is_kindof_tls1_3() && (from_server == dir)) {
            uint32 session_status = session->get_session_status();
            bool server_finished = (0 != (session_status_server_finished & session_status));
            bool client_finished = (0 != (session_status_client_finished & session_status));
            if (server_finished && (false == client_finished)) {
                ret = errorcode_t::invalid_parameter;
                __leave2;
            }
            bool post_handshake_certificate_request = server_finished && client_finished;
            // RFC 9846 Section 4.4.2: a main-handshake CertificateRequest must follow
            // EncryptedExtensions. Refuse an out-of-order message before output.
            if ((false == post_handshake_certificate_request) && (false == tls13_main_handshake_certificate_request_in_order(session))) {
                ret = errorcode_t::invalid_parameter;
                __leave2;
            }
            // RFC 8446 excludes CertificateRequest after ticket-PSK selection.
            // RFC 9973 permits it after external-PSK selection only when the
            // certificate-authenticated external-PSK profile was negotiated.
            if ((false == post_handshake_certificate_request) && (false == tls13_main_handshake_certificate_request_is_allowed(session))) {
                ret = errorcode_t::invalid_parameter;
                __leave2;
            }
            if (post_handshake_certificate_request && (false == tls13_pha_certificate_request_is_allowed(session))) {
                ret = errorcode_t::invalid_parameter;
                __leave2;
            }
            if (post_handshake_certificate_request && (0 == session->get_keyvalue().get(session_client_post_handshake_auth))) {
                ret = errorcode_t::invalid_parameter;
                __leave2;
            }
            if ((false == post_handshake_certificate_request) && (false == _request_context.empty())) {
                ret = errorcode_t::invalid_parameter;
                __leave2;
            }
            if (false == session->register_certificate_request_context(_request_context, post_handshake_certificate_request)) {
                ret = errorcode_t::invalid_parameter;
                __leave2;
            }
        }

        // The handshake base class writes the TLS/DTLS-specific header;
        // this payload describes the common CertificateRequest body.
        payload pl;
        pl << new payload_member(uint8(_request_context.size()), constexpr_request_context_len)  //
           << new payload_member(_request_context, constexpr_request_context)                    //
           << new payload_member(uint16(extensions.size()), true, constexpr_extensions_len)      //
           << new payload_member(extensions, constexpr_extensions);

        pl.set_reference_value(constexpr_request_context, constexpr_request_context_len);
        pl.set_reference_value(constexpr_extensions, constexpr_extensions_len);
        pl.write(bin);
    }
    __finally2 {}
    return ret;
}

}  // namespace net
}  // namespace hotplace
