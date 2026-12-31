/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_status_request.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/io/basic/payload.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_status_request.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_certificate.hpp>
#include <hotplace/sdk/net/tls/tls/tls.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

constexpr char constexpr_cert_status_type[] = "certificate status type";
constexpr char constexpr_responderid_info_len[] = "responderid information len";
constexpr char constexpr_responderid_info[] = "responderid information";
constexpr char constexpr_request_ext_info_len[] = "request extension information len";
constexpr char constexpr_request_ext_info[] = "request extension information";
constexpr char constexpr_response_len[] = "OCSP response length";
constexpr char constexpr_response[] = "OCSP response";

tls_extension_status_request::tls_extension_status_request(tls_handshake* handshake)
    : tls_extension(tls_extension_type_t::status_request, handshake), _cert_status_type(1) {}

tls_extension_status_request::~tls_extension_status_request() {}

return_t tls_extension_status_request::do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto handshake = get_handshake();
        if ((nullptr != handshake) && (tls_handshake_type_t::certificate == handshake->get_type())) {
            auto session = handshake->get_session();
            auto certificate = static_cast<tls_handshake_certificate*>(handshake);
            if ((nullptr == session) || (session_type_t::tls != session->get_type()) || (false == session->get_tls_protection().is_kindof_tls1_3()) ||
                (from_server != dir) || (0 != certificate->get_certificate_entry_index())) {
                if (nullptr != session) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                    session->reset_session_status();
                }
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }
            auto& offer = session->get_tls_protection().get_protection_context();
            if ((false == offer.has_client_hello_extension_offer()) ||
                (false == offer.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::status_request)))) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unsupported_extension);
                session->reset_session_status();
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }

            uint8 status_type = 0;
            binary_t response;
            payload pl;
            pl << new payload_member(uint8(0), constexpr_cert_status_type) << new payload_member(uint24_t(0), constexpr_response_len)
               << new payload_member(binary_t(), constexpr_response);
            pl.set_reference_value(constexpr_response, constexpr_response_len);
            ret = pl.read(stream, endpos_extension(), pos);
            if ((errorcode_t::success != ret) || (pos != endpos_extension())) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                session->reset_session_status();
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }
            status_type = pl.t_value_of<uint8>(constexpr_cert_status_type);
            pl.get_binary(constexpr_response, response);
            if ((1 != status_type) || response.empty()) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                session->reset_session_status();
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }
            session->set_peer_ocsp_response(response);
            ret = session->validate_peer_ocsp_response();
            if (errorcode_t::success != ret) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::bad_certificate_status_response);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }
            __leave2;
        }
        if ((nullptr != handshake) && (tls_handshake_type_t::server_hello == handshake->get_type()) && (from_server == dir)) {
            auto session = handshake->get_session();
            if ((nullptr == session) || (session->get_type() != session_type_t::tls) ||
                (nullptr != handshake->get_extensions().get(tls_extension_type_t::supported_versions))) {
                if (nullptr != session) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                    session->reset_session_status();
                }
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }
            auto& offer = session->get_tls_protection().get_protection_context();
            if ((false == offer.has_client_hello_extension_offer()) ||
                (false == offer.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::status_request)))) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unsupported_extension);
                session->reset_session_status();
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }
            if (pos != endpos_extension()) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                session->reset_session_status();
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }
            _cert_status_type = 1;
            _responderid_info.clear();
            _request_ext_info.clear();
            __leave2;
        }
        if ((nullptr == handshake) || (tls_handshake_type_t::client_hello != handshake->get_type()) || (from_client != dir)) {
            ret = errorcode_t::not_supported;
            __leave2;
        }

        uint8 cert_status_type = 0;
#if defined DEBUG
        uint16 responderid_info_len = 0;
        uint16 request_ext_info_len = 0;
#endif
        binary_t responderid_info;
        binary_t request_ext_info;
        {
            payload pl;
            pl << new payload_member(uint8(0), constexpr_cert_status_type)             //
               << new payload_member(uint16(), true, constexpr_responderid_info_len)   //
               << new payload_member(binary_t(), constexpr_responderid_info)           //
               << new payload_member(uint16(0), true, constexpr_request_ext_info_len)  //
               << new payload_member(binary_t(), constexpr_request_ext_info);
            pl.set_reference_value(constexpr_responderid_info, constexpr_responderid_info_len);
            pl.set_reference_value(constexpr_request_ext_info, constexpr_request_ext_info_len);
            ret = pl.read(stream, endpos_extension(), pos);
            if ((errorcode_t::success != ret) || (pos != endpos_extension())) {
                auto session = get_handshake()->get_session();
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                session->reset_session_status();
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }

            cert_status_type = pl.t_value_of<uint8>(constexpr_cert_status_type);
#if defined DEBUG
            responderid_info_len = pl.t_value_of<uint8>(constexpr_responderid_info_len);
            request_ext_info_len = pl.t_value_of<uint8>(constexpr_request_ext_info_len);
#endif
            pl.get_binary(constexpr_responderid_info, responderid_info);
            pl.get_binary(constexpr_request_ext_info, request_ext_info);
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_extension, [&](basic_stream& dbs) -> void {
                tls_advisor* tlsadvisor = tls_advisor::get_instance();

                dbs.println("   > %s %i %s", constexpr_cert_status_type, cert_status_type, tlsadvisor->nameof_cert_status_type(cert_status_type).c_str());
                dbs.println("   > %s %i", constexpr_responderid_info_len, responderid_info_len);
                if (check_trace_level(loglevel_t::loglevel_debug)) {
                    dump_memory(responderid_info, &dbs, 16, 4, 0x0, dump_notrunc);
                }
                dbs.println("   > %s %i", constexpr_request_ext_info_len, request_ext_info_len);
                if (check_trace_level(loglevel_t::loglevel_debug)) {
                    dump_memory(request_ext_info, &dbs, 16, 4, 0x0, dump_notrunc);
                }
            });
        }
#endif

        {
            _cert_status_type = cert_status_type;
            _responderid_info = std::move(responderid_info);
            _request_ext_info = std::move(request_ext_info);
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_extension_status_request::do_write_body(tls_direction_t dir, binary_t& bin) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto handshake = get_handshake();
        if ((nullptr != handshake) && (tls_handshake_type_t::certificate == handshake->get_type())) {
            auto session = handshake->get_session();
            auto certificate = static_cast<tls_handshake_certificate*>(handshake);
            if ((nullptr == session) || (session_type_t::tls != session->get_type()) || (false == session->get_tls_protection().is_kindof_tls1_3()) ||
                (from_server != dir) || (0 != certificate->get_certificate_entry_index())) {
                ret = errorcode_t::invalid_parameter;
                __leave2;
            }
            auto& offer = session->get_tls_protection().get_protection_context();
            if ((false == offer.has_client_hello_extension_offer()) ||
                (false == offer.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::status_request)))) {
                ret = errorcode_t::invalid_parameter;
                __leave2;
            }
            binary_t response = session->get_local_ocsp_response();
            // The CertificateStatus fields occupy four bytes inside the
            // uint16-length CertificateEntry extension_data vector.
            if (response.empty() || (response.size() > 0xfffb)) {
                ret = errorcode_t::invalid_parameter;
                __leave2;
            }
            payload pl;
            pl << new payload_member(uint8(1), constexpr_cert_status_type) << new payload_member(uint24_t(response.size()), constexpr_response_len)
               << new payload_member(response, constexpr_response);
            pl.set_reference_value(constexpr_response, constexpr_response_len);
            ret = pl.write(bin);
            __leave2;
        }
        if ((nullptr != handshake) && (tls_handshake_type_t::server_hello == handshake->get_type()) && (from_server == dir)) {
            auto session = handshake->get_session();
            if ((nullptr == session) || (session->get_type() != session_type_t::tls)) {
                ret = errorcode_t::invalid_parameter;
                __leave2;
            }
            // ServerHello extensions are serialized before ServerHello
            // postprocessing commits the negotiated protocol version. Use the
            // already-selected cipher suite to identify the TLS 1.2 path here.
            const tls_cipher_suite_t* selected_suite = tls_advisor::get_instance()->hintof_cipher_suite(session->get_tls_protection().get_cipher_suite());
            if ((nullptr == selected_suite) || (tls1_2 != selected_suite->spec)) {
                ret = errorcode_t::invalid_parameter;
                __leave2;
            }
            auto& offer = session->get_tls_protection().get_protection_context();
            if ((false == offer.has_client_hello_extension_offer()) ||
                (false == offer.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::status_request)))) {
                ret = errorcode_t::invalid_parameter;
                __leave2;
            }
            // RFC 6066 §8: the TLS 1.2 ServerHello acknowledgement has empty extension_data.
            __leave2;
        }
        if ((nullptr == handshake) || (tls_handshake_type_t::client_hello != handshake->get_type()) || (from_client != dir)) {
            ret = errorcode_t::not_supported;
            __leave2;
        }

        // RFC 6066 §8. OCSP is the only status type defined for this request.
        // The responder-ID list and request extensions are retained as their
        // encoded vectors so callers can provision them without lossy parsing.
        if ((1 != _cert_status_type) || (_responderid_info.size() > 0xffff) || (_request_ext_info.size() > 0xffff)) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        binary_append(bin, _cert_status_type);
        binary_append(bin, static_cast<uint16>(_responderid_info.size()), hton16);
        binary_append(bin, _responderid_info);
        binary_append(bin, static_cast<uint16>(_request_ext_info.size()), hton16);
        binary_append(bin, _request_ext_info);
    }
    __finally2 {}
    return ret;
}

uint8 tls_extension_status_request::get_cert_status_type() const { return _cert_status_type; }

void tls_extension_status_request::set_responderid_info(const binary_t& info) { _responderid_info = info; }

const binary_t& tls_extension_status_request::get_responderid_info() const { return _responderid_info; }

void tls_extension_status_request::set_request_ext_info(const binary_t& info) { _request_ext_info = info; }

const binary_t& tls_extension_status_request::get_request_ext_info() const { return _request_ext_info; }

}  // namespace net
}  // namespace hotplace
