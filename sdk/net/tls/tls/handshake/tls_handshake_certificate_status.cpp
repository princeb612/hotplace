/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
#include <hotplace/sdk/io/basic/payload.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_certificate_status.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

constexpr char constexpr_status_type[] = "certificate status type";
constexpr char constexpr_response_len[] = "ocsp response len";
constexpr char constexpr_response[] = "ocsp response";

tls_handshake_certificate_status::tls_handshake_certificate_status(tls_session* session) : tls_handshake(tls_handshake_type_t::certificate_status, session) {}

tls_handshake_certificate_status::~tls_handshake_certificate_status() {}

return_t tls_handshake_certificate_status::do_preprocess(tls_direction_t dir, tls_io_operation_t opdir) {
    auto session = get_session();
    auto& protection = session->get_tls_protection();
    const bool acknowledged = (0 != session->get_keyvalue().get(session_tls12_status_request_acknowledged));
    if ((session_type_t::tls != session->get_type()) || (false == protection.is_kindof_tls1_2()) || (from_server != dir) || (false == acknowledged)) {
        if (tls_io_operation_t::read == opdir) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
            session->reset_session_status();
            return errorcode_t::handshake_failure;
        }
        return errorcode_t::invalid_parameter;
    }
    if (0 == (session->get_session_status() & session_status_server_cert)) {
        if (tls_io_operation_t::read == opdir) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
            session->reset_session_status();
            return errorcode_t::handshake_failure;
        }
        return errorcode_t::invalid_parameter;
    }
    if ((0 == session->get_keyvalue().get(session_tls12_status_response_pending)) ||
        ((tls_io_operation_t::read == opdir) && (0 != session->get_keyvalue().get(session_tls12_status_response_received)))) {
        if (tls_io_operation_t::read == opdir) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
            session->reset_session_status();
            return errorcode_t::handshake_failure;
        }
        return errorcode_t::invalid_parameter;
    }
    return errorcode_t::success;
}

return_t tls_handshake_certificate_status::do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    auto session = get_session();
    if ((nullptr == stream) || (from_server != dir) || (pos > size)) {
        return errorcode_t::invalid_parameter;
    }
    uint8 status_type = 0;
    binary_t response;
    payload pl;
    pl << new payload_member(uint8(0), constexpr_status_type) << new payload_member(uint24_t(0), constexpr_response_len)
       << new payload_member(binary_t(), constexpr_response);
    pl.set_reference_value(constexpr_response, constexpr_response_len);
    return_t ret = pl.read(stream, offsetof_body() + get_body_size(), pos);
    if ((errorcode_t::success != ret) || (pos != offsetof_body() + get_body_size())) {
        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
        session->reset_session_status();
        return errorcode_t::bad_format;
    }
    status_type = pl.t_value_of<uint8>(constexpr_status_type);
    pl.get_binary(constexpr_response, response);
    if ((1 != status_type) || response.empty()) {
        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
        session->reset_session_status();
        return errorcode_t::bad_format;
    }
    session->set_peer_ocsp_response(response);
    ret = session->validate_peer_ocsp_response();
    if (errorcode_t::success != ret) {
        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::bad_certificate_status_response);
        session->reset_session_status();
        return errorcode_t::handshake_failure;
    }
    return errorcode_t::success;
}

return_t tls_handshake_certificate_status::do_write_body(tls_direction_t dir, binary_t& bin) {
    if (from_server != dir) {
        return errorcode_t::invalid_parameter;
    }
    auto response = get_session()->get_local_ocsp_response();
    // The CertificateStatus header fields consume four bytes of the
    // uint24-length Handshake body.
    if (response.empty() || response.size() > 0xfffffb) {
        return errorcode_t::invalid_parameter;
    }
    payload pl;
    pl << new payload_member(uint8(1), constexpr_status_type) << new payload_member(uint24_t(response.size()), constexpr_response_len)
       << new payload_member(response, constexpr_response);
    pl.set_reference_value(constexpr_response, constexpr_response_len);
    return pl.write(bin);
}

return_t tls_handshake_certificate_status::do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size) {
    (void)dir;
    (void)opdir;
    (void)size;
    auto session = get_session();
    auto& protection = session->get_tls_protection();
    return_t ret = protection.update_transcript_hash(session, stream + offsetof_header(), get_size());
    if (errorcode_t::success == ret) {
        if (tls_io_operation_t::read == opdir) {
            session->get_keyvalue().set(session_tls12_status_response_received, 1);
        }
        session->get_keyvalue().set(session_tls12_status_response_pending, 0);
    }
    return ret;
}

}  // namespace net
}  // namespace hotplace
