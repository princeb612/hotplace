/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_key_update.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/io/basic/payload.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_key_update.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

constexpr char constexpr_request_update[] = "request update";

tls_handshake_key_update::tls_handshake_key_update(tls_session* session) : tls_handshake(tls_handshake_type_t::key_update, session), _request_update(0) {}

tls_handshake_key_update::~tls_handshake_key_update() {}

uint8 tls_handshake_key_update::get_request_update() const { return _request_update; }

void tls_handshake_key_update::set_request_update(uint8 request_update) { _request_update = request_update; }

return_t tls_handshake_key_update::do_preprocess(tls_direction_t dir, tls_io_operation_t opdir) {
    auto session = get_session();
    auto& protection = session->get_tls_protection();
    const auto session_type = session->get_type();

    // This implementation's KeyUpdate transition is TLS-stream specific.
    // DTLS 1.3 requires ACK-gated epoch transitions and old-epoch key retention
    // (RFC 9147 §8); do not accept its KeyUpdate until that lifecycle is implemented.
    // QUIC uses its transport-level key update procedure and MUST NOT carry KeyUpdate.
    if ((false == protection.is_kindof_tls1_3()) || (session_type_t::dtls == session_type) || (session_type_t::quic == session_type) ||
        (session_type_t::quic2 == session_type)) {
        if (tls_io_operation_t::read == opdir) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
        }
        return errorcode_t::handshake_failure;
    }

    const uint32 required_finished = (from_client == dir) ? session_status_client_finished : session_status_server_finished;
    if (0 == (session->get_session_status() & required_finished)) {
        if (tls_io_operation_t::read == opdir) {
            // RFC 8446 4.6.3: receiving KeyUpdate before the sender's
            // Finished is a fatal unexpected_message.
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
        }
        return errorcode_t::handshake_failure;
    }

    if ((tls_io_operation_t::write == opdir) && (session_type_t::tls == session->get_type())) {
        auto& sender_state = session->get_session_info(dir);
        if ((1 == _request_update) && sender_state.has_outstanding_key_update_request()) {
            // RFC 8446 §4.6.3: do not send another requested update until a
            // subsequent KeyUpdate is received from the peer.
            return errorcode_t::bad_request;
        }
        // RFC 9846 §4.7.3 limits the sending endpoint's generation only.
        // Receivers deliberately do not apply this cap.
        if (sender_state.get_keyvalue().get(session_tls13_key_update_generation) >= tls13_key_update_generation_limit) {
            return errorcode_t::exceed;
        }
    }

    return errorcode_t::success;
}

return_t tls_handshake_key_update::do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size) {
    (void)dir;
    (void)opdir;
    (void)stream;
    (void)size;
    // KeyUpdate is a post-handshake message and is excluded from the
    // handshake transcript, including the PHA transcript context.
    return errorcode_t::success;
}

return_t tls_handshake_key_update::do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    auto session = get_session();
    const size_t body_end = offsetof_body() + get_body_size();
    if ((nullptr == stream) || (body_end > size) || (pos > body_end) || (1 != get_body_size())) {
        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
        return errorcode_t::bad_format;
    }

    payload pl;
    pl << new payload_member(uint8(0), constexpr_request_update);
    return_t ret = pl.read(stream, body_end, pos);
    if ((errorcode_t::success != ret) || (pos != body_end)) {
        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
        return errorcode_t::bad_format;
    }

    _request_update = pl.t_value_of<uint8>(constexpr_request_update);
    if (_request_update > 1) {
        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
        return errorcode_t::bad_format;
    }
    return errorcode_t::success;
}

return_t tls_handshake_key_update::do_write_body(tls_direction_t dir, binary_t& bin) {
    (void)dir;
    if (_request_update > 1) {
        return errorcode_t::invalid_parameter;
    }

    payload pl;
    pl << new payload_member(_request_update, constexpr_request_update);
    return pl.write(bin);
}

}  // namespace net
}  // namespace hotplace
