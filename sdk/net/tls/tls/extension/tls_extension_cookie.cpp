/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_cookie.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS 1.3 Cookie extension codec for HelloRetryRequest and ClientHello2.
 */

#include <hotplace/sdk/base/nostd/binary.hpp>
#include <hotplace/sdk/base/nostd/exception.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_cookie.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_server_hello.hpp>
#include <hotplace/sdk/net/tls/tls/tls.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

tls_extension_cookie::tls_extension_cookie(tls_handshake* handshake) : tls_extension(tls_extension_type_t::cookie, handshake) {}

tls_extension_cookie::~tls_extension_cookie() {}

const binary_t& tls_extension_cookie::get_cookie() const { return _cookie; }

void tls_extension_cookie::set_cookie(const binary_t& cookie) { _cookie = cookie; }

static inline bool tls_cookie_is_hello_retry_request(tls_handshake* handshake) {
    if ((nullptr == handshake) || (tls_handshake_type_t::server_hello != handshake->get_type())) {
        return false;
    }
    return static_cast<tls_handshake_server_hello*>(handshake)->is_hello_retry_request();
}

return_t tls_extension_cookie::do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    auto handshake = get_handshake();
    auto session = handshake ? handshake->get_session() : nullptr;
    if (nullptr == session) {
        return errorcode_t::invalid_parameter;
    }

    auto& protection = session->get_tls_protection();
    const bool client_hello2 = (session_type_t::tls == session->get_type()) && (from_client == dir) && (tls_handshake_type_t::client_hello == handshake->get_type()) &&
                               (tls_flow_t::hello_retry_request == protection.get_flow());
    const bool hello_retry_request = (session_type_t::tls == session->get_type()) && (from_server == dir) && tls_cookie_is_hello_retry_request(handshake);
    if ((false == client_hello2) && (false == hello_retry_request)) {
        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
        session->reset_session_status();
        return errorcode_t::handshake_failure;
    }

    const size_t body_end = endpos_extension();
    if ((nullptr == stream) || (pos > body_end) || (body_end > size) || (body_end - pos < sizeof(uint16))) {
        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
        session->reset_session_status();
        return errorcode_t::bad_format;
    }

    const uint16 cookie_length = t_binary_to_integer<uint16>(stream + pos, sizeof(uint16));
    pos += sizeof(uint16);
    if ((0 == cookie_length) || (cookie_length != body_end - pos)) {
        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
        session->reset_session_status();
        return errorcode_t::bad_format;
    }

    _cookie.assign(stream + pos, stream + body_end);
    pos = body_end;

    if (client_hello2) {
        const binary_t& expected_cookie = protection.get_secrets().get(tls_secret_t::tls13_hrr_cookie);
        if (expected_cookie.empty() || (_cookie != expected_cookie)) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
            session->reset_session_status();
            return errorcode_t::handshake_failure;
        }
    }
    return errorcode_t::success;
}

return_t tls_extension_cookie::do_write_body(tls_direction_t dir, binary_t& bin) {
    auto handshake = get_handshake();
    auto session = handshake ? handshake->get_session() : nullptr;
    if ((nullptr == session) || (session_type_t::tls != session->get_type()) || _cookie.empty() || (_cookie.size() > (0xffff - sizeof(uint16)))) {
        return errorcode_t::invalid_parameter;
    }

    const bool client_hello2 = (from_client == dir) && (tls_handshake_type_t::client_hello == handshake->get_type()) &&
                               (tls_flow_t::hello_retry_request == session->get_tls_protection().get_flow());
    const bool server_hello = (from_server == dir) && (tls_handshake_type_t::server_hello == handshake->get_type());
    if ((false == client_hello2) && (false == server_hello)) {
        return errorcode_t::invalid_parameter;
    }

    if (client_hello2) {
        const binary_t& expected_cookie = session->get_tls_protection().get_secrets().get(tls_secret_t::tls13_hrr_cookie);
        if (expected_cookie.empty() || (_cookie != expected_cookie)) {
            return errorcode_t::invalid_parameter;
        }
    }

    binary_append(bin, t_narrow_cast<uint16>(_cookie.size()), hton16);
    bin.insert(bin.end(), _cookie.begin(), _cookie.end());
    return errorcode_t::success;
}

}  // namespace net
}  // namespace hotplace
