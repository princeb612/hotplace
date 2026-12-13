/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_hello_verify_request.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/io/basic/payload.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_hello_verify_request.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_protection.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

constexpr char constexpr_version[] = "version";
constexpr char constexpr_cookie_len[] = "cookie len";
constexpr char constexpr_cookie[] = "cookie";

tls_handshake_hello_verify_request::tls_handshake_hello_verify_request(tls_session* session) : tls_handshake(tls_handshake_type_t::hello_verify_request, session) {}

tls_handshake_hello_verify_request::~tls_handshake_hello_verify_request() {}

return_t tls_handshake_hello_verify_request::do_preprocess(tls_direction_t dir, tls_io_operation_t opdir) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (from_server != dir) {
            ret = errorcode_t::bad_request;
            __leave2;
        }

        auto session = get_session();
        if (session_type_t::dtls != session->get_type()) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
            session->reset_session_status();
            ret = errorcode_t::handshake_failure;
            __leave2_trace(ret);
        }

        auto session_status = session->get_session_status();
        if ((0 == (session_status_client_hello & session_status)) || (0 != (session_status_server_hello & session_status))) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
            session->reset_session_status();
            ret = errorcode_t::handshake_failure;
            __leave2_trace(ret);
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_handshake_hello_verify_request::do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto session = get_session();
        // auto session_type = session->get_type();
        // auto hspos = offsetof_header();
        auto& protection = session->get_tls_protection();
        auto& secrets = protection.get_secrets();
        // auto size_header_body = get_size();

        secrets.assign(tls_secret_t::cookie, _cookie);  // copy

        session->clear_session_status(session_status_client_hello);
        session->update_session_status(session_status_hello_verify_request);
    }
    __finally2 {}
    return ret;
}

return_t tls_handshake_hello_verify_request::do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    __try2 {
        /**
         * RFC 8446 4.2.2.  Cookie
         * struct {
         *     opaque cookie<1..2^16-1>;
         * } Cookie;
         */

        const size_t body_end = offsetof_body() + get_body_size();
        if ((body_end > size) || (pos > body_end)) {
            auto session = get_session();
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
            session->reset_session_status();
            ret = errorcode_t::bad_format;
            __leave2_trace(ret);
        }

        payload pl;
        pl << new payload_member(uint16(0), true, constexpr_version)  //
           << new payload_member(uint8(0), constexpr_cookie_len)      //
           << new payload_member(binary_t(), constexpr_cookie);
        pl.set_reference_value(constexpr_cookie, constexpr_cookie_len);
        ret = pl.read(stream, body_end, pos);
        if ((errorcode_t::success != ret) || (pos != body_end)) {
            auto session = get_session();
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
            session->reset_session_status();
            ret = errorcode_t::bad_format;
            __leave2_trace(ret);
        }

        pl.get_binary(constexpr_cookie, _cookie);

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake,
                              [&](basic_stream& dbs) -> void { dbs.println("  > cookie %s", base16_encode(_cookie).c_str()); });
        }
#endif
    }
    __finally2 {}
    return ret;
}

return_t tls_handshake_hello_verify_request::do_write_body(tls_direction_t dir, binary_t& bin) {
    return_t ret = errorcode_t::success;
    __try2 {
        // auto version = get_session()->get_tls_protection().get_lagacy_version();
        payload pl;
        pl << new payload_member(uint16(0), true, constexpr_version)           //
           << new payload_member(uint8(_cookie.size()), constexpr_cookie_len)  //
           << new payload_member(_cookie, constexpr_cookie);
        pl.write(bin);
    }
    __finally2 {}
    return ret;
}

void tls_handshake_hello_verify_request::set_cookie(const binary_t& cookie) { _cookie = cookie; }

void tls_handshake_hello_verify_request::set_cookie(binary_t&& cookie) { _cookie = std::move(cookie); }

const binary_t& tls_handshake_hello_verify_request::get_cookie() { return _cookie; }

}  // namespace net
}  // namespace hotplace
