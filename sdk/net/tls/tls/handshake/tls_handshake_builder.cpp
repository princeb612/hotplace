/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_builder.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_builder.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_certificate.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_certificate_request.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_certificate_status.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_certificate_verify.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_client_hello.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_client_key_exchange.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_encrypted_extensions.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_end_of_early_data.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_finished.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_hello_verify_request.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_key_update.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_new_session_ticket.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_server_hello.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_server_hello_done.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_server_key_exchange.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_unknown.hpp>
#include <hotplace/sdk/net/tls/tls_protection.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

tls_handshake_builder::tls_handshake_builder() : _type(tls_handshake_type_t::client_hello), _session(nullptr), _returncode(errorcode_t::success) {}

tls_handshake_builder& tls_handshake_builder::set(tls_handshake_type_t type) {
    _type = type;
    return *this;
}

tls_handshake_builder& tls_handshake_builder::set(tls_session* session) {
    _session = session;
    return *this;
}

tls_handshake* tls_handshake_builder::build() {
    tls_handshake* handshake = nullptr;
    if (errorcode_t::success != _returncode) {
        return handshake;
    }
    auto hstype = get_type();
    auto session = get_session();
    switch (hstype) {
        case tls_handshake_type_t::client_hello: {
            handshake = new tls_handshake_client_hello(session);
        } break;
        case tls_handshake_type_t::server_hello: {
            handshake = new tls_handshake_server_hello(session);
        } break;
        case tls_handshake_type_t::hello_verify_request: {
            handshake = new tls_handshake_hello_verify_request(session);
        } break;
        case tls_handshake_type_t::new_session_ticket: {
            handshake = new tls_handshake_new_session_ticket(session);
        } break;
        case tls_handshake_type_t::end_of_early_data: {
            handshake = new tls_handshake_end_of_early_data(session);
        } break;
        case tls_handshake_type_t::encrypted_extensions: {
            handshake = new tls_handshake_encrypted_extensions(session);
        } break;
        case tls_handshake_type_t::certificate: {
            handshake = new tls_handshake_certificate(session);
        } break;
        case tls_handshake_type_t::certificate_status: {
            handshake = new tls_handshake_certificate_status(session);
        } break;
        case tls_handshake_type_t::certificate_request: {
            if (session && session->get_tls_protection().is_kindof_tls1_3()) {
                handshake = new tls_handshake_certificate_request(session);
            } else {
                handshake = new tls_handshake_unknown(hstype, session);
            }
        } break;
        case tls_handshake_type_t::server_key_exchange: {
            handshake = new tls_handshake_server_key_exchange(session);
        } break;
        case tls_handshake_type_t::server_hello_done: {
            handshake = new tls_handshake_server_hello_done(session);
        } break;
        case tls_handshake_type_t::certificate_verify: {
            handshake = new tls_handshake_certificate_verify(session);
        } break;
        case tls_handshake_type_t::client_key_exchange: {
            handshake = new tls_handshake_client_key_exchange(session);
        } break;
        case tls_handshake_type_t::finished: {
            handshake = new tls_handshake_finished(session);
        } break;
        case tls_handshake_type_t::key_update: {
            handshake = new tls_handshake_key_update(session);
        } break;
        case tls_handshake_type_t::hello_request:
        case tls_handshake_type_t::request_connection_id:
        case tls_handshake_type_t::new_connection_id:
        case tls_handshake_type_t::client_certificate_request:
        case tls_handshake_type_t::certificate_url:
        case tls_handshake_type_t::compressed_certificate:
        default: {
            handshake = new tls_handshake_unknown(hstype, session);
        } break;
    }
    return handshake;
}

tls_handshake* tls_handshake_builder::build(tls_handshake_type_t type, tls_session* session, std::function<return_t(tls_handshake*)> func) {
    tls_handshake* handshake = nullptr;
    if (errorcode_t::success != _returncode) {
        return handshake;
    }
    auto temp = set(type).set(session).build();
    if (temp) {
        if (func) {
            auto test = func(temp);
            if (errorcode_t::success == test) {
                handshake = temp;
            } else {
                _returncode = test;
                temp->release();
            }
        } else {
            handshake = temp;
        }
    }
    return handshake;
}

tls_handshake_type_t tls_handshake_builder::get_type() const { return _type; }

tls_session* tls_handshake_builder::get_session() const { return _session; }

return_t tls_handshake_builder::get_returncode() const { return _returncode; }

tls_handshake_builder& tls_handshake_builder::clear_returncode() {
    _returncode = errorcode_t::success;
    return *this;
}

}  // namespace net
}  // namespace hotplace
