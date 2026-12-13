/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_server_hello_done.cpp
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
#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_server_hello_done.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_protection.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

constexpr char constexpr_version[] = "version";
constexpr char constexpr_random[] = "random";
constexpr char constexpr_session_id_len[] = "session id len";
constexpr char constexpr_session_id[] = "session id";
constexpr char constexpr_cipher_suite[] = "cipher suite";
constexpr char constexpr_compression_method[] = "compression method";
constexpr char constexpr_extension_len[] = "extension len";
constexpr char constexpr_extension[] = "extension";

constexpr char constexpr_group_dtls[] = "dtls";
constexpr char constexpr_cookie_len[] = "cookie len";
constexpr char constexpr_cookie[] = "cookie";

tls_handshake_server_hello_done::tls_handshake_server_hello_done(tls_session* session) : tls_handshake(tls_handshake_type_t::server_hello_done, session) {}

tls_handshake_server_hello_done::~tls_handshake_server_hello_done() {}

return_t tls_handshake_server_hello_done::do_preprocess(tls_direction_t dir, tls_io_operation_t opdir) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (from_server != dir) {
            ret = errorcode_t::bad_request;
            __leave2;
        }

        auto session = get_session();
        auto& protection = session->get_tls_protection();

        // ServerHelloDone was removed from the TLS 1.3 handshake.
        // Reject it on receipt; do not let a TLS 1.3 peer advance the handshake.
        if ((session_type_t::tls == session->get_type()) && protection.is_kindof_tls1_3()) {
            if (tls_io_operation_t::write == opdir) {
                ret = errorcode_t::invalid_parameter;
            } else {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
            }
            __leave2_trace(ret);
        }

        if (protection.is_kindof_tls1_2()) {
            auto session_status = session->get_session_status();
            bool requires_server_key_exchange = false;
            auto tlsadvisor = tls_advisor::get_instance();
            auto cipher_suite = tlsadvisor->hintof_cipher_suite(protection.get_cipher_suite());
            if (nullptr != cipher_suite) {
                switch (cipher_suite->keyexchange) {
                    case keyexchange_t::dhe:
                    case keyexchange_t::ecdhe:
                    case keyexchange_t::srp:
                        requires_server_key_exchange = true;
                        break;
                    default:
                        break;
                }
            }

            // ServerHelloDone cannot precede ServerHello. ServerKeyExchange is
            // additionally required only by key-exchange methods that need the
            // server's ephemeral parameters; static RSA/DH/ECDH suites omit it.
            bool missing_prerequisite =
                (0 == (session_status_server_hello & session_status)) || (requires_server_key_exchange && (0 == (session_status_server_key_exchange & session_status)));
            if (missing_prerequisite) {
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
    }
    __finally2 {}
    return ret;
}

return_t tls_handshake_server_hello_done::do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto session = get_session();
        auto hspos = offsetof_header();
        auto& protection = session->get_tls_protection();

        {
            ret = protection.update_transcript_hash(session, stream + hspos, get_size());
            if (errorcode_t::success != ret) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::internal_error);
                session->reset_session_status();
                __leave2_trace(ret);
            }
            session->update_session_status(session_status_server_hello_done);
        }
    }
    __finally2 {}
    return ret;
}

}  // namespace net
}  // namespace hotplace
