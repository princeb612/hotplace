/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_client_key_exchange.cpp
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
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_client_key_exchange.hpp>
#include <hotplace/sdk/net/tls/tls/tls.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

constexpr char constexpr_pubkey_len[] = "public key len";
constexpr char constexpr_pubkey[] = "public key";

tls_handshake_client_key_exchange::tls_handshake_client_key_exchange(tls_session* session) : tls_handshake(tls_handshake_type_t::client_key_exchange, session) {}

tls_handshake_client_key_exchange::~tls_handshake_client_key_exchange() {}

return_t tls_handshake_client_key_exchange::do_preprocess(tls_direction_t dir, tls_io_operation_t opdir) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (from_client != dir) {
            if (tls_io_operation_t::read == opdir) {
                auto session = get_session();
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
            } else {
                // A local attempt to send a client-only handshake message from
                // the server is an API misuse, not a peer protocol violation.
                ret = errorcode_t::invalid_parameter;
            }
            __leave2_trace(ret);
        }

        auto session = get_session();

        if (session->get_tls_protection().is_kindof_tls1_2()) {
            auto session_status = session->get_session_status();
            if (0 == (session_status_server_hello_done & session_status)) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2_trace(ret);
            }
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_handshake_client_key_exchange::do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto session = get_session();
        auto hspos = offsetof_header();
        auto& protection = session->get_tls_protection();
        auto hssize = get_size();

        {
            ret = protection.update_transcript_hash(session, stream + hspos, hssize);
            if (errorcode_t::success != ret) {
                // The ClientKeyExchange cannot establish a usable EMS transcript
                // if transcript processing fails; do not advance handshake state.
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::internal_error);
                session->reset_session_status();
                __leave2_trace(ret);
            }

            ret = protection.calc(session, tls_handshake_type_t::client_key_exchange, dir);
            if (errorcode_t::success != ret) {
                // Do not continue with a transcript that has no corresponding
                // TLS 1.2 Master Secret (including the EMS-derived Master Secret).
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::internal_error);
                session->reset_session_status();
                __leave2_trace(ret);
            }

            session->update_session_status(session_status_client_key_exchange);
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_handshake_client_key_exchange::do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == stream) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        {
            auto session = get_session();
            const size_t body_end = offsetof_body() + get_body_size();
            if ((body_end > size) || (pos > body_end)) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                session->reset_session_status();
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }
#if defined DEBUG
            uint8 pubkey_len = 0;
#endif
            binary_t pubkey;
            {
                payload pl;
                pl << new payload_member(uint8(0), constexpr_pubkey_len)  //
                   << new payload_member(binary_t(), constexpr_pubkey);
                pl.set_reference_value(constexpr_pubkey, constexpr_pubkey_len);
                ret = pl.read(stream, body_end, pos);
                if ((errorcode_t::success != ret) || (pos != body_end)) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                    session->reset_session_status();
                    ret = errorcode_t::bad_format;
                    __leave2_trace(ret);
                }

#if defined DEBUG
                pubkey_len = pl.t_value_of<uint8>(constexpr_pubkey_len);
#endif
                pl.get_binary(constexpr_pubkey, pubkey);
            }

            {
                auto& protection = session->get_tls_protection();
                auto& tlskey = protection.get_key();
                crypto_keychain keychain;
                crypto_keyexchange keyexchange;
                uint32 nid = 0;
                auto pkey_ske = tlskey.find(KID_TLS_SERVER_KEY_EXCHANGE);
                nidof_evp_pkey(pkey_ske, nid);
                if (nid) {
                    crypto_advisor* advisor = crypto_advisor::get_instance();
                    auto hint = advisor->hintof_tls_group_nid(nid);
                    keyexchange.keystore((tls_group_t)hint->group, &tlskey, KID_TLS_CLIENT_KEY_EXCHANGE, pubkey);
                } else {
                    ret = errorcode_t::not_supported;
                }
            }

#if defined DEBUG
            if (istraceable(trace_category_t::trace_category_net)) {
                trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
                    dbs.autoindent(1);
                    dbs.println(" > %s %i", constexpr_pubkey_len, pubkey_len);
                    if (check_trace_level(loglevel_t::loglevel_debug)) {
                        dbs.println(" > %s", constexpr_pubkey);
                        dump_memory(pubkey, &dbs, 16, 3, 0x0, dump_notrunc);
                    }
                    dbs.autoindent(0);
                });
            }
#endif
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_handshake_client_key_exchange::do_write_body(tls_direction_t dir, binary_t& bin) {
    return_t ret = errorcode_t::success;

    __try2 {
        auto session = get_session();
        auto& protection = session->get_tls_protection();
        auto& tlskey = protection.get_key();
        auto pkey_ske = tlskey.find(KID_TLS_SERVER_KEY_EXCHANGE);
        binary_t pubkey;
        uint32 nid = 0;
        {
            crypto_keychain keychain;
            crypto_keyexchange keyexchange;
            nidof_evp_pkey(pkey_ske, nid);
            if (nid) {
                crypto_advisor* advisor = crypto_advisor::get_instance();
                auto hint = advisor->hintof_tls_group_nid(nid);

                keyexchange.keygen((tls_group_t)hint->group, &tlskey, KID_TLS_CLIENT_KEY_EXCHANGE);
                keyexchange.keyshare((tls_group_t)hint->group, &tlskey, KID_TLS_CLIENT_KEY_EXCHANGE, pubkey);
            } else {
                ret = errorcode_t::not_supported;
                __leave2;
            }
        }

        {
            payload pl;
            pl << new payload_member(uint8(pubkey.size()), constexpr_pubkey_len)  //
               << new payload_member(pubkey, constexpr_pubkey);
            ret = pl.write(bin);
            if (errorcode_t::success != ret) {
                __leave2;
            }
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
                dbs.println("> SKE");
                dump_key(pkey_ske, &dbs, 16, 3, dump_notrunc);
                dbs.println("> CKE");
                auto pkey_cke = tlskey.find_nid(KID_TLS_CLIENT_KEY_EXCHANGE, nid);
                dump_key(pkey_cke, &dbs, 16, 3, dump_notrunc);
            });
        }
#endif
    }
    __finally2 {}
    return ret;
}

}  // namespace net
}  // namespace hotplace
