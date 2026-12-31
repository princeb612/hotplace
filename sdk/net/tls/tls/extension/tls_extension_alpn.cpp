/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_alpn.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <cstring>
#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/io/basic/payload.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_alpn.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>
#include <hotplace/sdk/net/tls/tls/tls.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

constexpr char constexpr_alpn_len[] = "alpn len";
constexpr char constexpr_protocol[] = "alpn protocol";

static bool tls_alpn_selection_was_offered(const binary_t& offered, const binary_t& selected) {
    if (selected.size() < 2) {
        return false;
    }
    const size_t selected_size = selected[0];
    if ((0 == selected_size) || (selected.size() != selected_size + 1)) {
        // A server response contains exactly one ProtocolName, not a list of selections.
        return false;
    }

    bool matched = false;
    size_t offset = 0;
    while (offset < offered.size()) {
        const size_t protocol_size = offered[offset++];
        if ((0 == protocol_size) || (offered.size() - offset < protocol_size)) {
            return false;
        }
        if ((protocol_size == selected_size) && (0 == std::memcmp(offered.data() + offset, selected.data() + 1, protocol_size))) {
            matched = true;
        }
        offset += protocol_size;
    }
    return matched;
}

tls_extension_alpn::tls_extension_alpn(tls_handshake* handshake) : tls_extension(tls_extension_type_t::application_layer_protocol_negotiation, handshake) {}

tls_extension_alpn::~tls_extension_alpn() {}

return_t tls_extension_alpn::do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto session = get_handshake()->get_session();
        auto& protection = session->get_tls_protection();
        auto& secrets = protection.get_secrets();

#if defined DEBUG
        uint16 alpn_len = 0;
#endif
        binary_t protocols;
        {
            // RFC 7301

            payload pl;
            pl << new payload_member(uint16(0), true, constexpr_alpn_len)  //
               << new payload_member(binary_t(0), constexpr_protocol);
            pl.set_reference_value(constexpr_protocol, constexpr_alpn_len);
            ret = pl.read(stream, endpos_extension(), pos);
            if (errorcode_t::success != ret) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                session->reset_session_status();
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }

#if defined DEBUG
            alpn_len = pl.t_value_of<uint16>(constexpr_alpn_len);
#endif
            pl.get_binary(constexpr_protocol, protocols);
        }

        if ((from_server == dir) && (session_type_t::tls == session->get_type())) {
            // RFC 9325 §3.8: a TLS client SHOULD abort when the server
            // acknowledges ALPN without selecting one of the ClientHello offers.
            const auto& context = protection.get_protection_context();
            const bool alpn_was_offered =
                context.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::application_layer_protocol_negotiation));
            if ((false == alpn_was_offered) || (false == tls_alpn_selection_was_offered(context.get_client_hello_alpn_protocols(), protocols))) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2;
            }
        } else {
            auto tlsadvisor = tls_advisor::get_instance();
            const bool no_strict_alpn = (0 != session->get_keyvalue().get(session_conf_no_strict_alpn)) || (0 != session->get_keyvalue().get(session_conf_replay_pcap));
            const bool require_match = (from_client == dir) && (false == no_strict_alpn);
            ret = tlsadvisor->negotiate_alpn(get_handshake(), protocols.data(), protocols.size(), require_match);
            if (errorcode_t::bad_format == ret) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                session->reset_session_status();
                __leave2;
            }
            if (errorcode_t::handshake_failure == ret) {
                // A strict server receiving a ClientHello ALPN offer must select
                // one of the offered protocols or reject the handshake.
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::no_application_protocol);
                session->reset_session_status();
                __leave2;
            }
            if (errorcode_t::success != ret) {
                __leave2;
            }
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_extension, [&](basic_stream& dbs) -> void {
                dbs.println("   > %s %i", constexpr_alpn_len, alpn_len);
                dump_memory(protocols, &dbs, 16, 5, 0x0, dump_notrunc);
            });
        }
#endif

        {
            //
            _protocols = std::move(protocols);
        }

        if ((errorcode_t::success == ret) && (from_server == dir)) {
            secrets.assign(tls_secret_t::alpn, _protocols);  // copy
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_extension_alpn::do_write_body(tls_direction_t dir, binary_t& bin) {
    return_t ret = errorcode_t::success;
    {
        payload pl;
        pl << new payload_member(uint16(_protocols.size()), true, constexpr_alpn_len)  //
           << new payload_member(_protocols, constexpr_protocol);                      //
        ret = pl.write(bin);
    }
    if ((errorcode_t::success == ret) && (from_server == dir)) {
        get_handshake()->get_session()->get_tls_protection().get_secrets().assign(tls_secret_t::alpn, _protocols);  // copy
    }
    return ret;
}

const binary_t& tls_extension_alpn::get_protocols() const { return _protocols; }

void tls_extension_alpn::set_protocols(const binary_t& protocols) { _protocols = protocols; }

}  // namespace net
}  // namespace hotplace
