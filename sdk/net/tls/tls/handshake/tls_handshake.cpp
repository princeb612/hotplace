/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/nostd/exception.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/io/basic/payload.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_builder.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_protection.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

constexpr char constexpr_message_type[] = "message type";
constexpr char constexpr_len[] = "len";
constexpr char constexpr_group_dtls[] = "dtls";
constexpr char constexpr_handshake_message_seq[] = "sequence number";
constexpr char constexpr_fragment[] = "fragment";
constexpr char constexpr_fragment_offset[] = "fragment offset";
constexpr char constexpr_fragment_len[] = "fragment len";

static bool tls1_2_abbreviated_forbidden_message(tls_handshake_type_t type) {
    switch (type) {
        case tls_handshake_type_t::supplemental_data:
        case tls_handshake_type_t::certificate:
        case tls_handshake_type_t::certificate_url:
        case tls_handshake_type_t::certificate_status:
        case tls_handshake_type_t::server_key_exchange:
        case tls_handshake_type_t::certificate_request:
        case tls_handshake_type_t::server_hello_done:
        case tls_handshake_type_t::certificate_verify:
        case tls_handshake_type_t::client_certificate_request:
        case tls_handshake_type_t::client_key_exchange:
            return true;
        default:
            return false;
    }
}

tls_handshake::tls_handshake(tls_handshake_type_t type, tls_session* session)
    : _extension_len(0),
      _type(type),
      _session(session),
      _bodysize(0),
      _is_dtls(false),
      _dtls_seq(0),
      _fragment_offset(0),
      _fragment_len(0),
      _reassembled_size(0),
      _size(0),
      _flags(0) {
    if (session) {
        session->addref();
    } else {
        throw exception(errorcode_t::no_session);
    }
    _shared.make_share(this);
}

tls_handshake::~tls_handshake() {
    get_extensions().clear();

    auto session = get_session();
    if (session) {
        session->release();
    }
}

tls_handshake* tls_handshake::read(tls_session* session, tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    tls_handshake* obj = nullptr;
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == session || nullptr == stream) {
            ret = errorcode_t::invalid_parameter;
            __leave2_trace(ret);
        }

        if (size - pos < 4) {
            ret = errorcode_t::no_more;
            __leave2_trace(ret);
        }

        tls_handshake_type_t hs = (tls_handshake_type_t)stream[pos];
        tls_handshake_builder builder;
        auto handshake = builder.set(hs).set(session).build();
        if (handshake) {
            ret = handshake->read(dir, stream, size, pos);
            if (errorcode_t::success == ret) {
                obj = handshake;
            } else {
                handshake->release();
            }
        }
    }
    __finally2 {}
    return obj;
}

return_t tls_handshake::read(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto session = get_session();
        if ((from_server == dir) && session->get_tls_protection().is_kindof_tls1_2() && (0 != session->get_keyvalue().get(session_tls12_status_response_pending)) &&
            (tls_handshake_type_t::certificate_status != get_type())) {
            // RFC 6066 permits omitting CertificateStatus, but if it is sent
            // it must be the first handshake message after Certificate.
            session->get_keyvalue().set(session_tls12_status_response_pending, 0);
        }
        if ((from_client == dir) && session->get_tls_protection().is_kindof_tls1_3() && (false == session->is_expected_pha_certificate_response_message(get_type()))) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
            // Keep TLS 1.3 one-RTT protection and PHA state until the socket
            // layer flushes the protected fatal alert and retires the session.
            ret = errorcode_t::handshake_failure;
            __leave2_trace(ret);
        }
        if (session->get_tls_protection().is_kindof_tls1_2() && (0 != session->get_keyvalue().get(session_tls1_2_ticket_resumed)) &&
            (0 != (session->get_session_status() & session_status_server_hello)) && tls1_2_abbreviated_forbidden_message(get_type())) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
            session->reset_session_status();
            ret = errorcode_t::handshake_failure;
            __leave2_trace(ret);
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
                tls_advisor* tlsadvisor = tls_advisor::get_instance();
                auto hstype = get_type();
                dbs.printf(ANSI_ESCAPE "1;36m");
                dbs.println("# read handshake type 0x%02x(%i) (%s)", hstype, hstype, tlsadvisor->nameof_tls_handshake(hstype).c_str());
                dbs.printf(ANSI_ESCAPE "0m");
            });
        }
#endif

        auto test = do_read_header(dir, stream, size, pos);
        if (errorcode_t::success != test) {
            if (errorcode_t::reassemble != test) {
                ret = test;
                __leave2_trace(ret);
            }
        }

        ret = do_preprocess(dir, tls_io_operation_t::read);
        if (errorcode_t::success != ret) {
            __leave2_trace(ret);
        }

        // RFC 9147 5.5.  Handshake Message Fragmentation and Reassembly
        if (errorcode_t::reassemble == test) {
            auto& protection = session->get_tls_protection();
            auto& secrets = protection.get_secrets();

            size_t tpos = 0;
            binary_t assemble;
            secrets.consume(tls_secret_t::fragment, assemble);  // consume _bodysize

#if defined DEBUG
            if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
                trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
                    dbs.printf(ANSI_ESCAPE "1;33m");
                    dbs.println("> reassemble handshake message seq %i", _dtls_seq);
                    dump_memory(assemble, &dbs, 16, 3, 0, dump_notrunc);
                    dbs.printf(ANSI_ESCAPE "0m");
                });
            }
#endif

            dtls_handshake_t header;
            header.msg_type = get_type();
            uint32 assemblesize = t_narrow_cast(assemble.size());
            uint24_t length(assemblesize);
            memcpy(header.length, length.data, 3);
            header.seq = hton16(_dtls_seq);
            memset(header.fragment_offset, 0, 3);
            memcpy(header.fragment_len, length.data, 3);

            assemble.insert(assemble.begin(), (byte_t*)&header, (byte_t*)&header + sizeof(header));

            ret = read(dir, assemble.data(), assemble.size(), tpos);
            if (errorcode_t::success != ret) {
                __leave2_trace(ret);
            }
        } else {
            if ((tls_handshake_type_t::encrypted_extensions == get_type()) || (tls_handshake_type_t::new_session_ticket == get_type())) {
                // These messages end with a length-prefixed field. Bound the
                // parser to this handshake message so trailing record bytes
                // cannot be consumed as part of the final field.
                ret = do_read_body(dir, stream, offsetof_body() + get_body_size(), pos);
            } else {
                ret = do_read_body(dir, stream, size, pos);
            }
            if ((errorcode_t::success != ret) && (errorcode_t::no_more != ret)) {
                __leave2_trace(ret);
            }
            ret = do_postprocess(dir, tls_io_operation_t::read, stream, size);
            if (errorcode_t::success != ret) {
                __leave2_trace(ret);
            }

            pos = offsetof_body() + get_body_size();

            session->run_scheduled(dir);
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_handshake::write(tls_direction_t dir, binary_t& bin) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto session = get_session();
        if ((from_server == dir) && session->get_tls_protection().is_kindof_tls1_2() && (0 != session->get_keyvalue().get(session_tls12_status_response_pending)) &&
            (tls_handshake_type_t::certificate_status != get_type())) {
            // CertificateStatus is optional, but cannot be deferred past the
            // first server handshake message following Certificate.
            session->get_keyvalue().set(session_tls12_status_response_pending, 0);
        }
        if ((from_client == dir) && session->get_tls_protection().is_kindof_tls1_3() && (false == session->is_expected_pha_certificate_response_message(get_type()))) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
            session->reset_session_status();
            ret = errorcode_t::handshake_failure;
            __leave2_trace(ret);
        }
        if (session->get_tls_protection().is_kindof_tls1_2() && (0 != session->get_keyvalue().get(session_tls1_2_ticket_resumed)) &&
            (0 != (session->get_session_status() & session_status_server_hello)) && tls1_2_abbreviated_forbidden_message(get_type())) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unexpected_message);
            session->reset_session_status();
            ret = errorcode_t::handshake_failure;
            __leave2_trace(ret);
        }
#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
                tls_advisor* tlsadvisor = tls_advisor::get_instance();
                auto hstype = get_type();
                dbs.printf(ANSI_ESCAPE "1;36m");
                dbs.println("# write %p handshake type 0x%02x(%i) (%s)", session, hstype, hstype, tlsadvisor->nameof_tls_handshake(hstype).c_str());
                dbs.printf(ANSI_ESCAPE "0m");
            });
        }
#endif

        ret = do_preprocess(dir, tls_io_operation_t::write);
        if (errorcode_t::success != ret) {
            __leave2_trace(ret);
        }

        binary_t body;
        ret = do_write_body(dir, body);
        if (errorcode_t::success != ret) {
            __leave2_trace(ret);
        }

        do_write_header(dir, bin, body);

        const byte_t* stream = bin.data();
        size_t size = bin.size();

        ret = do_postprocess(dir, tls_io_operation_t::write, stream, size);
        if (errorcode_t::success != ret) {
            __leave2_trace(ret);
        }
    }
    __finally2 {}
    return ret;
}

void tls_handshake::run_scheduled(tls_direction_t dir) {}

return_t tls_handshake::prepare_fragment(const byte_t* stream, uint32 size, uint16 seq, uint32 fragment_offset, uint32 fragment_length) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto session = get_session();

        if (session_type_t::dtls != session->get_type()) {
            ret = errorcode_t::do_nothing;
            __leave2_trace(ret);
        }

        if (fragment_offset + fragment_length > size) {
            ret = errorcode_t::invalid_parameter;
            __leave2_trace(ret);
        }

        _dtls_seq = seq;
        _reassembled_size = size;
        _fragment_offset = fragment_offset;
        _fragment_len = fragment_length;
    }
    __finally2 {}
    return ret;
}

return_t tls_handshake::do_preprocess(tls_direction_t dir, tls_io_operation_t opdir) { return errorcode_t::success; }

return_t tls_handshake::do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size) { return errorcode_t::success; }

return_t tls_handshake::do_read_header(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == stream) {
            ret = errorcode_t::invalid_parameter;
            __leave2_trace(ret);
        }

        tls_advisor* tlsadvisor = tls_advisor::get_instance();
        size_t hspos = pos;
        auto session = get_session();
        auto& protection = session->get_tls_protection();
        auto& secrets = protection.get_secrets();
        auto type = session->get_type();

#if defined DEBUG
        tls_handshake_type_t hstype;
#endif
        uint32 length = 0;
        bool cond_dtls = false;
        uint16 dtls_seq = 0;
        uint32 fragment_offset = 0;
        uint32 fragment_len = 0;
        size_t size_header_body = 0;

        {
            auto legacy_version = protection.get_lagacy_version();
            size_t sizeof_dtls_recons = 0;
            if (tlsadvisor->is_kindof_dtls(legacy_version)) {
                // checkpoint
                //    1) reconstruction_data size (8 bytes)
                //       tls_content_t::length    included
                //       tls_handshake_t::length  excluded
                //    2) tls_handshake_t::length == reconstruction_data::fragment_len
                //       lengthof(record) = record_header(13) + tls_handshake_t(4) + reconstruction_data(8) + tls_handshake_t::length

                sizeof_dtls_recons = 8;
            }

            if ((size < pos) || (size - pos < (sizeof(tls_handshake_t) + sizeof_dtls_recons))) {
                ret = errorcode_t::no_more;
                __leave2_trace(ret);
            }

            {
                payload pl;
                pl << new payload_member(uint8(0), constexpr_message_type)
                   << new payload_member(uint24_t(0), constexpr_len)
                   // DTLS handshake reconstruction data
                   << new payload_member(uint16(0), true, constexpr_handshake_message_seq, constexpr_group_dtls)  // dtls
                   << new payload_member(uint24_t(0), constexpr_fragment_offset, constexpr_group_dtls)            // dtls
                   << new payload_member(uint24_t(0), constexpr_fragment_len, constexpr_group_dtls);              // dtls
                ;

                pl.set_group(constexpr_group_dtls, tlsadvisor->is_kindof_dtls(legacy_version));
                ret = pl.read(stream, size, pos);
                if (errorcode_t::success != ret) {
                    __leave2_trace(ret);
                }

#if defined DEBUG
                hstype = (tls_handshake_type_t)pl.t_value_of<uint8>(constexpr_message_type);
#endif
                length = pl.t_value_of<uint32>(constexpr_len);

                cond_dtls = pl.get_group_condition(constexpr_group_dtls);
                if (cond_dtls) {
                    dtls_seq = pl.t_value_of<uint32>(constexpr_handshake_message_seq);
                    fragment_offset = pl.t_value_of<uint32>(constexpr_fragment_offset);
                    fragment_len = pl.t_value_of<uint32>(constexpr_fragment_len);
                    if (fragment_offset + fragment_len > length) {
                        ret = errorcode_t::bad_format;
                        __leave2_trace(ret);
                    }
                }
            }
            size_header_body = sizeof(tls_handshake_t) + length + sizeof_dtls_recons;  // see sizeof_dtls_recons
        }

        {
            _range.begin = hspos;
            _range.end = pos;
            _bodysize = length;
            _is_dtls = cond_dtls;
            if (cond_dtls) {
                auto& kv = session->get_session_info(dir).get_keyvalue();
                auto sess_dtls_seq = kv.get(session_dtls_message_seq);
                if (sess_dtls_seq != dtls_seq) {
                    if (sess_dtls_seq + 1 == dtls_seq) {
                        kv.set(session_dtls_message_seq, dtls_seq);
                    }
                }
                _dtls_seq = dtls_seq;
                _fragment_offset = fragment_offset;
                _fragment_len = fragment_len;
            }
            _size = size_header_body;
        }

        if ((session_type_t::tls == type) || (session_type_t::dtls == type)) {
            if (cond_dtls) {
                if (fragment_len < length) {
                    if (0 == fragment_offset) {
                        secrets.erase(tls_secret_t::fragment);
                    }

                    secrets.append(tls_secret_t::fragment, stream + pos, fragment_len);

#if defined DEBUG
                    if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
                        trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
                            dbs.printf(ANSI_ESCAPE "1;33m");
                            dbs.println(" > fragment");
                            dump_memory(stream + pos, fragment_len, &dbs, 16, 3, 0, dump_notrunc);
                            dbs.printf(ANSI_ESCAPE "0m");
                        });
                    }
#endif

                    if (length <= secrets.get(tls_secret_t::fragment).size()) {
                        pos += _fragment_len;
                        ret = errorcode_t::reassemble;
                    } else {
                        pos += fragment_len;
                        ret = errorcode_t::fragmented;
                    }
                }
            }
        } else if ((session_type_t::quic == type) || (session_type_t::quic2 == type)) {
            // header     body     end-of-stream
            // \- hspos   \-pos    \-size
            // case not fragmented
            // case fragmented

            if (hspos + length > size) {
                ret = errorcode_t::fragmented;
                secrets.append(tls_secret_t::fragment, stream + hspos, size - hspos);
#if defined DEBUG
                if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
                    trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
                        dbs.printf(ANSI_ESCAPE "1;33m");
                        dbs.println(" > fragment");
                        dump_memory(stream + hspos, size - hspos, &dbs, 16, 3, 0, dump_notrunc);
                        dbs.printf(ANSI_ESCAPE "0m");
                    });
                }
#endif
            }
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
                dbs.autoindent(1);
                tls_advisor* tlsadvisor = tls_advisor::get_instance();
                dbs.println("> handshake type 0x%02x(%i) (%s)", hstype, hstype, tlsadvisor->nameof_tls_handshake(hstype).c_str());
                dbs.println(" > length 0x%06x(%i)", length, length);
                if (cond_dtls) {
                    dbs.println(" > %s 0x%04x", constexpr_handshake_message_seq, dtls_seq);
                    dbs.println(" > %s 0x%06x(%i)", constexpr_fragment_offset, fragment_offset, fragment_offset);
                    dbs.println(" > %s 0x%06x(%i)", constexpr_fragment_len, fragment_len, fragment_len);
                }
                dbs.autoindent(0);
            });
        }
#endif
    }
    __finally2 {}
    return ret;
}

return_t tls_handshake::do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) { return errorcode_t::success; }

return_t tls_handshake::do_write_header(tls_direction_t dir, binary_t& bin, const binary_t& body) {
    return_t ret = errorcode_t::success;

    // RFC 8446 4.1.2.  Client Hello
    // legacy_version
    //   In TLS 1.3, the client indicates its version preferences in the "supported_versions" extension (Section 4.2.1)
    //   and the legacy_version field MUST be set to 0x0303, which is the version number for TLS 1.2.
    //   TLS 1.3 ClientHellos are identified as having a legacy_version of 0x0303 and a supported_versions extension
    //   present with 0x0304 as the highest version indicated therein.

    tls_advisor* tlsadvisor = tls_advisor::get_instance();
    auto session = get_session();
    auto& protection = session->get_tls_protection();
    auto legacy_version = protection.get_lagacy_version();
    auto& kv = session->get_session_info(dir).get_keyvalue();

    _fragment_len = t_narrow_cast(body.size());
    uint32 length = _reassembled_size ? _reassembled_size : t_narrow_cast(body.size());
    if (dont_control_dtls_handshake_sequence & get_flags()) {
    } else {
        _dtls_seq = t_narrow_cast(kv.get(session_dtls_message_seq));
    }

    payload pl;
    pl << new payload_member(uint8(get_type()), constexpr_message_type)
       << new payload_member(uint24_t(length), constexpr_len)
       // DTLS handshake reconstruction data
       << new payload_member(uint16(_dtls_seq), true, constexpr_handshake_message_seq, constexpr_group_dtls)  // dtls
       << new payload_member(uint24_t(_fragment_offset), constexpr_fragment_offset, constexpr_group_dtls)     // dtls
       << new payload_member(uint24_t(_fragment_len), constexpr_fragment_len, constexpr_group_dtls);          // dtls
    ;

#if defined DEBUG
    if (istraceable(trace_category_t::trace_category_net)) {
        trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
            dbs.autoindent(1);
            tls_advisor* tlsadvisor = tls_advisor::get_instance();
            auto hstype = get_type();
            dbs.println("# handshake");
            dbs.println("> handshake type 0x%02x(%i) (%s)", hstype, hstype, tlsadvisor->nameof_tls_handshake(hstype).c_str());
            dbs.println(" > length 0x%06x(%i)", length, length);
            if (session_type_t::dtls == session->get_type()) {
                dbs.println(" > %s 0x%04x", constexpr_handshake_message_seq, _dtls_seq);
                dbs.println(" > %s 0x%06x(%i)", constexpr_fragment_offset, _fragment_offset, _fragment_offset);
                dbs.println(" > %s 0x%06x(%i)", constexpr_fragment_len, _fragment_len, _fragment_len);
            }
            dbs.autoindent(0);
        });
    }
#endif

    pl.set_group(constexpr_group_dtls, tlsadvisor->is_kindof_dtls(legacy_version));
    {
        _range.begin = bin.size();
        _bodysize = t_narrow_cast(body.size());
    }

    // handshakes 1..*
    size_t bin_oldsize = bin.size();
    ret = pl.write(bin);
    if (errorcode_t::success != ret) {
        return ret;
    }
    {
        _range.end = bin.size();
        _size = bin.size() - bin_oldsize + body.size();
    }
    binary_append(bin, body);

    if (dont_control_dtls_handshake_sequence & get_flags()) {
    } else {
        _dtls_seq = t_narrow_cast(kv.inc(session_dtls_message_seq));
    }

    return ret;
}

return_t tls_handshake::do_write_body(tls_direction_t dir, binary_t& bin) { return errorcode_t::success; }

void tls_handshake::addref() { _shared.addref(); }

void tls_handshake::release() { _shared.delref(); }

tls_extensions& tls_handshake::get_extensions() { return _extensions; }

tls_handshake_type_t tls_handshake::get_type() const { return _type; }

tls_session* tls_handshake::get_session() const { return _session; }

size_t tls_handshake::get_size() const { return _size; }

const range_t& tls_handshake::get_header_range() const { return _range; }

size_t tls_handshake::offsetof_header() const { return _range.begin; }

size_t tls_handshake::offsetof_body() const { return _range.end; }

uint32 tls_handshake::get_body_size() const { return _fragment_len ? _fragment_len : _bodysize; }

void tls_handshake::set_extension_len(uint16 len) { _extension_len = len; }

void tls_handshake::set_dtls_seq(uint16 seq) { _dtls_seq = seq; }

uint16 tls_handshake::get_dtls_seq() const { return _dtls_seq; }

uint32 tls_handshake::get_fragment_offset() const { return _fragment_offset; }

uint32 tls_handshake::get_fragment_len() const { return _fragment_len; }

void tls_handshake::set_flags(uint32 flags) { _flags = flags; }

uint32 tls_handshake::get_flags() const { return _flags; }

}  // namespace net
}  // namespace hotplace
