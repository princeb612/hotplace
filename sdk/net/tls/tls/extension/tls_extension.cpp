/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *          RFC 8446 The Transport Layer Security (TLS) Protocol Version 1.3
 *          RFC 6066 Transport Layer Security (TLS) Extensions: Extension Definitions
 *          RFC 5246 The Transport Layer Security (TLS) Protocol Version 1.2
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/nostd/binary.hpp>
#include <hotplace/sdk/base/nostd/enumclass.hpp>
#include <hotplace/sdk/base/nostd/exception.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/io/basic/payload.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_builder.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_server_hello.hpp>
#include <hotplace/sdk/net/tls/tls/tls.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

constexpr char constexpr_extension[] = "extension";
constexpr char constexpr_ext_len[] = "extension len";
constexpr char constexpr_extension_type[] = "extension type";

tls_extension::tls_extension(tls_handshake* hs) : _hs(hs), _type(tls_extension_type_t::unknown), _bodysize(0), _size(0) {
    if (nullptr == hs) {
        throw exception(errorcode_t::no_session);
    }
    _shared.make_share(this);
}

tls_extension::tls_extension(tls_extension_type_t type, tls_handshake* hs) : _hs(hs), _type(type), _bodysize(0), _size(0) {
    if (nullptr == hs) {
        throw exception(errorcode_t::no_session);
    }
    _shared.make_share(this);
}

tls_extension::~tls_extension() {}

tls_extension* tls_extension::read(tls_handshake* handshake, tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    tls_extension* obj = nullptr;
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == handshake || nullptr == stream) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        // extension
        //  uint16 type
        //  uint16 len
        //  ...
        if ((pos > size) || (size - pos < 4)) {
            ret = errorcode_t::no_more;
            __leave2;
        }

        {
            auto extension_type = ntoh16(*(uint16*)(stream + pos));
            t_enum_type<tls_extension_type_t> etextension_type(extension_type);
            tls_extension_builder builder;
            auto extension = builder.set(handshake).set(dir).set(etextension_type).build();
            if (extension) {
                ret = extension->read(dir, stream, size, pos);
                if (errorcode_t::success == ret) {
                    obj = extension;
                } else {
                    extension->release();
                }
            }
        }
    }
    __finally2 {}
    return obj;
}

return_t tls_extension::read(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    __try2 {
        if ((tls_extension_type_t::post_handshake_auth == _type) &&
            ((nullptr == _hs) || (tls_handshake_type_t::client_hello != _hs->get_type()) || (from_client != dir))) {
            if (_hs && _hs->get_session()) {
                _hs->get_session()->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
            }
            ret = errorcode_t::bad_format;
            __leave2;
        }
        // RFC 8446 4.2.11: pre_shared_key is only valid in a
        // client ClientHello or a server ServerHello. Reject it in every
        // other handshake-message/direction combination.
        bool valid_psk_context = false;
        if (_hs) {
            valid_psk_context = ((tls_handshake_type_t::client_hello == _hs->get_type()) && (from_client == dir)) ||
                                ((tls_handshake_type_t::server_hello == _hs->get_type()) && (from_server == dir));
        }
        if ((tls_extension_type_t::pre_shared_key == _type) && (false == valid_psk_context)) {
            if (_hs && _hs->get_session()) {
                _hs->get_session()->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                _hs->get_session()->reset_session_status();
            }
            ret = errorcode_t::bad_format;
            __leave2;
        }
        // RFC 8446 4.2.9: psk_key_exchange_modes is a ClientHello-only
        // client extension. A peer must not send it in any other message.
        if ((tls_extension_type_t::psk_key_exchange_modes == _type) &&
            ((nullptr == _hs) || (tls_handshake_type_t::client_hello != _hs->get_type()) || (from_client != dir))) {
            if (_hs && _hs->get_session()) {
                _hs->get_session()->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                _hs->get_session()->reset_session_status();
            }
            ret = errorcode_t::bad_format;
            __leave2;
        }
        if (nullptr == stream) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        ret = do_preprocess(dir);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        ret = do_read_header(dir, stream, size, pos);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        size_t tpos = pos;  // responding to unhandled extentions
        ret = do_read_body(dir, stream, size, tpos);
        if (errorcode_t::success != ret) {
            __leave2;
        }
        pos += get_body_size();  // responding to unhandled extentions

        ret = do_postprocess(dir);
        if (errorcode_t::success != ret) {
            __leave2;
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_extension::write(tls_direction_t dir, binary_t& bin) {
    return_t ret = errorcode_t::success;
    const char* stage = "context";
    size_t body_size = 0;

    __try2 {
        if ((tls_extension_type_t::post_handshake_auth == _type) &&
            ((nullptr == _hs) || (tls_handshake_type_t::client_hello != _hs->get_type()) || (from_client != dir))) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        // psk_key_exchange_modes may only be serialized by the client
        // in ClientHello; in particular, a server MUST NOT send it.
        if ((tls_extension_type_t::psk_key_exchange_modes == _type) &&
            ((nullptr == _hs) || (tls_handshake_type_t::client_hello != _hs->get_type()) || (from_client != dir))) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        stage = "preprocess";
        ret = do_preprocess(dir);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        binary_t body;
        stage = "body";
        ret = do_write_body(dir, body);
        if (errorcode_t::success != ret) {
            __leave2;
        }
        body_size = body.size();

        stage = "header";
        ret = do_write_header(dir, bin, body);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        stage = "preprocess-final";
        ret = do_preprocess(dir);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        stage = "postprocess";
        ret = do_postprocess(dir);
        if (errorcode_t::success != ret) {
            __leave2;
        }
    }
    __finally2 {
#ifdef DEBUG
        if ((errorcode_t::success != ret) && istraceable(trace_category_t::trace_category_net)) {
            tls_advisor* tlsadvisor = tls_advisor::get_instance();
            const uint8 handshake_type = _hs ? static_cast<uint8>(_hs->get_type()) : 0xff;
            const std::string handshake_name = _hs ? tlsadvisor->nameof_tls_handshake(_hs->get_type()) : "unknown";
            auto session = _hs ? _hs->get_session() : nullptr;
            const char* direction = (from_client == dir) ? "client" : "server";
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_extension, [&](basic_stream& dbs) -> void {
                dbs.println(ANSI_ESCAPE "1;31m! extension write failed session=%p dir=%s handshake=0x%02x(%s) extension=0x%04x(%s) stage=%s body=%zu error=%s" ANSI_ESCAPE
                                        "0m",
                            static_cast<void*>(session), direction, handshake_type, handshake_name.c_str(), static_cast<uint16>(_type),
                            tlsadvisor->nameof_tls_extension(_type).c_str(), stage, body_size, ret.error_code().c_str());
            });
        }
#endif
    }
    return ret;
}

return_t tls_extension::do_preprocess(tls_direction_t dir) { return errorcode_t::success; }

return_t tls_extension::do_postprocess(tls_direction_t dir) { return errorcode_t::success; }

return_t tls_extension::do_read_header(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == stream) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (pos + 4 > size) {
            ret = errorcode_t::no_more;
            __leave2;
        }

        size_t extpos = pos;
        uint16 extension_type = 0;
        uint16 ext_len = 0;
        {
            payload pl;
            pl << new payload_member(uint16(0), true, constexpr_extension_type)  //
               << new payload_member(uint16(0), true, constexpr_ext_len);
            ret = pl.read(stream, size, pos);
            if (errorcode_t::success != ret) {
                __leave2;
            }

            extension_type = pl.t_value_of<uint16>(constexpr_extension_type);
            ext_len = pl.t_value_of<uint16>(constexpr_ext_len);
        }

        if (size - pos < ext_len) {
            ret = errorcode_t::no_more;
            __leave2;
        }

        t_enum_type<tls_extension_type_t> etextension_type(extension_type);
        {
            _header_range.begin = extpos;
            _header_range.end = pos;
            _type = etextension_type;
            _bodysize = ext_len;
            _size = 4 + ext_len;  // pos - extpos + ext_len
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_extension, [&](basic_stream& dbs) -> void {
                tls_advisor* tlsadvisor = tls_advisor::get_instance();

                dbs.println("  > %s - %04x %s", constexpr_extension, etextension_type, tlsadvisor->nameof_tls_extension(etextension_type).c_str());
                if (check_trace_level(loglevel_t::loglevel_debug)) {
                    dump_memory(stream + offsetof_header(), get_extsize(), &dbs, 16, 4, 0x0, dump_notrunc);
                }
                dbs.println("   > %s 0x%04x(%i)", constexpr_ext_len, ext_len, ext_len);
            });
        }
#endif
    }
    __finally2 {}
    return ret;
}

return_t tls_extension::do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) { return errorcode_t::not_supported; }

return_t tls_extension::do_write_header(tls_direction_t dir, binary_t& bin, const binary_t& body) {
    return_t ret = errorcode_t::success;
    {
        _header_range.begin = bin.size();
        _header_range.end = 4 + bin.size();
        _bodysize = t_narrow_cast(body.size());
        _size = 4 + _bodysize;
    }
    {
        // header
        payload pl;
        pl << new payload_member(uint16(get_type()), true, constexpr_extension_type)  //
           << new payload_member(uint16(_bodysize), true, constexpr_ext_len);
        pl.write(bin);
    }
    {
        // body
        bin.insert(bin.end(), body.begin(), body.end());
    }
    return ret;
}

return_t tls_extension::do_write_body(tls_direction_t dir, binary_t& bin) { return errorcode_t::not_supported; }

tls_handshake* tls_extension::get_handshake() { return _hs; }

void tls_extension::set_handshake(tls_handshake* handshake) { _hs = handshake; }

void tls_extension::set_type(tls_extension_type_t type) { _type = type; }

tls_extension_type_t tls_extension::get_type() const { return _type; }

const range_t& tls_extension::get_header_range() const { return _header_range; }

size_t tls_extension::offsetof_header() const { return _header_range.begin; }

size_t tls_extension::offsetof_body() const { return _header_range.end; }

uint16 tls_extension::get_body_size() const { return _bodysize; }

size_t tls_extension::get_extsize() const { return _size; }

size_t tls_extension::endpos_extension() const { return _header_range.end + _bodysize; }

void tls_extension::addref() { _shared.addref(); }

void tls_extension::release() { _shared.delref(); }

}  // namespace net
}  // namespace hotplace
