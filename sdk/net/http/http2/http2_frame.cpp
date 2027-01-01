/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_frame.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/io/basic/payload.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame.hpp>
#include <hotplace/sdk/net/http/http2/http2_protocol.hpp>
#include <hotplace/sdk/net/http/http_header.hpp>
#include <hotplace/sdk/net/http/http_resource.hpp>

namespace hotplace {
namespace net {

// RFC 7540 4.  HTTP Frames
CONSTEXPR char constexpr_frame_length[] = "length";
CONSTEXPR char constexpr_frame_type[] = "type";
CONSTEXPR char constexpr_frame_flags[] = "flags";
CONSTEXPR char constexpr_frame_stream_identifier[] = "stream identifier";
// RFC 7540 6.  Frame Definitions
CONSTEXPR char constexpr_frame_pad_length[] = "pad length";
CONSTEXPR char constexpr_frame_data[] = "data";
CONSTEXPR char constexpr_frame_padding[] = "padding";
CONSTEXPR char constexpr_frame_stream_dependency[] = "stream dependency";
CONSTEXPR char constexpr_frame_weight[] = "weight";
CONSTEXPR char constexpr_frame_fragment[] = "fragment";
CONSTEXPR char constexpr_frame_priority[] = "priority";
CONSTEXPR char constexpr_frame_error_code[] = "error code";
CONSTEXPR char constexpr_frame_promised_stream_id[] = "promised stream id";
CONSTEXPR char constexpr_frame_opaque[] = "opaque";
CONSTEXPR char constexpr_frame_last_stream_id[] = "last stream id";
CONSTEXPR char constexpr_frame_debug_data[] = "debug data";
CONSTEXPR char constexpr_frame_window_size_increment[] = "window size increment";
CONSTEXPR char constexpr_frame_exclusive[] = "exclusive";
CONSTEXPR char constexpr_frame_identifier[] = "identifier";
CONSTEXPR char constexpr_frame_value[] = "value";
// RFC 7838 4.  The ALTSVC HTTP/2 Frame
CONSTEXPR char constexpr_frame_origin_len[] = "origin-len";
CONSTEXPR char constexpr_frame_origin[] = "origin";
CONSTEXPR char constexpr_frame_alt_svc_field_value[] = "alt-svc-field-value";

http2_frame::http2_frame() : _payload_size(0), _type(0), _flags(0), _stream_id(0), _hpack_dyntable(nullptr) { _shared.make_share(this); }

http2_frame::http2_frame(h2_frame_t type) : _payload_size(0), _type(type), _flags(0), _stream_id(0), _hpack_dyntable(nullptr) { _shared.make_share(this); }

http2_frame::http2_frame(const http2_frame& other) {
    _payload_size = other._payload_size;
    _type = other._type;
    _flags = other._flags;
    _stream_id = other._stream_id;
    _hpack_dyntable = other._hpack_dyntable;
    _shared.make_share(this);
}

http2_frame::~http2_frame() {}

uint32 http2_frame::get_frame_size() const { return t_narrow_cast(sizeof(http2_frame_header_t) + get_payload_size()); }

size_t http2_frame::get_payload_size() const { return _payload_size; }

uint8 http2_frame::get_type() const { return _type; }

uint8 http2_frame::get_flags() const { return _flags; }

uint32 http2_frame::get_stream_id() const { return _stream_id; }

return_t http2_frame::set_payload_size(size_t size) {
    return_t ret = errorcode_t::success;
    if (size > 0x00ffffff) {
        ret = errorcode_t::bad_data;
    } else {
        _payload_size = size;
    }
    return ret;
}

http2_frame& http2_frame::set_type(h2_frame_t type) {
    _type = type;
    switch (_type) {
        case h2_frame_settings:  // RFC 9113 6.5 SETTINGS
        case h2_frame_ping:      // RFC 9113 6.7 PING
        case h2_frame_goaway:    // RFC 9113 6.8 GOAWAY
            _stream_id = 0;
            break;
        default:
            break;
    }
    return *this;
}

http2_frame& http2_frame::set_flags(uint8 flags) {
    _flags = flags;
    return *this;
}

http2_frame& http2_frame::set_stream_id(uint32 id) {
    switch (_type) {
        case h2_frame_data:           // RFC 7540 6.1 DATA
        case h2_frame_headers:        // RFC 7540 6.2 HEADERS
        case h2_frame_priority:       // RFC 7540 6.3 PRIORITY
        case h2_frame_rst_stream:     // RFC 7540 6.4 RST_STREAM
        case h2_frame_push_promise:   // RFC 7540 6.6 PUSH_PROMISE
        case h2_frame_window_update:  // RFC 7540 6.9 WINDOW_UPDATE affected stream, entire connection (0)
        case h2_frame_continuation:   // RFC 7540 6.10 CONTINUATION
        case h2_frame_altsvc:         // RFC 7838 4.  ALTSVC may be connection- or stream-specific.
            // RFC 9113 §4.1: senders leave the reserved high bit clear.
            _stream_id = id & 0x7fffffff;
            break;
        case h2_frame_settings:  // RFC 9113 6.5 SETTINGS
        case h2_frame_ping:      // RFC 9113 6.7 PING
        case h2_frame_goaway:    // RFC 9113 6.8 GOAWAY
            _stream_id = 0;
            break;
        default:
            break;
    }
    return *this;
}

http2_frame& http2_frame::load_hpack(hpack_stream& hp) {
    _hpack_dyntable = hp.get_dyntable();
    return *this;
}

http2_frame& http2_frame::set_hpack_dyntable(hpack_dynamic_table* session) {
    _hpack_dyntable = session;
    return *this;
}

hpack_dynamic_table* http2_frame::get_hpack_dyntable() { return _hpack_dyntable; }

return_t http2_frame::read(const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    const auto frpos = pos;
    const auto payload_size = _payload_size;
    const auto type = _type;
    const auto flags = _flags;
    const auto stream_id = _stream_id;
    __try2 {
        ret = do_read_header(stream, size, pos);
        if (errorcode_t::success != ret) {
            __leave2;
        }
        ret = do_read_body(stream, size, pos);
        if (errorcode_t::success != ret) {
            __leave2;
        }
    }
    __finally2 {
        if (errorcode_t::success != ret) {
            pos = frpos;
            _payload_size = payload_size;
            _type = type;
            _flags = flags;
            _stream_id = stream_id;
        }
    }
    return ret;
}

return_t http2_frame::do_read_header(const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == stream) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        if ((pos > size) || (sizeof(http2_frame_header_t) > (size - pos))) {
            ret = errorcode_t::bad_data;
            __leave2;
        }

        payload pl;
        pl << new payload_member(uint24_t(0), constexpr_frame_length)  //
           << new payload_member(uint8(0), constexpr_frame_type)       //
           << new payload_member(uint8(0), constexpr_frame_flags)      //
           << new payload_member(uint32(0), true, constexpr_frame_stream_identifier);

        ret = pl.read(stream, size, pos);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        _payload_size = pl.t_value_of<uint32>(constexpr_frame_length);
        _type = pl.t_value_of<uint8>(constexpr_frame_type);
        _flags = pl.t_value_of<uint8>(constexpr_frame_flags);
        // RFC 9113: the reserved high bit of the stream identifier is ignored.
        _stream_id = pl.t_value_of<uint32>(constexpr_frame_stream_identifier) & 0x7fffffff;

        // read() receives exactly one frame (the protocol layer separates
        // coalesced frames). Reject both truncated payloads and trailing bytes.
        if (_payload_size != (size - pos)) {
            ret = errorcode_t::bad_data;
            __leave2;
        }
    }
    __finally2 {}
    return ret;
}

return_t http2_frame::do_read_body(const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    // override
    return ret;
}

return_t http2_frame::write(binary_t& frame) {
    return_t ret = errorcode_t::success;
    auto snapshot = frame.size();
    __try2 {
        binary_t body;
        ret = do_write_body(body);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        ret = do_write_header(frame, body);
        if (errorcode_t::success != ret) {
            __leave2;
        }
    }
    __finally2 {
        if (errorcode_t::success != ret) {
            frame.resize(snapshot);  // rollback
        }
    }
    return ret;
}

return_t http2_frame::do_write_header(binary_t& frame, const binary_t& body) {
    return_t ret = errorcode_t::success;

    uint32 bodylen = t_narrow_cast(body.size());

    payload pl;
    pl << new payload_member(uint24_t(bodylen), constexpr_frame_length)  //
       << new payload_member(uint8(_type), constexpr_frame_type)         //
       << new payload_member(uint8(_flags), constexpr_frame_flags)       //
       << new payload_member(uint32(_stream_id), true, constexpr_frame_stream_identifier);
    pl.write(frame);

    binary_append(frame, body);

    return ret;
}

return_t http2_frame::do_write_body(binary_t& frame) {
    return_t ret = errorcode_t::success;
    // override
    return ret;
}

void http2_frame::dump(stream_t* s) {
    if (s) {
        http_resource* resource = http_resource::get_instance();
        std::string frame_name = resource->get_h2_frame_name(get_type());

        s->printf("- http/2 frame type %d %s\n", get_type(), frame_name.c_str());
        s->printf(" > ");
        s->printf("%s 0x%02x(%u) ", constexpr_frame_length, get_payload_size(), get_payload_size());
        s->printf("%s %u ", constexpr_frame_type, get_type());
        s->printf("%s %02x ", constexpr_frame_flags, get_flags());
        s->printf("%s %08x ", constexpr_frame_stream_identifier, get_stream_id());
        s->printf("\n");
        s->printf(" > %s [ ", constexpr_frame_flags);

        auto lambda = [&s](uint8 flag, const std::string& name) -> void { s->printf("%s ", name.c_str()); };
        resource->for_each_h2_frame_flag_names(get_type(), get_flags(), lambda);

        s->printf("]\n");
    }
}

return_t http2_frame::read_compressed_header(const byte_t* buf, size_t size, std::function<void(const std::string&, const std::string&)> v, bool* header_field_seen) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto dyntable = get_hpack_dyntable();
        if ((nullptr == buf && size) || nullptr == v || nullptr == dyntable) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        size_t pos = 0;
        std::string name;
        std::string value;
        bool local_header_field_seen = false;
        bool& field_seen = header_field_seen ? *header_field_seen : local_header_field_seen;
        hpack_encoder encoder;
        while (pos < size) {
            const size_t cursor = pos;
            // A size update is legal only before the first field in the complete
            // header block, including across HEADERS/CONTINUATION boundaries.
            if (field_seen && ((buf[pos] & 0xe0) == 0x20)) {
                ret = errorcode_t::bad_request;
                __leave2;
            }
            bool size_update = false;
            ret = encoder.decode(dyntable, buf, size, pos, name, value, 0, &size_update);
            if (errorcode_t::success != ret) {
                __leave2;
            }
            if (pos <= cursor) {
                ret = errorcode_t::bad_data;
                __leave2;
            }
            if (size_update) {
                continue;
            }
            field_seen = true;
            v(name, value);

            // HPACK indices change after every insertion. Commit this field before
            // decoding the next one so both peers observe the same table state.
            dyntable->commit();
        }
    }
    __finally2 {}
    return ret;
}

return_t http2_frame::read_compressed_header(const binary_t& b, std::function<void(const std::string&, const std::string&)> v, bool* header_field_seen) {
    return read_compressed_header(b.data(), b.size(), v, header_field_seen);
}

return_t http2_frame::write_compressed_header(binary_t& frag, const std::string& name, const std::string& value, uint32 flags) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == get_hpack_dyntable()) {
            ret = errorcode_t::not_ready;
            __leave2;
        }
        hpack_encoder encoder;
        encoder.encode_header(get_hpack_dyntable(), frag, name, value, flags);
        get_hpack_dyntable()->commit();
    }
    __finally2 {}
    return ret;
}

return_t http2_frame::write_compressed_header(http_header* header, binary_t& frag, uint32 flags) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == header) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (nullptr == get_hpack_dyntable()) {
            ret = errorcode_t::not_ready;
            __leave2;
        }

        hpack_encoder encoder;
        auto lambda = [this, &frag, &flags, &encoder](const std::string& name, const std::string& value) -> void {
            encoder.encode_header(get_hpack_dyntable(), frag, name, value, flags);
        };
        header->get_headers(lambda);
        get_hpack_dyntable()->commit();
    }
    __finally2 {}
    return ret;
}

http2_frame& http2_frame::operator=(const http2_frame& other) {
    _payload_size = other._payload_size;
    _type = other._type;
    _flags = other._flags;
    _stream_id = other._stream_id;
    _hpack_dyntable = other._hpack_dyntable;
    return *this;
}

void http2_frame::addref() { _shared.addref(); }

void http2_frame::release() { _shared.delref(); }

}  // namespace net
}  // namespace hotplace
