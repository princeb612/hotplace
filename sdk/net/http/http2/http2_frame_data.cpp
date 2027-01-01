/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_frame_data.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/io/basic/payload.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_data.hpp>
#include <hotplace/sdk/net/http/http2/http2_protocol.hpp>
#include <hotplace/sdk/net/http/http_resource.hpp>

namespace hotplace {
namespace net {

http2_frame_data::http2_frame_data() : http2_frame(h2_frame_t::h2_frame_data), _padlen(0) {}

http2_frame_data::http2_frame_data(const http2_frame_data& other) : http2_frame(other), _padlen(other._padlen) { _data = other._data; }

http2_frame_data::~http2_frame_data() {}

return_t http2_frame_data::do_read_body(const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == stream) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        binary_t decoded_data;
        uint8 decoded_padlen = 0;
        if ((pos > size) || (get_payload_size() > size - pos)) {
            ret = errorcode_t::bad_data;
            __leave2;
        }

        const size_t payload_size = get_payload_size();
        const bool padded = (get_flags() & h2_flag_t::h2_flag_padded) != 0;
        if (padded && (0 == payload_size)) {
            ret = errorcode_t::bad_data;
            __leave2;
        }

        // A DATA payload is empty only when the PADDED flag is clear.
        // payload::read() expects at least one member octet, so no parse is needed here.
        if (payload_size) {
            payload pl;
            pl << new payload_member(uint8(0), constexpr_frame_pad_length, constexpr_frame_padding)  //
               << new payload_member(binary_t(), constexpr_frame_data)                               //
               << new payload_member(binary_t(), constexpr_frame_padding, constexpr_frame_padding);
            pl.set_reference_value(constexpr_frame_padding, constexpr_frame_pad_length);
            pl.set_group(constexpr_frame_padding, padded);
            pl.set_condition(constexpr_frame_pad_length, [payload_size](payload* fields, payload_member* member) -> void {
                const size_t pad_length = fields->t_value_of<uint8>(member);
                if (pad_length <= payload_size - sizeof(uint8)) {
                    // Reserve DATA before the trailing padding member, preserving wire order.
                    fields->reserve(constexpr_frame_data, payload_size - sizeof(uint8) - pad_length);
                }
            });

            size_t payload_pos = 0;
            ret = pl.read(stream + pos, payload_size, payload_pos);
            if (errorcode_t::success != ret) {
                ret = errorcode_t::bad_data;
                __leave2;
            }
            if (payload_size != payload_pos) {
                ret = errorcode_t::bad_data;
                __leave2;
            }

            decoded_padlen = pl.t_value_of<uint8>(constexpr_frame_pad_length);
            pl.get_binary(constexpr_frame_data, decoded_data);
        }
        _padlen = decoded_padlen;
        _data.swap(decoded_data);
        pos += payload_size;
    }
    __finally2 {}
    return ret;
}

return_t http2_frame_data::do_write_body(binary_t& body) {
    return_t ret = errorcode_t::success;

    payload pl;
    pl << new payload_member(_padlen, constexpr_frame_pad_length, constexpr_frame_padding)  //
       << new payload_member(_data, constexpr_frame_data)                                   //
       << new payload_member(uint8(0), _padlen, constexpr_frame_padding, constexpr_frame_padding);
    pl.set_group(constexpr_frame_padding, _padlen ? true : false);
    pl.write(body);

    uint8 flags = get_flags();
    if (_padlen) {
        flags |= h2_flag_t::h2_flag_padded;
    } else {
        flags &= ~h2_flag_t::h2_flag_padded;
    }
    set_flags(flags);

    ret = set_payload_size(body.size());

    return ret;
}

void http2_frame_data::dump(stream_t* s) {
    if (s) {
        http2_frame::dump(s);
        s->printf(" > %s\n", constexpr_frame_data);
        dump_memory(_data, s, 16, 3, 0x0, dump_memory_flag_t::dump_notrunc);
    }
}

void http2_frame_data::set_data(const binary_t& data) { _data = data; }

void http2_frame_data::set_data(const char* data, size_t size) {
    if (data) {
        _data.clear();
        _data.insert(_data.end(), data, data + size);
    }
}

void http2_frame_data::set_padding(uint8 size) { _padlen = size; }

const binary_t& http2_frame_data::get_data() const { return _data; }

}  // namespace net
}  // namespace hotplace
