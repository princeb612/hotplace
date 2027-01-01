/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_frame_window_update.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/io/basic/payload.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_window_update.hpp>
#include <hotplace/sdk/net/http/http2/http2_protocol.hpp>
#include <hotplace/sdk/net/http/http_resource.hpp>

namespace hotplace {
namespace net {

http2_frame_window_update::http2_frame_window_update() : http2_frame(h2_frame_t::h2_frame_window_update), _increment(0) {}

http2_frame_window_update::http2_frame_window_update(const http2_frame_window_update& other) : http2_frame(other), _increment(other._increment) {}

http2_frame_window_update::~http2_frame_window_update() {}

http2_frame_window_update& http2_frame_window_update::set_increment(uint32 increment) {
    _increment = increment;
    return *this;
}

uint32 http2_frame_window_update::get_increment() const { return _increment; }

return_t http2_frame_window_update::do_read_body(const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == stream) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        if (4 != get_payload_size()) {
            ret = errorcode_t::bad_data;
            __leave2;
        }

        payload pl;
        pl << new payload_member((uint32)0, true, constexpr_frame_window_size_increment);

        ret = pl.read(stream, size, pos);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        // RFC 9113 6.9: the reserved high bit is ignored by the receiver.
        _increment = pl.t_value_of<uint32>(constexpr_frame_window_size_increment) & 0x7fffffff;
    }
    __finally2 {}
    return ret;
}

return_t http2_frame_window_update::do_write_body(binary_t& body) {
    return_t ret = errorcode_t::success;

    if ((0 == _increment) || (_increment > 0x7fffffff)) {
        return errorcode_t::bad_data;
    }

    payload pl;
    pl << new payload_member(_increment, true, constexpr_frame_window_size_increment);
    pl.write(body);

    ret = set_payload_size(body.size());

    return ret;
}

void http2_frame_window_update::dump(stream_t* s) {
    if (s) {
        http2_frame::dump(s);

        s->printf(" > %s %u\n", constexpr_frame_window_size_increment, _increment);
    }
}

}  // namespace net
}  // namespace hotplace
