/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_frame_settings.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/stream/binary_stream.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_settings.hpp>
#include <hotplace/sdk/net/http/http2/http2_protocol.hpp>
#include <hotplace/sdk/net/http/http_resource.hpp>

namespace hotplace {
namespace net {

http2_frame_settings::http2_frame_settings() : http2_frame(h2_frame_t::h2_frame_settings) {}

http2_frame_settings::http2_frame_settings(const http2_frame_settings& other) : http2_frame(other) { _settings = other._settings; }

http2_frame_settings::~http2_frame_settings() {}

http2_frame_settings& http2_frame_settings::add(uint16 id, uint32 value) {
    auto pib = _settings.emplace(id, value);
    if (false == pib.second) {
        pib.first->second = value;
    }
    return *this;
}

return_t http2_frame_settings::find(uint16 id, uint32& value) const {
    return_t ret = errorcode_t::success;
    auto iter = _settings.find(id);
    if (_settings.end() == iter) {
        ret = errorcode_t::not_found;
        value = 0;
    } else {
        value = iter->second;
    }
    return ret;
}

return_t http2_frame_settings::do_read_body(const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == stream) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        // Restrict decoding to this frame's declared payload, not the backing buffer.
        if ((pos > size) || (get_payload_size() > (size - pos))) {
            ret = errorcode_t::bad_data;
            __leave2;
        }
        // RFC 9113 6.5: SETTINGS payload consists of six-byte parameters.
        // An ACK SETTINGS frame has an empty payload.
        if (get_flags() & h2_flag_ack) {
            if (0 != get_payload_size()) {
                ret = errorcode_t::bad_data;
                __leave2;
            }
        } else if (0 != (get_payload_size() % sizeof(http2_setting_t))) {
            ret = errorcode_t::bad_data;
            __leave2;
        }

        // Decode network-order fields through the shared binary stream codec.
        // Keep the caller cursor and committed settings unchanged until every tuple
        // has been decoded successfully.
        binary_stream settings_stream;
        settings_stream.append(stream + pos, get_payload_size());

        h2_setting_map_t decoded_settings;
        size_t settings_pos = 0;
        while (settings_pos < settings_stream.size()) {
            uint16 id = 0;
            uint32 value = 0;
            ret = settings_stream.read(settings_pos, id);
            if (errorcode_t::success != ret) {
                ret = errorcode_t::bad_data;
                __leave2;
            }
            ret = settings_stream.read(settings_pos, value);
            if (errorcode_t::success != ret) {
                ret = errorcode_t::bad_data;
                __leave2;
            }
            decoded_settings[id] = value;
        }
        if (settings_pos != settings_stream.size()) {
            ret = errorcode_t::bad_data;
            __leave2;
        }
        pos += get_payload_size();

        // A successful read replaces this frame's decoded SETTINGS set.
        // An ACK or an empty SETTINGS frame therefore clears prior contents too.
        _settings.swap(decoded_settings);
    }
    __finally2 {}
    return ret;
}

return_t http2_frame_settings::do_write_body(binary_t& body) {
    return_t ret = errorcode_t::success;

    auto len = _settings.size() * sizeof(http2_setting_t);
    ret = set_payload_size(len);

    if (errorcode_t::success == ret) {
        // RFC 7540 Figure 10: Setting Format
        for (const auto& pair : _settings) {
            const auto& k = pair.first;
            const auto& v = pair.second;
            binary_append(body, k, hton16);
            binary_append(body, v, hton32);
        }
    }

    return ret;
}

void http2_frame_settings::dump(stream_t* s) {
    if (s) {
        http2_frame::dump(s);

        auto resource = http_resource::get_instance();
        for (const auto& pair : _settings) {
            const auto& k = pair.first;
            const auto& v = pair.second;
            std::string setting(resource->get_h2_settings_name(k));
            s->printf(" > ");
            s->printf("%s %u ", constexpr_frame_identifier, k);
            s->printf("%s %u (%s 0x%08x) ", constexpr_frame_value, v, setting.c_str(), v);
            s->printf("\n");
        }
    }
}

}  // namespace net
}  // namespace hotplace
