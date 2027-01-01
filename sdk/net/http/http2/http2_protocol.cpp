/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_protocol.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/ascii.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/base/system/types.hpp>
#include <hotplace/sdk/net/basic/openssl/openssl_tls.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_alt_svc.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_builder.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_continuation.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_data.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_goaway.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_headers.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_ping.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_priority.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_push_promise.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_rst_stream.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_settings.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_window_update.hpp>
#include <hotplace/sdk/net/http/http2/http2_protocol.hpp>
#include <hotplace/sdk/net/http/http2/http2_session.hpp>
#include <hotplace/sdk/net/http/http_request.hpp>
#include <hotplace/sdk/net/http/http_resource.hpp>
#include <limits>

namespace hotplace {
namespace net {

namespace {
return_t get_http2_content_length(const http_header& header, bool& present, uint64& content_length) {
    present = false;
    content_length = 0;
    const auto values = header.get_all("Content-Length");
    if (values.empty()) {
        return errorcode_t::success;
    }

    for (const auto& raw_value : values) {
        size_t begin = 0;
        size_t end = raw_value.size();
        while (begin < end && (' ' == raw_value[begin] || '\t' == raw_value[begin])) {
            ++begin;
        }
        while (end > begin && (' ' == raw_value[end - 1] || '\t' == raw_value[end - 1])) {
            --end;
        }
        if (begin == end) {
            return errorcode_t::bad_data;
        }

        uint64 parsed = 0;
        for (size_t i = begin; i < end; ++i) {
            const unsigned char ch = static_cast<unsigned char>(raw_value[i]);
            if (false == ascii::isnumber(ch)) {
                return errorcode_t::bad_data;
            }
            const uint64 digit = static_cast<uint64>(ch - '0');
            if (parsed > (std::numeric_limits<uint64>::max() - digit) / 10) {
                return errorcode_t::bad_data;
            }
            parsed = parsed * 10 + digit;
        }

        if (present && parsed != content_length) {
            return errorcode_t::bad_data;
        }
        content_length = parsed;
        present = true;
    }
    return errorcode_t::success;
}
bool is_http2_field_name_valid(const std::string& name) {
    if (name.empty()) {
        return false;
    }

    size_t pos = (':' == name[0]) ? 1 : 0;
    if (pos == name.size()) {
        return false;
    }

    for (; pos < name.size(); ++pos) {
        const unsigned char ch = static_cast<unsigned char>(name[pos]);
        const bool alpha = (ch >= 'a' && ch <= 'z');
        const bool digit = ascii::isnumber(ch);
        const bool punctuation = ('!' == ch || '#' == ch || '$' == ch || '%' == ch || '&' == ch || 0x27 == ch || '*' == ch || '+' == ch || '-' == ch || '.' == ch ||
                                  '^' == ch || '_' == ch || 0x60 == ch || '|' == ch || '~' == ch);
        if (false == (alpha || digit || punctuation)) {
            return false;
        }
    }
    return true;
}
bool is_http2_field_value_valid(const std::string& value) {
    if (false == value.empty()) {
        if ((' ' == value.front()) || ('\t' == value.front()) || (' ' == value.back()) || ('\t' == value.back())) {
            return false;
        }
    }

    bool valid = true;
    for (size_t i = 0; i < value.size(); ++i) {
        const unsigned char ch = static_cast<unsigned char>(value[i]);
        const bool control = (ch < 0x20) && ('\t' != ch);
        if (control || (0x7f == ch)) {
            valid = false;
            break;
        }
    }
    return valid;
}
bool is_http2_connection_specific_field(const std::string& name) {
    return ("connection" == name) || ("proxy-connection" == name) || ("keep-alive" == name) || ("transfer-encoding" == name) || ("upgrade" == name);
}
bool is_http2_te_value_valid(const std::string& value) {
    size_t begin = 0;
    size_t end = value.size();
    while (begin < end && (' ' == value[begin] || '\t' == value[begin])) {
        ++begin;
    }
    while (end > begin && (' ' == value[end - 1] || '\t' == value[end - 1])) {
        --end;
    }
    const std::string token(value, begin, end - begin);
    return 0 == stricmp(token.c_str(), "trailers");
}
bool is_http2_uri_scheme_valid(const std::string& scheme) {
    if (scheme.empty()) {
        return false;
    }
    const unsigned char first = static_cast<unsigned char>(scheme.front());
    if (false == ascii::isalpha(first)) {
        return false;
    }
    for (size_t i = 1; i < scheme.size(); ++i) {
        const unsigned char ch = static_cast<unsigned char>(scheme[i]);
        if (false == (ascii::isalnum(ch) || '+' == ch || '-' == ch || '.' == ch)) {
            return false;
        }
    }
    return true;
}
bool is_http2_method_valid(const std::string& method) {
    if (method.empty()) {
        return false;
    }
    bool valid = true;
    for (const unsigned char ch : method) {
        const bool alphanumeric = ascii::isalnum(ch);
        const bool punctuation = ('!' == ch || '#' == ch || '$' == ch || '%' == ch || '&' == ch || 0x27 == ch || '*' == ch || '+' == ch || '-' == ch || '.' == ch ||
                                  '^' == ch || '_' == ch || 0x60 == ch || '|' == ch || '~' == ch);
        if (false == (alphanumeric || punctuation)) {
            valid = false;
            break;
        }
    }
    return valid;
}
bool is_http2_uri_unreserved(unsigned char ch) { return ascii::isalnum(ch) || '-' == ch || '.' == ch || '_' == ch || '~' == ch; }
bool is_http2_uri_sub_delimiter(unsigned char ch) {
    return ('!' == ch || 0x24 == ch || '&' == ch || 0x27 == ch || '(' == ch || ')' == ch || '*' == ch || '+' == ch || ',' == ch || ';' == ch || '=' == ch);
}
unsigned char http2_lower_ascii(unsigned char ch) { return (ch >= 'A' && ch <= 'Z') ? static_cast<unsigned char>(ch + ('a' - 'A')) : ch; }
int http2_hex_value(unsigned char ch) {
    if (false == ascii::isxdigit(ch)) {
        return -1;
    }
    if (ascii::isnumber(ch)) {
        return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
        return ch - 'a' + 10;
    }
    return ch - 'A' + 10;
}
bool is_http2_uri_pchar(unsigned char ch) { return is_http2_uri_unreserved(ch) || is_http2_uri_sub_delimiter(ch) || ':' == ch || '@' == ch; }
bool is_http2_request_path_valid(const std::string& path) {
    if (path.empty() || '/' != path.front()) {
        return false;
    }

    bool query = false;
    bool valid = true;
    for (size_t i = 0; i < path.size(); ++i) {
        const unsigned char ch = static_cast<unsigned char>(path[i]);
        if ('?' == ch && false == query) {
            query = true;
            continue;
        }
        if ('/' == ch || (query && '?' == ch)) {
            continue;
        }
        if ('%' == ch) {
            if ((i + 2) >= path.size() || (0 > http2_hex_value(static_cast<unsigned char>(path[i + 1]))) ||
                (0 > http2_hex_value(static_cast<unsigned char>(path[i + 2])))) {
                valid = false;
                break;
            }
            i += 2;
            continue;
        }
        if (false == is_http2_uri_pchar(ch)) {
            valid = false;
            break;
        }
    }
    return valid;
}
bool normalize_http2_authority(const std::string& authority, const std::string& scheme, bool host_field, std::string& normalized) {
    std::string normalized_scheme;
    for (const unsigned char ch : scheme) {
        normalized_scheme.push_back(static_cast<char>(http2_lower_ascii(ch)));
    }
    std::string authority_value = authority;
    const size_t userinfo_end = authority_value.find('@');
    if (std::string::npos != userinfo_end) {
        if (host_field || normalized_scheme.empty() || ("http" == normalized_scheme) || ("https" == normalized_scheme) ||
            (std::string::npos != authority_value.find('@', userinfo_end + 1))) {
            return false;
        }
        for (size_t i = 0; i < userinfo_end; ++i) {
            const unsigned char ch = static_cast<unsigned char>(authority_value[i]);
            if ('%' == ch) {
                if ((i + 2) >= userinfo_end || (0 > http2_hex_value(static_cast<unsigned char>(authority_value[i + 1]))) ||
                    (0 > http2_hex_value(static_cast<unsigned char>(authority_value[i + 2])))) {
                    return false;
                }
                i += 2;
            } else if (false == (is_http2_uri_unreserved(ch) || is_http2_uri_sub_delimiter(ch) || ':' == ch)) {
                return false;
            }
        }
        authority_value = authority_value.substr(userinfo_end + 1);
    }
    if (authority_value.empty()) {
        return false;
    }
    std::string host;
    size_t port_pos = authority_value.size();
    bool has_port = false;
    if ('[' == authority_value.front()) {
        const size_t close = authority_value.find(']');
        if ((std::string::npos == close) || (1 == close)) {
            return false;
        }
        const std::string literal(authority_value, 1, close - 1);
        if ((close + 1) < authority_value.size()) {
            if (':' != authority_value[close + 1]) {
                return false;
            }
            has_port = true;
            port_pos = close + 2;
        }
        unsigned char address[16] = {};
#if defined _WIN32 || defined _WIN64
        const int parsed = InetPtonA(AF_INET6, literal.c_str(), address);
#else
        const int parsed = inet_pton(AF_INET6, literal.c_str(), address);
#endif
        if (1 == parsed) {
            host.assign("ipv6:");
            host.append(reinterpret_cast<const char*>(address), sizeof(address));
        } else {
            const size_t dot = literal.find('.');
            if ((literal.size() < 4) || (('v' != literal[0]) && ('V' != literal[0])) || (std::string::npos == dot) || (1 == dot) || (dot + 1 == literal.size())) {
                return false;
            }
            for (size_t i = 1; i < dot; ++i) {
                if (0 > http2_hex_value(static_cast<unsigned char>(literal[i]))) {
                    return false;
                }
            }
            for (size_t i = dot + 1; i < literal.size(); ++i) {
                const unsigned char ch = static_cast<unsigned char>(literal[i]);
                if (false == (is_http2_uri_unreserved(ch) || is_http2_uri_sub_delimiter(ch) || ':' == ch)) {
                    return false;
                }
            }
            host = "ipfuture:";
            for (const unsigned char ch : literal) {
                host.push_back(static_cast<char>(http2_lower_ascii(ch)));
            }
        }
    } else {
        const size_t colon = authority_value.find(':');
        const std::string name = (std::string::npos == colon) ? authority_value : authority_value.substr(0, colon);
        if (std::string::npos != colon) {
            if (std::string::npos != authority_value.find(':', colon + 1)) {
                return false;
            }
            has_port = true;
            port_pos = colon + 1;
        }
        if (name.empty()) {
            return false;
        }
        host = "reg-name:";
        for (size_t i = 0; i < name.size(); ++i) {
            const unsigned char ch = static_cast<unsigned char>(name[i]);
            if ('%' == ch) {
                if ((i + 2) >= name.size()) {
                    return false;
                }
                const int high = http2_hex_value(static_cast<unsigned char>(name[i + 1]));
                const int low = http2_hex_value(static_cast<unsigned char>(name[i + 2]));
                if ((0 > high) || (0 > low)) {
                    return false;
                }
                const unsigned char decoded = static_cast<unsigned char>((high << 4) | low);
                if (is_http2_uri_unreserved(decoded)) {
                    host.push_back(static_cast<char>(http2_lower_ascii(decoded)));
                } else {
                    static const char hex[] = "0123456789ABCDEF";
                    host.push_back('%');
                    host.push_back(hex[(decoded >> 4) & 0x0f]);
                    host.push_back(hex[decoded & 0x0f]);
                }
                i += 2;
            } else if (is_http2_uri_unreserved(ch) || is_http2_uri_sub_delimiter(ch)) {
                host.push_back(static_cast<char>(http2_lower_ascii(ch)));
            } else {
                return false;
            }
        }
    }
    std::string port_text;
    if (has_port && (port_pos < authority_value.size())) {
        for (size_t i = port_pos; i < authority_value.size(); ++i) {
            const unsigned char ch = static_cast<unsigned char>(authority_value[i]);
            if (false == ascii::isnumber(ch)) {
                return false;
            }
        }
        port_text.assign(authority_value, port_pos, std::string::npos);
    }
    if (("http" == normalized_scheme) && ("80" == port_text)) {
        port_text.clear();
    } else if (("https" == normalized_scheme) && ("443" == port_text)) {
        port_text.clear();
    }
    normalized = host + "|" + port_text;
    return true;
}
bool is_http2_connect_authority_valid(const std::string& authority) {
    if (authority.empty()) {
        return false;
    }
    size_t port_pos = std::string::npos;
    if ('[' == authority.front()) {
        const size_t close = authority.find(']');
        if ((std::string::npos == close) || ((close + 1) >= authority.size()) || (':' != authority[close + 1])) {
            return false;
        }
        port_pos = close + 2;
    } else {
        const size_t colon = authority.find(':');
        if ((std::string::npos == colon) || (std::string::npos != authority.find(':', colon + 1))) {
            return false;
        }
        port_pos = colon + 1;
    }
    return port_pos < authority.size();
}
bool is_http2_authority_consistent(const http_header& header) {
    const auto authorities = header.get_all(":authority");
    const auto hosts = header.get_all("host");
    const auto schemes = header.get_all(":scheme");
    if ((authorities.size() > 1) || (hosts.size() > 1)) {
        return false;
    }
    const std::string scheme = schemes.empty() ? std::string() : schemes.front();
    std::string normalized_authority;
    if (false == authorities.empty()) {
        if (false == normalize_http2_authority(authorities.front(), scheme, false, normalized_authority)) {
            return false;
        }
    }
    if (false == hosts.empty()) {
        std::string normalized_host;
        if (false == normalize_http2_authority(hosts.front(), scheme, true, normalized_host)) {
            return false;
        }
        if (false == authorities.empty() && normalized_authority != normalized_host) {
            return false;
        }
    }
    return true;
}
bool is_http2_request_field_section_valid(const http_header& header) {
    const auto methods = header.get_all(":method");
    const auto schemes = header.get_all(":scheme");
    const auto paths = header.get_all(":path");
    const auto authorities = header.get_all(":authority");
    if (1 != methods.size() || false == is_http2_method_valid(methods.front())) {
        return false;
    }

    if ("CONNECT" == methods.front()) {
        return (1 == authorities.size()) && schemes.empty() && paths.empty() && is_http2_connect_authority_valid(authorities.front()) &&
               is_http2_authority_consistent(header);
    }
    if ((1 != schemes.size()) || (false == is_http2_uri_scheme_valid(schemes.front())) || (1 != paths.size()) || paths.front().empty()) {
        return false;
    }
    if ("*" == paths.front()) {
        return ("OPTIONS" == methods.front()) && authorities.empty() && is_http2_authority_consistent(header);
    }
    if (false == is_http2_request_path_valid(paths.front())) {
        return false;
    }
    std::string normalized_scheme;
    for (const unsigned char ch : schemes.front()) {
        normalized_scheme.push_back(static_cast<char>(http2_lower_ascii(ch)));
    }
    if ((("http" == normalized_scheme) || ("https" == normalized_scheme)) && authorities.empty() && header.get_all("host").empty()) {
        return false;
    }
    return is_http2_authority_consistent(header);
}
bool add_http2_header(http_request* request, bool trailer, const std::string& name, const std::string& value, bool& invalid_header) {
    if (nullptr == request) {
        invalid_header = true;
        return false;
    }
    // RFC 9113 §8.2.1: HTTP/2 field names are lowercase field-name tokens.
    if (false == is_http2_field_name_valid(name)) {
        invalid_header = true;
        return false;
    }
    // RFC 9113 §8.2.1: reject NUL, CR, LF, and leading or trailing SP / HTAB.
    if (false == is_http2_field_value_valid(value)) {
        invalid_header = true;
        return false;
    }
    // RFC 9113 §8.2.2: connection-specific fields are not permitted in HTTP/2.
    if (is_http2_connection_specific_field(name)) {
        invalid_header = true;
        return false;
    }
    // RFC 9113 §8.2.2: TE is permitted only with the "trailers" value.
    if ("te" == name && (trailer || false == is_http2_te_value_valid(value))) {
        invalid_header = true;
        return false;
    }
    if (trailer && false == name.empty() && ':' == name[0]) {
        invalid_header = true;
        return false;
    }

    http_header& header = trailer ? request->get_trailer_header() : request->get_http_header();
    if (false == name.empty() && ':' == name[0]) {
        const bool known_pseudo = (":method" == name) || (":scheme" == name) || (":path" == name) || (":authority" == name);
        if (false == known_pseudo || false == header.get_all(name).empty()) {
            invalid_header = true;
            return false;
        }
        bool regular_field_seen = false;
        header.get_headers([&regular_field_seen](const std::string& field_name, const std::string&) -> void {
            if (field_name.empty() || ':' != field_name[0]) {
                regular_field_seen = true;
            }
        });
        if (regular_field_seen) {
            invalid_header = true;
            return false;
        }
    }
    const auto multiplicity = http_resource::get_instance()->get_header_multiplicity(name);
    if (http_header_multiplicity_t::singleton == multiplicity) {
        if (false == header.get_all(name).empty()) {
            invalid_header = true;
            return false;
        }
        header.add(name, value);
    } else {
        header.append(name, value);
    }

    if (false == trailer && ":path" == name) {
        request->get_http_uri().open(value);
    }
    return true;
}
}  // namespace

http2_protocol::http2_protocol() : network_protocol() {}

http2_protocol::~http2_protocol() {}

return_t http2_protocol::is_kind_of(void* stream, size_t stream_size) const {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == stream) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        // RFC 7540 3.5. HTTP/2 Connection Preface
        // 0x505249202a20485454502f322e300d0a0d0a534d0d0a0d0a
        constexpr char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        // const uint16 sizeof_preface = 24;
        const uint16 sampling_size = 5;

        // check frame header
        if (stream_size >= sampling_size) {
            if (0 == strncmp(preface, (char*)stream, sampling_size)) {
                // if preface exists ...
                __leave2;
            } else {
                // check frame
                http2_frame_header_t* frame = (http2_frame_header_t*)(stream);
                if (stream_size >= sampling_size) {
                    byte_t type = frame->type;
                    byte_t flags = frame->flags;

                    byte_t mask_flags = ~(h2_flag_end_stream | h2_flag_end_headers | h2_flag_padded | h2_flag_priority);
                    if (flags & mask_flags) {
                        ret = errorcode_t::mismatch;
                    } else {
                        if ((h2_frame_data <= type) || (type <= h2_frame_continuation)) {
                            __leave2;
                        } else {
                            ret = errorcode_t::mismatch;
                        }
                    }
                } else {
                    ret = errorcode_t::more_data;
                }
            }
        } else {
            ret = errorcode_t::more_data;
        }
    }
    __finally2 {}
    return ret;
}

return_t http2_protocol::read_stream(basic_stream* stream, size_t* consumed_size, protocol_state_t* state, int* priority) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == stream || nullptr == consumed_size || nullptr == state) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        *consumed_size = 0;
        *state = protocol_state_t::data;
        if (priority) {
            *priority = 0;
        }

        byte_t* stream_data = stream->data();
        auto stream_size = stream->size();

        // RFC 7540 3.5. HTTP/2 Connection Preface
        // 0x505249202a20485454502f322e300d0a0d0a534d0d0a0d0a
        constexpr char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        const uint16 sizeof_preface = 24;
        const uint16 sampling_size = 5;

        if (stream_size < sampling_size) {
            *state = protocol_state_t::data;
            __leave2;
        }

        uint32 pos = 0;

        if (0 == strncmp(preface, (char*)stream_data, sampling_size)) {
            const size_t preface_bytes = (stream_size < sizeof_preface) ? stream_size : sizeof_preface;
            if (0 != strncmp(preface, (char*)stream_data, preface_bytes)) {
                // Once the fixed client-preface prefix is recognized, every received
                // octet must continue to match it. A mismatch is a connection error.
                *state = protocol_state_t::crash;
                ret = errorcode_t::bad_data;
                __leave2;
            }
            if (stream_size < sizeof_preface) {
                *state = protocol_state_t::data;
                __leave2;
            }

            if (0 != strncmp(preface, (char*)stream_data, sizeof_preface)) {
                *state = protocol_state_t::crash;
                ret = errorcode_t::bad_data;
                __leave2;
            }

            // The client connection preface MUST be followed by a SETTINGS frame.
            const size_t frame_type_offset = sizeof_preface + RTL_FIELD_SIZE(http2_frame_header_t, len);
            if (stream_size > frame_type_offset) {
                if (h2_frame_t::h2_frame_settings == stream_data[frame_type_offset]) {
                    pos = sizeof_preface;
                } else {
                    *state = protocol_state_t::crash;
                    ret = errorcode_t::bad_data;
                    __leave2;
                }
            } else {
                *state = protocol_state_t::data;
                __leave2;
            }
        }

        if (stream_size >= RTL_FIELD_SIZE(http2_frame_header_t, len) + pos) {
            // http2_frame_header_t* frame = (http2_frame_header_t*)(stream_data + pos);
            auto max_frame_size = get_constraints(protocol_constraints_t::protocol_packet_size);
            const uint32 frame_header_size = sizeof(http2_frame_header_t);
            uint32 len = 0;  // the length of the frame payload
            b24_i32(stream_data + pos, RTL_FIELD_SIZE(http2_frame_header_t, len), len);

            if (max_frame_size && (len > max_frame_size)) {
                *state = protocol_state_t::large;
                __leave2;
            }

            if (stream_size < frame_header_size + pos) {
                *state = protocol_state_t::data;
            } else if (stream_size < frame_header_size + len + pos) {
                *state = protocol_state_t::header;
            } else {
                *consumed_size = frame_header_size + len + pos;
                *state = protocol_state_t::complete;
            }
        }
    }
    __finally2 {}
    return ret;
}

const char* http2_protocol::protocol_id() const { return "h2"; }

network_protocol_extstate* http2_protocol::create_extstate() const { return new http2_session; }

return_t http2_protocol::consume(http2_session* session, const byte_t* buf, size_t bufsize, http_request** request, binary_t& bin_resp) const {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == session || nullptr == buf || nullptr == request) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        critical_section_guard guard(session->_lock);
        *request = nullptr;
        if (bufsize < sizeof(http2_frame_header_t)) {
            ret = errorcode_t::bad_data;
            __leave2;
        }

        constexpr char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        const uint16 sizeof_preface = 24;
        size_t pos_frame = 0;
        if (bufsize > sizeof_preface) {
            if (0 == strncmp((char*)buf, preface, sizeof_preface)) {
                pos_frame = sizeof_preface;
            }
        }

        // The initial length check covers the input buffer, not the frame offset
        // after a client connection preface. Validate the remaining header before
        // reading any fields from the frame header.
        if ((pos_frame > bufsize) || (sizeof(http2_frame_header_t) > (bufsize - pos_frame))) {
            ret = errorcode_t::bad_data;
            __leave2;
        }

        http2_frame_header_t* hdr = (http2_frame_header_t*)(buf + pos_frame);
        auto type = hdr->type;
        const uint8 frame_flags = hdr->flags;
        uint32 stream_id = ntoh32(hdr->stream_id) & 0x7fffffff;
        if ((h2_frame_t::h2_frame_data == type) && (0 == stream_id)) {
            http2_frame_goaway goaway;
            goaway.set_errorcode(h2_protocol_error);
            goaway.write(bin_resp);
            __leave2;
        }
        http_request* req = nullptr;
        const bool request_frame = (h2_frame_t::h2_frame_data == type) || (h2_frame_t::h2_frame_headers == type) || (h2_frame_t::h2_frame_continuation == type) ||
                                   (h2_frame_t::h2_frame_push_promise == type);
        bool reset = false;
        bool invalid_header = false;

        auto lambda_postread = [session, &bin_resp, &stream_id, &type, &req, &reset, &invalid_header](http2_frame* frame) -> return_t {
            if (h2_frame_t::h2_frame_data == type) {
                http2_frame_data* frame_data = (http2_frame_data*)frame;
                req->add_content(frame_data->get_data());
                session->_data_octets[stream_id] += frame_data->get_data().size();

                const auto content_types = req->get_http_header().get_all("Content-Type");
                if ((1 == content_types.size()) && (std::string::npos != content_types.front().find("application/x-www-form-urlencoded"))) {
                    const auto& content = req->get_content();
                    req->get_http_uri().set_query(content);
                }
            } else if (h2_frame_t::h2_frame_headers == type) {
                http2_frame_headers* frame_headers = (http2_frame_headers*)frame;
                auto lambda = [session, &req, &stream_id, &invalid_header](const std::string& name, const std::string& value) -> void {
                    auto trailer = session->_header_block_trailer.find(stream_id);
                    const bool is_trailer = (session->_header_block_trailer.end() != trailer && trailer->second);
                    add_http2_header(req, is_trailer, name, value, invalid_header);
                };
                return frame_headers->read_compressed_header(frame_headers->get_fragment(), lambda, &session->_header_block_field_seen[stream_id]);
            } else if (h2_frame_t::h2_frame_priority == type) {
            } else if (h2_frame_t::h2_frame_rst_stream == type) {
                reset = true;
            } else if (h2_frame_t::h2_frame_settings == type) {
                http2_frame_settings* frame_settings = (http2_frame_settings*)frame;

                // RFC 7541 6.5.2.  Defined SETTINGS Parameters
                // RFC 9113 6.5.2.  Defined Settings
                //                  SETTINGS_HEADER_TABLE_SIZE (0x01)
                //
                //  - http/2 frame type 4 SETTINGS
                //  > length 0x18(24) type 4 flags 00 stream identifier 00000000
                //  > flags [ ]
                //  > identifier 1 value 65536 (0x00010000)
                //  > identifier 2 value 0 (0x00000000)
                //  > identifier 4 value 6291456 (0x00600000)
                //  > identifier 6 value 262144 (0x00040000)

                uint32 table_size = 0;
                if (errorcode_t::success == frame_settings->find(h2_settings_header_table_size, table_size)) {
                    session->_hpack_encoder_dyntable.set_capacity(table_size);
                }
                uint32 push = 0;
                if (errorcode_t::success == frame_settings->find(h2_settings_enable_push, push)) {
                    session->_enable_push = (push ? true : false);
                }

                uint32 errorcode = 0;
                if (push > 1) {
                    errorcode = h2_protocol_error;
                }

                uint32 initial_window_size = 0;
                bool initial_window_changed = false;
                if ((0 == errorcode) && (errorcode_t::success == frame_settings->find(h2_settings_initial_window_size, initial_window_size))) {
                    if (initial_window_size > 0x7fffffff) {
                        errorcode = h2_flow_control_error;
                    } else {
                        const std::int64_t delta = static_cast<std::int64_t>(initial_window_size) - static_cast<std::int64_t>(session->_peer_initial_window_size);
                        for (const auto& entry : session->_send_stream_windows) {
                            if ((entry.second + delta) > 0x7fffffff) {
                                errorcode = h2_flow_control_error;
                                break;
                            }
                        }
                        if (0 == errorcode) {
                            for (auto& entry : session->_send_stream_windows) {
                                entry.second += delta;
                            }
                            session->_peer_initial_window_size = initial_window_size;
                            initial_window_changed = true;
                        }
                    }
                }

                if (errorcode) {
                    http2_frame_goaway goaway;
                    goaway.set_errorcode(errorcode);
                    goaway.write(bin_resp);
                } else {
                    http2_frame_settings resp_settings;

                    if (false == (frame->get_flags() & h2_flag_ack)) {
                        // The server's SETTINGS_ENABLE_PUSH value must never be 1.
                        // The peer's push preference is retained separately in session->_enable_push.
                        resp_settings.add(h2_settings_enable_push, 0).add(h2_settings_max_concurrent_streams, 100).add(h2_settings_initial_window_size, 0xa00000);
                        resp_settings.write(bin_resp);

                        // A non-ACK SETTINGS frame must be acknowledged.
                        http2_frame_settings ack_settings;
                        ack_settings.set_flags(h2_flag_ack);
                        ack_settings.write(bin_resp);
                        if (initial_window_changed) {
                            return_t flush_ret = session->flush_pending_responses(0, bin_resp);
                            if (errorcode_t::success != flush_ret) {
                                return flush_ret;
                            }
                        }
                    }
                }
            } else if (h2_frame_t::h2_frame_push_promise == type) {
                http2_frame_push_promise* frame_push_promise = (http2_frame_push_promise*)frame;
                auto lambda = [&req, &invalid_header](const std::string& name, const std::string& value) -> void {
                    add_http2_header(req, false, name, value, invalid_header);
                };
                return frame_push_promise->read_compressed_header(frame_push_promise->get_fragment(), lambda, &session->_header_block_field_seen[stream_id]);
            } else if (h2_frame_t::h2_frame_ping == type) {
                frame->set_flags(h2_flag_ack);
                frame->write(bin_resp);
            } else if (h2_frame_t::h2_frame_goaway == type) {
            } else if (h2_frame_t::h2_frame_window_update == type) {
                http2_frame_window_update* window_update = (http2_frame_window_update*)frame;
                const uint32 increment = window_update->get_increment();
                if (0 == increment) {
                    if (0 == stream_id) {
                        http2_frame_goaway goaway;
                        goaway.set_errorcode(h2_protocol_error);
                        goaway.write(bin_resp);
                    } else {
                        http2_frame_rst_stream rst_stream;
                        rst_stream.set_stream_id(stream_id);
                        rst_stream.set_errorcode(h2_protocol_error);
                        rst_stream.write(bin_resp);
                        if (0 != stream_id) {
                            session->_closed_streams.emplace(stream_id);
                        }
                        session->_end_stream.erase(stream_id);
                        session->_headers.erase(stream_id);
                        session->_header_block_trailer.erase(stream_id);
                        session->_initial_headers_complete.erase(stream_id);
                        session->_data_octets.erase(stream_id);
                        session->_invalid_headers.erase(stream_id);
                        session->_header_block_field_seen.erase(stream_id);
                        session->_receive_stream_windows.erase(stream_id);
                        session->_send_stream_windows.erase(stream_id);
                        session->_pending_responses.erase(stream_id);
                    }
                } else if (0 == stream_id) {
                    if ((session->_send_connection_window + static_cast<std::int64_t>(increment)) > 0x7fffffff) {
                        http2_frame_goaway goaway;
                        goaway.set_errorcode(h2_flow_control_error);
                        goaway.write(bin_resp);
                    } else {
                        session->_send_connection_window += static_cast<std::int64_t>(increment);
                        return_t flush_ret = session->flush_pending_responses(0, bin_resp);
                        if (errorcode_t::success != flush_ret) {
                            return flush_ret;
                        }
                    }
                } else {
                    auto send_window = session->_send_stream_windows.find(stream_id);
                    if (session->_send_stream_windows.end() != send_window) {
                        if ((send_window->second + static_cast<std::int64_t>(increment)) > 0x7fffffff) {
                            http2_frame_rst_stream rst_stream;
                            rst_stream.set_stream_id(stream_id);
                            rst_stream.set_errorcode(h2_flow_control_error);
                            rst_stream.write(bin_resp);
                            if (0 != stream_id) {
                                session->_closed_streams.emplace(stream_id);
                            }
                            session->_end_stream.erase(stream_id);
                            session->_headers.erase(stream_id);
                            session->_header_block_trailer.erase(stream_id);
                            session->_initial_headers_complete.erase(stream_id);
                            session->_data_octets.erase(stream_id);
                            session->_invalid_headers.erase(stream_id);
                            session->_header_block_field_seen.erase(stream_id);
                            session->_receive_stream_windows.erase(stream_id);
                            session->_send_stream_windows.erase(send_window);
                            session->_pending_responses.erase(stream_id);
                        } else {
                            send_window->second += static_cast<std::int64_t>(increment);
                            return_t flush_ret = session->flush_pending_responses(stream_id, bin_resp);
                            if (errorcode_t::success != flush_ret) {
                                return flush_ret;
                            }
                        }
                    }
                }
            } else if (h2_frame_t::h2_frame_continuation == type) {
                http2_frame_continuation* frame_continuation = (http2_frame_continuation*)frame;
                auto lambda = [session, &req, &stream_id, &invalid_header](const std::string& name, const std::string& value) -> void {
                    auto trailer = session->_header_block_trailer.find(stream_id);
                    const bool is_trailer = (session->_header_block_trailer.end() != trailer && trailer->second);
                    add_http2_header(req, is_trailer, name, value, invalid_header);
                };
                return frame_continuation->read_compressed_header(frame_continuation->get_fragment(), lambda, &session->_header_block_field_seen[stream_id]);
            }
            return errorcode_t::success;
        };

        http2_frame_builder builder;
        auto frame = builder.set(type).set(&session->_hpack_dyntable).build();
        if (nullptr == frame) {
            ret = errorcode_t::bad_data;
            __leave2;
        }

        ret = frame->read(buf, bufsize, pos_frame);
        if (errorcode_t::success != ret) {
            if ((h2_frame_t::h2_frame_window_update == type) || (h2_frame_t::h2_frame_settings == type)) {
                // Invalid fixed-size SETTINGS / WINDOW_UPDATE payloads are connection-level FRAME_SIZE_ERROR.
                http2_frame_goaway goaway;
                goaway.set_errorcode(h2_frame_size_error);
                goaway.write(bin_resp);
                frame->release();
                ret = errorcode_t::success;
                __leave2;
            }
            frame->release();
            __leave2;
        }

        auto closed_stream = session->_closed_streams.find(stream_id);
        if ((session->_closed_streams.end() != closed_stream) && (h2_frame_t::h2_frame_priority != type)) {
            // Keep connection-scoped compression and flow-control state synchronized,
            // but never recreate request assembly for a reset stream.
            if (h2_frame_t::h2_frame_data == type) {
                const uint32 data_flow_size = static_cast<uint32>(frame->get_payload_size());
                if (static_cast<std::int64_t>(data_flow_size) > session->_receive_connection_window) {
                    http2_frame_goaway goaway;
                    goaway.set_errorcode(h2_flow_control_error);
                    goaway.write(bin_resp);
                } else if (data_flow_size) {
                    session->_receive_connection_window -= static_cast<std::int64_t>(data_flow_size);
                    session->_receive_connection_window += static_cast<std::int64_t>(data_flow_size);

                    http2_frame_window_update connection_update;
                    connection_update.set_stream_id(0);
                    connection_update.set_increment(data_flow_size);
                    ret = connection_update.write(bin_resp);
                }
            } else {
                auto discard_header = [](const std::string&, const std::string&) -> void {};
                if (h2_frame_t::h2_frame_headers == type) {
                    auto headers = static_cast<http2_frame_headers*>(frame);
                    ret = headers->read_compressed_header(headers->get_fragment(), discard_header);
                } else if (h2_frame_t::h2_frame_continuation == type) {
                    auto continuation = static_cast<http2_frame_continuation*>(frame);
                    ret = continuation->read_compressed_header(continuation->get_fragment(), discard_header);
                } else if (h2_frame_t::h2_frame_push_promise == type) {
                    auto push_promise = static_cast<http2_frame_push_promise*>(frame);
                    ret = push_promise->read_compressed_header(push_promise->get_fragment(), discard_header);
                }
            }
            frame->release();
            __leave2;
        }

        if (h2_frame_t::h2_frame_settings == type && 0 != stream_id) {
            // RFC 9113 6.5: SETTINGS is connection-scoped and MUST use stream 0.
            http2_frame_goaway goaway;
            goaway.set_errorcode(h2_protocol_error);
            goaway.write(bin_resp);
            frame->release();
            __leave2;
        }

        // Commit stream/request assembly only after the complete frame body has decoded.
        if (((h2_frame_t::h2_frame_data == type) || (h2_frame_t::h2_frame_headers == type)) && (frame_flags & h2_flag_end_stream)) {
            session->_end_stream[stream_id] = true;
        }
        auto iter = session->_headers.find(stream_id);
        if (session->_headers.end() != iter) {
            req = &iter->second;
        } else if (request_frame) {
            req = &session->_headers[stream_id];
            req->set_hpack_dyntable(&session->_hpack_encoder_dyntable).set_stream_id(stream_id).set_version(2);
        }

        auto invalid = session->_invalid_headers.find(stream_id);
        if (session->_invalid_headers.end() != invalid) {
            invalid_header = invalid->second;
        }
        if (h2_frame_t::h2_frame_headers == type) {
            auto initial = session->_initial_headers_complete.find(stream_id);
            const bool is_trailer = (session->_initial_headers_complete.end() != initial && initial->second);
            session->_header_block_trailer[stream_id] = is_trailer;
            session->_header_block_field_seen[stream_id] = false;
            // RFC 9113 §8.1: a trailing HEADERS field block terminates the stream.
            if (is_trailer && false == (frame_flags & h2_flag_end_stream)) {
                invalid_header = true;
            }
        } else if (h2_frame_t::h2_frame_push_promise == type) {
            session->_header_block_field_seen[stream_id] = false;
        }

        if (request_frame && (0 != stream_id)) {
            session->_send_stream_windows.emplace(stream_id, static_cast<std::int64_t>(session->_peer_initial_window_size));
            session->_receive_stream_windows.emplace(stream_id, static_cast<std::int64_t>(session->_local_initial_window_size));
        }

        uint32 data_flow_size = 0;
        if (h2_frame_t::h2_frame_data == type) {
            data_flow_size = static_cast<uint32>(frame->get_payload_size());
            if (static_cast<std::int64_t>(data_flow_size) > session->_receive_connection_window) {
                http2_frame_goaway goaway;
                goaway.set_errorcode(h2_flow_control_error);
                goaway.write(bin_resp);
                frame->release();
                __leave2;
            }

            session->_receive_connection_window -= static_cast<std::int64_t>(data_flow_size);
            auto stream_window = session->_receive_stream_windows.find(stream_id);
            if (session->_receive_stream_windows.end() == stream_window) {
                stream_window = session->_receive_stream_windows.emplace(stream_id, static_cast<std::int64_t>(session->_local_initial_window_size)).first;
            }
            if (static_cast<std::int64_t>(data_flow_size) > stream_window->second) {
                if (data_flow_size) {
                    session->_receive_connection_window += static_cast<std::int64_t>(data_flow_size);
                    http2_frame_window_update connection_update;
                    connection_update.set_stream_id(0);
                    connection_update.set_increment(data_flow_size);
                    connection_update.write(bin_resp);
                }

                http2_frame_rst_stream rst_stream;
                rst_stream.set_stream_id(stream_id);
                rst_stream.set_errorcode(h2_flow_control_error);
                rst_stream.write(bin_resp);
                if (0 != stream_id) {
                    session->_closed_streams.emplace(stream_id);
                }
                frame->release();
                session->_end_stream.erase(stream_id);
                session->_headers.erase(stream_id);
                session->_header_block_trailer.erase(stream_id);
                session->_initial_headers_complete.erase(stream_id);
                session->_data_octets.erase(stream_id);
                session->_invalid_headers.erase(stream_id);
                session->_header_block_field_seen.erase(stream_id);
                session->_receive_stream_windows.erase(stream_id);
                session->_send_stream_windows.erase(stream_id);
                session->_pending_responses.erase(stream_id);
                __leave2;
            }
            stream_window->second -= static_cast<std::int64_t>(data_flow_size);
        }

        ret = lambda_postread(frame);
        if (errorcode_t::success != ret) {
            frame->release();
            session->_end_stream.erase(stream_id);
            session->_headers.erase(stream_id);
            session->_header_block_trailer.erase(stream_id);
            session->_initial_headers_complete.erase(stream_id);
            session->_data_octets.erase(stream_id);
            session->_invalid_headers.erase(stream_id);
            session->_header_block_field_seen.erase(stream_id);
            session->_receive_stream_windows.erase(stream_id);
            __leave2;
        }
#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_consume, [&](basic_stream& dbs) -> void { frame->dump(&dbs); });
        }
#endif
        frame->release();

        if ((h2_frame_t::h2_frame_data == type) && data_flow_size) {
            session->_receive_connection_window += static_cast<std::int64_t>(data_flow_size);
            session->_receive_stream_windows[stream_id] += static_cast<std::int64_t>(data_flow_size);

            http2_frame_window_update connection_update;
            connection_update.set_stream_id(0);
            connection_update.set_increment(data_flow_size);
            ret = connection_update.write(bin_resp);
            if (errorcode_t::success != ret) {
                __leave2;
            }

            if (false == (frame_flags & h2_flag_end_stream)) {
                http2_frame_window_update stream_update;
                stream_update.set_stream_id(stream_id);
                stream_update.set_increment(data_flow_size);
                ret = stream_update.write(bin_resp);
                if (errorcode_t::success != ret) {
                    __leave2;
                }
            }
        }

        if (false == request_frame && (h2_frame_t::h2_frame_rst_stream != type)) {
            __leave2;
        }

        if (invalid_header) {
            session->_invalid_headers[stream_id] = true;
        }

        bool header_block_is_trailer = false;
        if ((h2_frame_t::h2_frame_headers == type || h2_frame_t::h2_frame_continuation == type) && (frame_flags & h2_flag_end_headers)) {
            auto trailer = session->_header_block_trailer.find(stream_id);
            header_block_is_trailer = (session->_header_block_trailer.end() != trailer && trailer->second);
            if (false == header_block_is_trailer) {
                session->_initial_headers_complete[stream_id] = true;
            }
            session->_header_block_trailer.erase(stream_id);
        }
        if ((h2_frame_t::h2_frame_headers == type || h2_frame_t::h2_frame_continuation == type || h2_frame_t::h2_frame_push_promise == type) &&
            (frame_flags & h2_flag_end_headers)) {
            session->_header_block_field_seen.erase(stream_id);
        }

        bool has_content_length = false;
        uint64 content_length = 0;
        const bool header_block_complete =
            ((h2_frame_t::h2_frame_headers == type || h2_frame_t::h2_frame_continuation == type || h2_frame_t::h2_frame_push_promise == type) &&
             (frame_flags & h2_flag_end_headers));
        bool invalid_message = invalid_header && header_block_complete;
        if (header_block_complete && (h2_frame_t::h2_frame_headers == type || h2_frame_t::h2_frame_continuation == type) && false == header_block_is_trailer &&
            false == is_http2_request_field_section_valid(req->get_http_header())) {
            invalid_message = true;
        }
        auto initial_headers = session->_initial_headers_complete.find(stream_id);
        const bool initial_headers_complete = (session->_initial_headers_complete.end() != initial_headers && initial_headers->second);
        if (initial_headers_complete) {
            if (errorcode_t::success != get_http2_content_length(req->get_http_header(), has_content_length, content_length)) {
                invalid_message = true;
            }
        }
        auto data_octets = session->_data_octets.find(stream_id);
        const uint64 received_octets = (session->_data_octets.end() != data_octets) ? data_octets->second : 0;
        if (false == invalid_message && has_content_length && received_octets > content_length) {
            invalid_message = true;
        }
        auto active_header_block = session->_header_block_trailer.find(stream_id);
        auto stream_end = session->_end_stream.find(stream_id);
        const bool end_stream = (session->_end_stream.end() != stream_end && stream_end->second);
        const bool completion = end_stream && (session->_header_block_trailer.end() == active_header_block) && initial_headers_complete;
        if (false == invalid_message && completion && has_content_length && received_octets != content_length) {
            invalid_message = true;
        }

        if (invalid_message) {
            http2_frame_rst_stream rst_stream;
            rst_stream.set_stream_id(stream_id);
            rst_stream.set_errorcode(h2_protocol_error);
            rst_stream.write(bin_resp);
            if (0 != stream_id) {
                session->_closed_streams.emplace(stream_id);
            }
            session->_end_stream.erase(stream_id);
            session->_headers.erase(stream_id);
            session->_header_block_trailer.erase(stream_id);
            session->_initial_headers_complete.erase(stream_id);
            session->_data_octets.erase(stream_id);
            session->_invalid_headers.erase(stream_id);
            session->_header_block_field_seen.erase(stream_id);
            session->_receive_stream_windows.erase(stream_id);
            session->_send_stream_windows.erase(stream_id);
            session->_pending_responses.erase(stream_id);
            __leave2;
        }

        if (completion) {
            *request = new http_request(*req);
        }
        if (completion || reset) {
            if (reset && (0 != stream_id)) {
                session->_closed_streams.emplace(stream_id);
            }
            session->_end_stream.erase(stream_id);
            session->_headers.erase(stream_id);
            session->_header_block_trailer.erase(stream_id);
            session->_initial_headers_complete.erase(stream_id);
            session->_data_octets.erase(stream_id);
            session->_invalid_headers.erase(stream_id);
            session->_header_block_field_seen.erase(stream_id);
            session->_receive_stream_windows.erase(stream_id);
            if (reset) {
                session->_send_stream_windows.erase(stream_id);
                session->_pending_responses.erase(stream_id);
            }
        }
    }
    __finally2 {}
    return ret;
}

}  // namespace net
}  // namespace hotplace
