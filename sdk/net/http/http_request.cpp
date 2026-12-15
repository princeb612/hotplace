/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http_request.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *  RFC 2068 Hypertext Transfer Protocol -- HTTP/1.1
 *  RFC 2616 Hypertext Transfer Protocol -- HTTP/1.1
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/io/string/string.hpp>
#include <hotplace/sdk/net/http/hpack/hpack_dynamic_table.hpp>
#include <hotplace/sdk/net/http/http1/http_protocol.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame.hpp>
#include <hotplace/sdk/net/http/http_request.hpp>
#include <hotplace/sdk/net/http/http_resource.hpp>
#include <hotplace/sdk/net/http/http_server.hpp>

namespace hotplace {
namespace net {

http_request::http_request() : _initial_headers_received(false), _router(nullptr), _hpsess(nullptr), _version(1), _stream_id(0) { _shared.make_share(this); }

http_request::http_request(const http_request& object) {
    _shared.make_share(this);
    _router = object._router;
    _hpsess = object._hpsess;
    _version = object._version;
    _stream_id = object._stream_id;
    _method = object._method;
    _content = object._content;
    _header = object._header;
    _trailer = object._trailer;
    _uri = object._uri;
    _initial_headers_received = object._initial_headers_received;

    get_http_header().set_version(_version);
}

http_request::~http_request() { close(); }

return_t http_request::open(const char* request, size_t size_request, uint32 flags) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == request) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        close();

        std::string uri;

        if (1 == get_version()) {
            ret = open_h1(request, size_request, flags);
        } else if (2 == get_version()) {
            open_h2(request, size_request, flags);
        }
    }
    __finally2 {}

    return ret;
}

return_t http_request::open_h1(const char* request, size_t size_request, uint32 flags) {
    return_t ret = errorcode_t::success;
    return_t ret_getline = errorcode_t::success;

    __try2 {
        std::string uri;
        size_t pos = 0;

        /*
         * 1. request format
         *  GET /resource?a=1&b=2\r\n
         *  Content-Type: application/json\r\n
         *  \r\n
         *
         * 2. loop
         * while getline and tokenize(space or colon) do insert into map
         * line 1 -> GET /resource?a=1&b=2
         *           first token GET -> method
         *           next token /resource?a=1&b=2 -> uri
         * line 2 -> Content-Type: application/json
         *           insert(make_pair("Content-Type", "application/json"))
         * line 3 -> break loop if no space nor colon
         */

        size_t line = 1;
        size_t epos = 0;
        size_t transfer_encoding_fields = 0;
        std::string transfer_encoding;
        std::string token;
        std::string pending_header_name;
        std::string pending_header_value;
        auto flush_header = [&]() {
            if (false == pending_header_name.empty()) {
                if (0 == stricmp(pending_header_name.c_str(), "Transfer-Encoding")) {
                    if (transfer_encoding_fields) {
                        transfer_encoding += ", ";
                    }
                    transfer_encoding += pending_header_value;
                    ++transfer_encoding_fields;
                }
                _header.append(pending_header_name, pending_header_value);
                pending_header_name.clear();
                pending_header_value.clear();
            }
        };

        while (true) {
            ret_getline = getline(request, size_request, pos, &epos);
            if (errorcode_t::success != ret_getline) {
                break;
            }

            std::string str(request + pos, epos - pos);
            if ((epos < size_request) && ('\n' == request[epos]) && (false == str.empty()) && ('\r' == str.back())) {
                str.pop_back();
            }
            if (std::string::npos != str.find_first_of("\r\n")) {
                ret = errorcode_t::bad_data;
                break;
            }
            if (str.empty()) {
                pos = epos + 1;
                break;
            }

            if ((line > 1) && ((' ' == str[0]) || ('\t' == str[0]))) {
                if (pending_header_name.empty()) {
                    ret = errorcode_t::bad_data;
                    break;
                }

                size_t fold_pos = 0;
                while ((fold_pos < str.size()) && ((' ' == str[fold_pos]) || ('\t' == str[fold_pos]))) {
                    ++fold_pos;
                }
                // Collapse trailing OWS and continuation leading RWS to one SP when the pending value is non-empty.
                while ((false == pending_header_value.empty()) && ((' ' == pending_header_value.back()) || ('\t' == pending_header_value.back()))) {
                    pending_header_value.pop_back();
                }
                if (false == pending_header_value.empty()) {
                    pending_header_value += ' ';
                }
                pending_header_value.append(str, fold_pos, std::string::npos);
            } else if (1 == line) {
                size_t tpos = 0;
                token = tokenize(str, " ", tpos);
                token = rtrim(token);
                if (false == token.empty()) {
                    while ((tpos < str.size()) && isspace(str[tpos])) {
                        tpos++;
                    }
                    _method = token;

                    size_t zpos = tpos;
                    uri = tokenize(str, " ", zpos);
                    _uri.open(uri);
                }
            } else {
                const size_t colon_pos = str.find(':');
                const size_t whitespace_pos = str.find_first_of(" \t");
                if ((std::string::npos == colon_pos) || (0 == colon_pos) || ((std::string::npos != whitespace_pos) && (whitespace_pos < colon_pos))) {
                    ret = errorcode_t::bad_data;
                    break;
                }

                flush_header();
                pending_header_name = str.substr(0, colon_pos);
                size_t value_pos = colon_pos + 1;
                while ((value_pos < str.size()) && ((' ' == str[value_pos]) || ('\t' == str[value_pos]))) {
                    ++value_pos;
                }
                pending_header_value = str.substr(value_pos);
            }

            pos = epos + 1;
            line++;
        }

        if (errorcode_t::success != ret) {
            __leave2;
        }
        flush_header();

        if (transfer_encoding_fields) {
            size_t begin = 0;
            size_t end = transfer_encoding.size();
            while (begin < end && (' ' == transfer_encoding[begin] || '\t' == transfer_encoding[begin])) {
                ++begin;
            }
            while (end > begin && (' ' == transfer_encoding[end - 1] || '\t' == transfer_encoding[end - 1])) {
                --end;
            }
            const std::string coding = transfer_encoding.substr(begin, end - begin);
            if (0 != stricmp(coding.c_str(), "chunked")) {
                ret = errorcode_t::not_supported;
                __leave2;
            }

            const std::string message(request, size_request);
            ret = detail::decode_http1_chunked_body(message, pos, &_content);
            if (errorcode_t::success != ret) {
                __leave2;
            }
        } else if (size_request > pos) {
            _content.assign(request + pos, size_request - pos);
        }

        open_uri(uri, flags);
    }
    __finally2 {}

    return ret;
}

return_t http_request::open_h2(const char* request, size_t size_request, uint32 flags) {
    return_t ret = errorcode_t::success;

    __try2 {
        _method = get_http_header().get(":method");
        _uri.open(get_http_header().get(":path"));
    }
    __finally2 {}

    return ret;
}

return_t http_request::open_uri(const std::string& uri, uint32 flags) {
    return_t ret = errorcode_t::success;
    // RFC 2616 3.7 Media Types
    // RFC 2616 14.17 Content-Type
    const auto content_types = _header.get_all("Content-Type");
    const bool has_content_type = false == content_types.empty();
    const bool form_encoded = (1 == content_types.size()) && (std::string::npos != content_types.front().find("application/x-www-form-urlencoded"));
    if (_content.empty()) {
        if (http_request_flag_t::http_request_compose & flags) {
            if ((std::string::npos != uri.find("?")) && (false == has_content_type)) {
                // RFC 6750 2.2.  Form-Encoded Body Parameter
                _header.add("Content-Type", "application/x-www-form-urlencoded");
                _content = _uri.get_query();

                size_t pos = 0;
                _uri.open(tokenize(uri, "?", pos));  // uri wo param
                _uri.set_query(_content);            // set param
            }
        }
    } else if (form_encoded) {
        _uri.set_query(_content);
    }
    return ret;
}

return_t http_request::open(const char* request, uint32 flags) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == request) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        ret = open(request, strlen(request), flags);
    }
    __finally2 {}
    return ret;
}

return_t http_request::open(const basic_stream& request, uint32 flags) { return open(request.c_str(), request.size(), flags); }

return_t http_request::open(const std::string& request, uint32 flags) { return open(request.c_str(), request.size(), flags); }

return_t http_request::close() {
    return_t ret = errorcode_t::success;

    _method.clear();
    _content.clear();
    _trailer.clear();
    _initial_headers_received = false;
    _uri.close();
    return ret;
}

void http_request::set_http_router(http_router* router) { _router = router; }

http_header& http_request::get_http_header() { return _header; }

http_header& http_request::get_http_trailer() { return _trailer; }

http_uri& http_request::get_http_uri() { return _uri; }

std::string http_request::get_method() {
    // RFC 2616
    // 9.3 GET
    // 9.4 HEAD
    // 9.5 POST
    // 9.6 PUT
    // 9.7 DELETE
    // 9.8 TRACE
    std::string m;
    if (1 == _version) {
        m = _method;
    } else if (2 == _version) {
        m = get_http_header().get(":method");  // HTTP/2
    }
    return m;
}

http_request& http_request::compose(http_method_t method, const std::string& uri, const std::string& body) {
    if (1 == _version) {
        http_resource* resource = http_resource::get_instance();
        basic_stream stream;

        stream << resource->get_method(method) << " " << uri << " " << get_version_str() << "\r\n";
        // RFC 2616 14.13 Content-Length
        if (body.size()) {
            stream << "Content-Length"
                   << ": " << body.size() << "\r\n";
        }
        stream << "\r\n" << body;

        // Determine whether open_uri() will move the URI query into an implicit form body.
        // Capture the caller's header state before open() adds the form Content-Type.
        const size_t query_pos = uri.find('?');
        const bool move_query_to_form_body =
            (http_method_t::HTTP_POST == method) && body.empty() && (std::string::npos != query_pos) && get_http_header().get_all("Content-Type").empty();

        // RFC 6750 form-body parameters are a POST mechanism; a GET query remains in the request-target.
        const uint32 compose_flags = (http_method_t::HTTP_POST == method) ? http_request_flag_t::http_request_compose : 0;
        open(stream, compose_flags);  // reform if body is empty

        // Preserve the request-target spelling supplied by the caller. Parsing populates
        // path/query accessors, but serialization must not decode escaped reserved octets.
        // Keep a query out of the request-target when it was moved into the form body.
        _uri._uri = move_query_to_form_body ? uri.substr(0, query_pos) : uri;
    } else {
        // TODO
    }
    return *this;
}

std::string http_request::get_content() { return _content; }

http_request& http_request::get_request(basic_stream& bs) {
    if (1 == _version) {
        // RFC 2616 14.13 Content-Length
        std::string headers;
        bs.clear();
        get_http_header().add("Content-Length", format("%zi", _content.size())).add("Connection", "Keep-Alive").get_headers(headers);

        bs << get_method() << " " << get_http_uri().get_uri() << " " << get_version_str() << "\r\n" << headers << "\r\n" << get_content();
    }
    return *this;
}

std::string http_request::get_version_str() const {
    constexpr char ver1[] = "HTTP/1.1";  // RFC 2616 3.1 HTTP Version
    constexpr char ver2[] = "HTTP/2";

    return (1 == _version) ? ver1 : ver2;
}

http_request& http_request::operator=(const http_request& other) {
    _method = other._method;
    _content = other._content;

    _header = other._header;
    _trailer = other._trailer;
    _uri = other._uri;
    _initial_headers_received = other._initial_headers_received;

    return *this;
}

http_request& http_request::add_content(const char* buf, size_t bufsize) {
    for (size_t i = 0; buf && (i < bufsize); i++) {
        _content += buf[i];
    }
    return *this;
}

http_request& http_request::add_content(const binary_t& bin) { return add_content((char*)bin.data(), bin.size()); }

http_request& http_request::clear_content() {
    _content.clear();
    return *this;
}

http_request& http_request::set_initial_headers_received(bool received) {
    _initial_headers_received = received;
    return *this;
}

bool http_request::has_initial_headers_received() const { return _initial_headers_received; }

http_request& http_request::set_hpack_dyntable(hpack_dynamic_table* session) {
    _hpsess = session;
    return *this;
}

http_request& http_request::set_version(uint8 version) {
    switch (version) {
        case 2:
        case 1:
            _version = version;
            get_http_header().set_version(version);
            get_http_trailer().set_version(version);
            break;
        default:
            break;
    }
    return *this;
}

http_request& http_request::set_stream_id(uint32 stream_id) {
    _stream_id = stream_id;
    return *this;
}

hpack_dynamic_table* http_request::get_hpack_dyntable() { return _hpsess; }

uint8 http_request::get_version() const { return _version; }

uint32 http_request::get_stream_id() const { return _stream_id; }

void http_request::addref() { _shared.addref(); }

void http_request::release() { _shared.delref(); }

}  // namespace net
}  // namespace hotplace
