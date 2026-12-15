/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http_response.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *  RFC 2068 Hypertext Transfer Protocol -- HTTP/1.1
 *  RFC 2616 Hypertext Transfer Protocol -- HTTP/1.1
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/nostd/binary.hpp>
#include <hotplace/sdk/base/nostd/utility.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/io/basic/zlib.hpp>
#include <hotplace/sdk/io/string/string.hpp>
#include <hotplace/sdk/net/http/hpack/hpack_dynamic_table.hpp>
#include <hotplace/sdk/net/http/http1/http_protocol.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_alt_svc.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_data.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_headers.hpp>
#include <hotplace/sdk/net/http/http_request.hpp>
#include <hotplace/sdk/net/http/http_resource.hpp>
#include <hotplace/sdk/net/http/http_response.hpp>
#include <hotplace/sdk/net/http/http_server.hpp>
#include <hotplace/sdk/net/server/network_session.hpp>

namespace hotplace {
namespace net {

constexpr char constexpr_deflate[] = "deflate";
constexpr char constexpr_gzip[] = "gzip";

static bool http_header_has_te_cl(const http_header& header) {
    return false == header.get_all("Transfer-Encoding").empty() && false == header.get_all("Content-Length").empty();
}

static bool http_header_has_connection_option(const http_header& header, const char* option) {
    bool found = false;
    const std::string value = header.get_list_value("Connection");
    size_t item_begin = 0;

    while (false == found && item_begin <= value.size() && false == value.empty()) {
        size_t item_end = value.find(',', item_begin);
        if (std::string::npos == item_end) {
            item_end = value.size();
        }

        size_t begin = item_begin;
        size_t end = item_end;
        while (begin < end && (' ' == value[begin] || '\t' == value[begin])) {
            ++begin;
        }
        while (end > begin && (' ' == value[end - 1] || '\t' == value[end - 1])) {
            --end;
        }

        const size_t token_size = end - begin;
        const size_t option_size = strlen(option);
        if (token_size == option_size) {
            found = true;
            for (size_t i = 0; i < token_size; ++i) {
                char ch = value[begin + i];
                if ('A' <= ch && ch <= 'Z') {
                    ch = static_cast<char>(ch - 'A' + 'a');
                }
                if (ch != option[i]) {
                    found = false;
                    break;
                }
            }
        }

        if (item_end == value.size()) {
            break;
        }
        item_begin = item_end + 1;
    }

    return found;
}

http_response::http_response() : _router(nullptr), _request(nullptr), _request_method(), _statuscode(0), _dyntable(nullptr), _version(1), _stream_id(0) {
    _shared.make_share(this);
}

http_response::http_response(http_request* request)
    : _router(nullptr), _request(request), _request_method(), _statuscode(0), _dyntable(nullptr), _version(1), _stream_id(0) {
    _shared.make_share(this);
    if (request) {
        _request_method = request->get_method();
        request->addref();
        _dyntable = request->get_hpack_dyntable();
        _version = request->get_version();
        _stream_id = request->get_stream_id();

        get_http_header().set_version(_version);
    }
}

http_response::http_response(const std::string& request_method)
    : _router(nullptr), _request(nullptr), _request_method(request_method), _statuscode(0), _dyntable(nullptr), _version(1), _stream_id(0) {
    _shared.make_share(this);
}

http_response::http_response(const http_response& object) {
    _shared.make_share(this);
    _router = object._router;
    _request = object._request;
    _request_method = object._request_method;
    if (_request) {
        _request->addref();
    }
    _dyntable = object._dyntable;
    _version = object._version;
    _stream_id = object._stream_id;
    _header = object._header;
    _content_type = object._content_type;
    _content = object._content;
    _statuscode = object._statuscode;
}

http_response::~http_response() {
    close();

    if (_request) {
        _request->release();
    }
}

return_t http_response::open(const char* response, size_t size_response) {
    return_t ret = errorcode_t::success;
    return_t ret_getline = errorcode_t::success;

    __try2 {
        if (nullptr == response) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        close();
        _header.clear();
        _statuscode = 0;

        if (1 != _version) {
            ret = errorcode_t::not_supported;
            __leave2;
        }

        size_t line = 1;
        size_t pos = 0, epos = 0;
        size_t transfer_encoding_fields = 0;
        std::string transfer_encoding;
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
            ret_getline = getline(response, size_response, pos, &epos);
            if (errorcode_t::success != ret_getline) {
                break;
            }

            std::string str(response + pos, epos - pos);
            if ((epos < size_response) && ('\n' == response[epos]) && (false == str.empty()) && ('\r' == str.back())) {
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
                size_t lpos = 0;
                tokenize(str, " ", lpos);
                std::string status = tokenize(str, " ", lpos);
                _statuscode = atoi(status.c_str());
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

        std::string decoded_content;
        const bool response_to_head = ("HEAD" == _request_method);
        const bool informational = (100 <= _statuscode && _statuscode < 200);
        const bool successful_connect = ("CONNECT" == _request_method && 200 <= _statuscode && _statuscode < 300);
        const bool response_has_no_content = response_to_head || informational || 204 == _statuscode || 304 == _statuscode || successful_connect;
        if (false == response_has_no_content && transfer_encoding_fields) {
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

            const std::string message(response, size_response);
            ret = detail::decode_http1_chunked_body(message, pos, &decoded_content);
            if (errorcode_t::success != ret) {
                __leave2;
            }
        } else if (false == response_has_no_content && size_response > pos) {
            decoded_content.assign(response + pos, size_response - pos);
        }

        if (false == decoded_content.empty()) {
            byte_t* content = reinterpret_cast<byte_t*>(&decoded_content[0]);
            size_t content_size = decoded_content.size();

            // RFC 2616 3.5 Content Codings
            // RFC 2616 14.11 Content-Encoding
            const std::string encoding = get_http_header().get_list_value("Content-Encoding");
            binary_t original(content, content + content_size);
            binary_t decoded = original;
            bool supported = false;
            if (false == encoding.empty()) {
                supported = true;
                size_t end = encoding.size();
                while (supported && end > 0) {
                    const size_t comma = encoding.rfind(',', end - 1);
                    const size_t begin = (std::string::npos == comma) ? 0 : comma + 1;
                    std::string coding = encoding.substr(begin, end - begin);
                    while (false == coding.empty() && (' ' == coding.front() || '\t' == coding.front())) {
                        coding.erase(coding.begin());
                    }
                    while (false == coding.empty() && (' ' == coding.back() || '\t' == coding.back())) {
                        coding.pop_back();
                    }

                    zlib_windowbits_t windowbits;
                    if (0 == stricmp(coding.c_str(), constexpr_gzip)) {
                        windowbits = zlib_windowbits_t::windowbits_gzip;
                    } else if (0 == stricmp(coding.c_str(), constexpr_deflate)) {
                        windowbits = zlib_windowbits_t::windowbits_deflate;
                    } else {
                        supported = false;
                        break;
                    }

                    binary_t inflated;
                    const return_t inflate_ret = zlib_inflate(windowbits, decoded, inflated);
                    if (errorcode_t::success != inflate_ret) {
                        supported = false;
                        break;
                    }
                    decoded.swap(inflated);

                    if (std::string::npos == comma) {
                        break;
                    }
                    if (0 == comma) {
                        supported = false;
                        break;
                    }
                    end = comma;
                }
            }

            // Decode the complete coding chain in reverse application order. If any
            // coding is unsupported, retain the original representation unchanged.
            if (supported) {
                _content.write(decoded.data(), decoded.size());
            } else {
                _content.write(original.data(), original.size());
            }
        }

        // RFC 2616 3.7 Media Types
        // RFC 2616 14.17 Content-Type
        _header.get("Content-Type", _content_type);
    }
    __finally2 {}

    return ret;
}

return_t http_response::open(const char* response) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == response) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        ret = open(response, strlen(response));
    }
    __finally2 {}
    return ret;
}

return_t http_response::open(const basic_stream& response) { return open(response.c_str(), response.size()); }

return_t http_response::open(const std::string& response) { return open(response.c_str(), response.size()); }

return_t http_response::close() {
    return_t ret = errorcode_t::success;

    _content_type.clear();
    _content.clear();

    return ret;
}

http_response& http_response::compose(int status_code) {
    close();
    _statuscode = status_code;
    return *this;
}

http_response& http_response::compose(int status_code, const char* content_type, const char* content, ...) {
    close();

    if (nullptr != content_type) {
        _content_type = content_type;
    }
    if (nullptr != content) {
        va_list ap;
        va_start(ap, content);
        _content.vprintf(content, ap);
        va_end(ap);
    }
    _statuscode = status_code;
    return *this;
}

http_response& http_response::compose(int status_code, const std::string& content_type, const char* content, ...) {
    close();

    _content_type = content_type;
    if (nullptr != content) {
        va_list ap;
        va_start(ap, content);
        _content.vprintf(content, ap);
        va_end(ap);
    }
    _statuscode = status_code;
    return *this;
}

http_response& http_response::compose(int status_code, const std::string& content_type, const binary_t& bin) {
    close();

    _content_type = content_type;
    _content.write(bin.data(), bin.size());
    _statuscode = status_code;
    return *this;
}

return_t http_response::respond(network_session* session) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == session) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        if (1 == _version) {
            basic_stream bs;
            get_response(bs);
            session->send(bs.data(), bs.size());
        } else if (2 == _version) {
            binary_t bin;
            get_response_h2(bin);
            session->send(bin.data(), bin.size());
        }
    }
    __finally2 {}
    return ret;
}

const char* http_response::content_type() const { return _content_type.c_str(); }

const char* http_response::content() const { return _content.c_str(); }

size_t http_response::content_size() const { return _content.size(); }

int http_response::status_code() const { return _statuscode; }

http_header& http_response::get_http_header() { return _header; }

http_request* http_response::get_http_request() { return _request; }

http_response& http_response::get_response(basic_stream& bs) {
    constexpr char constexpr_content_type[] = "Content-Type";
    constexpr char constexpr_connection[] = "Connection";
    constexpr char constexpr_keep_alive[] = "Keep-Alive";
    constexpr char constexpr_content_length[] = "Content-Length";
    constexpr char constexpr_content_encoding[] = "Content-Encoding";

    bs.clear();

    if (1 == _version) {
        std::string accept_encoding;
        basic_stream method;
        if (_request) {
            // RFC 2616 3.5 Content Codings
            // RFC 2616 14.3 Accept-Encoding
            accept_encoding = _request->get_http_header().get_list_value("Accept-Encoding");
            method = _request->get_method();
        }

        http_resource* resource = http_resource::get_instance();

        std::string headers;
        if (_content_type.size() && content_size()) {
            // RFC 2616 3.7 Media Types
            // RFC 2616 14.17 Content-Type
            get_http_header().add(constexpr_content_type, content_type());
        }
        const bool request_closes_connection =
            (_request && (http_header_has_connection_option(_request->get_http_header(), "close") || http_header_has_te_cl(_request->get_http_header())));
        if (request_closes_connection && false == http_header_has_connection_option(get_http_header(), "close")) {
            if (get_http_header().get_all(constexpr_connection).empty()) {
                get_http_header().add(constexpr_connection, "close");
            } else {
                get_http_header().append(constexpr_connection, "close");
            }
        } else if (false == request_closes_connection) {
            get_http_header().add(constexpr_connection, constexpr_keep_alive);
        }

        // RFC 2616 5.1.1 Method
        if (0 == strcmp("HEAD", method.c_str())) {
            get_http_header().add(constexpr_content_length, "0").get_headers(headers);
            bs << get_version_str() << " " << status_code() << " " << resource->load(status_code()) << "\r\n" << headers << "\r\n";
        } else {
            std::string content_encoding_conf;
            auto router = get_http_router();
            if (router) {
                auto server = router->get_http_server();
                if (server) {
                    auto& httpconf = server->get_http_conf();
                    content_encoding_conf = httpconf.get(constexpr_content_encoding);
                }
            }

            // RFC 2616 3.5 Content Codings
            // RFC 2616 14.11 Content-Encoding
            if ((std::string::npos != content_encoding_conf.find(constexpr_deflate)) && (std::string::npos != accept_encoding.find(constexpr_deflate))) {
                basic_stream encoded;
                zlib_deflate(zlib_windowbits_t::windowbits_deflate, (byte_t*)content(), content_size(), &encoded);

                get_http_header().add(constexpr_content_encoding, constexpr_deflate).add(constexpr_content_length, format("%zi", encoded.size())).get_headers(headers);
                bs << get_version_str() << " " << status_code() << " " << resource->load(status_code()) << "\r\n" << headers << "\r\n";
                bs.write(encoded.data(), encoded.size());
            } else if ((std::string::npos != content_encoding_conf.find(constexpr_gzip)) && (std::string::npos != accept_encoding.find(constexpr_gzip))) {
                basic_stream encoded;
                zlib_deflate(zlib_windowbits_t::windowbits_gzip, (byte_t*)content(), content_size(), &encoded);

                get_http_header().add(constexpr_content_encoding, constexpr_gzip).add(constexpr_content_length, format("%zi", encoded.size())).get_headers(headers);
                bs << get_version_str() << " " << status_code() << " " << resource->load(status_code()) << "\r\n" << headers << "\r\n";
                bs.write(encoded.data(), encoded.size());
            } else /* "identity" */ {
                get_http_header().add(constexpr_content_length, format("%zi", content_size())).get_headers(headers);

                bs << get_version_str() << " " << status_code() << " " << resource->load(status_code()) << "\r\n" << headers << "\r\n";
                bs.write(content(), content_size());
            }
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_response,
                              [&](basic_stream& dbs) -> void { dump_memory(bs.data(), bs.size(), &dbs, 16, 2, 0, dump_notrunc); });
        }
#endif
    }
    return *this;
}

http_response& http_response::get_response_h2(binary_t& bin) {
    if ((2 == _version) && get_hpack_dyntable()) {
        std::string accept_encoding;
        std::string method;
        if (_request) {
            accept_encoding = _request->get_http_header().get_list_value("accept-encoding");
            _request->get_http_header().get(":method", method);
        }

        std::string encoding;
        bool header_only = false;

        // RFC 2616 5.1.1 Method
        if (0 == strcmp("HEAD", method.c_str())) {
            header_only = true;
        } else if (content_size()) {
            header_only = false;

            // RFC 2616 3.5 Content Codings
            if (std::string::npos != accept_encoding.find("deflate")) {
                encoding = "deflate";
            } else if (std::string::npos != accept_encoding.find("gzip")) {
                encoding = "gzip";
            } else /* "identity" */ {
                // do nothing
            }
        }

        std::string altsvc_fieldvalue;
        hpack_stream hp;
        hp.set_dyntable(get_hpack_dyntable())
            .set_encode_flags(hpack_wo_indexing | hpack_huffman)  // chrome test
            .encode_header(":status", format("%i", status_code()).c_str())
            .encode_header("content-type", content_type());
        auto lambda_enc_headder = [&hp, &altsvc_fieldvalue](const std::string& name, const std::string& value) -> void {
            if ("alt-svc" == name) {
                altsvc_fieldvalue = value;
            } else {
                hp.encode_header(name, value);
            }
        };
        get_http_header().get_headers(lambda_enc_headder);

        http2_frame_headers headers;
        http2_frame_data data;

        uint8 flags = h2_flag_end_headers;
        if (true == header_only) {
            flags |= h2_flag_end_stream;
        }

        headers.set_flags(flags).set_stream_id(get_stream_id()).load_hpack(hp);
        data.set_flags(h2_flag_end_stream).set_stream_id(get_stream_id()).load_hpack(hp);

        if (false == header_only) {
            binary_t encoded;
            if (false == encoding.empty()) {
                auto router = get_http_router();
                auto server = router->get_http_server();
                auto& httpconf = server->get_http_conf();
                std::string content_encoding_conf = httpconf.get("Content-Encoding");

                if (std::string::npos != content_encoding_conf.find(encoding)) {
                    // RFC 2616 3.5 Content Codings
                    if (constexpr_deflate == encoding) {
                        zlib_deflate(zlib_windowbits_t::windowbits_deflate, (byte_t*)content(), content_size(), encoded);
                        hp.encode_header("content-encoding", encoding);
                        data.set_data(encoded);
                    } else if (constexpr_gzip == encoding) {
                        zlib_deflate(zlib_windowbits_t::windowbits_gzip, (byte_t*)content(), content_size(), encoded);
                        hp.encode_header("content-encoding", encoding);
                        data.set_data(encoded);
                    }
                }
            }
            if (encoded.empty()) {
                data.set_data(content(), content_size());
            }
        }

        auto lambda_debug = [](http2_frame* frame) -> void {
#if defined DEBUG
            if (istraceable(trace_category_t::trace_category_net)) {
                trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_response, [&](basic_stream& dbs) -> void {
                    frame->dump(&dbs);
                    dbs.println("");
                });
            }
#endif
        };

        // RFC 7838 4.  The ALTSVC HTTP/2 Frame
        if (altsvc_fieldvalue.size()) {
            http2_frame_alt_svc alt_svc;
            alt_svc.set_altsvc(to_binary(altsvc_fieldvalue));

            alt_svc.write(bin);

            lambda_debug(&alt_svc);
        }

        // HEADERS
        {
            hp.encode_header("content-length", format("%zi", data.get_data().size()));
            headers.set_fragment(hp.get_binary());

            headers.write(bin);

            lambda_debug(&headers);
        }

        // DATA
        if (false == header_only) {
            data.write(bin);

            lambda_debug(&data);
        }
    }
    return *this;
}

std::string http_response::get_version_str() {
    constexpr char ver1[] = "HTTP/1.1";  // RFC 2616 3.1 HTTP Version
    constexpr char ver2[] = "HTTP/2";

    return (1 == _version) ? ver1 : ver2;
}

http_response& http_response::operator=(const http_response& object) {
    _header = object._header;
    _request = object._request;
    _request_method = object._request_method;
    _content_type = object._content_type;
    _content = object._content;
    _statuscode = object._statuscode;
    return *this;
}

void http_response::set_http_router(http_router* router) { _router = router; }

http_router* http_response::get_http_router() { return _router; }

http_response& http_response::set_hpack_dyntable(hpack_dynamic_table* session) {
    _dyntable = session;
    return *this;
}

http_response& http_response::set_version(uint8 version) {
    switch (version) {
        case 2:
        case 1:
            _version = version;
            get_http_header().set_version(version);
            break;
        default:
            break;
    }
    return *this;
}

http_response& http_response::set_stream_id(uint32 stream_id) {
    _stream_id = stream_id;
    return *this;
}

hpack_dynamic_table* http_response::get_hpack_dyntable() { return _dyntable; }

uint8 http_response::get_version() const { return _version; }

uint32 http_response::get_stream_id() const { return _stream_id; }

void http_response::addref() { _shared.addref(); }

void http_response::release() { _shared.delref(); }

}  // namespace net
}  // namespace hotplace
