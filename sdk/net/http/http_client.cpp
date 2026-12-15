/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http_client.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/net/basic/naive/naive_tcp_client_socket.hpp>
#include <hotplace/sdk/net/basic/naive/naive_udp_client_socket.hpp>
#include <hotplace/sdk/net/basic/openssl/openssl_dtls_client_socket.hpp>
#include <hotplace/sdk/net/basic/openssl/openssl_tls_client_socket.hpp>
#include <hotplace/sdk/net/http/http1/http_protocol.hpp>
#include <hotplace/sdk/net/http/http_client.hpp>
#include <hotplace/sdk/net/http/http_request.hpp>
#include <hotplace/sdk/net/http/http_response.hpp>
#include <hotplace/sdk/net/server/network_protocol.hpp>
#include <hotplace/sdk/net/server/network_stream.hpp>

namespace hotplace {
namespace net {

http_client::http_client() : _client_socket(nullptr), _tlsctx(nullptr), _wto(1000) {
    tlscontext_open_simple(&_tlsctx, tlscontext_flag_tls);
    _tls_client_socket = new openssl_tls_client_socket(new openssl_tls(_tlsctx));
    _client_socket = new naive_tcp_client_socket;
}

http_client::~http_client() {
    close();

    if (_tls_client_socket) {
        _tls_client_socket->release();
    }
    if (_client_socket) {
        delete _client_socket;
    }
    SSL_CTX_free(_tlsctx);
}

client_socket* http_client::try_connect() {
    return_t ret = errorcode_t::success;
    client_socket* client = nullptr;
    __try2 {
        if ("https" == _url_info.scheme) {
            client = _tls_client_socket;
        } else if ("http" == _url_info.scheme) {
            client = _client_socket;
        } else {
            __leave2;
        }

        ret = client->connect(_url_info.host.c_str(), _url_info.port, 5);
        if (errorcode_t::success == ret) {
            client->set_wto(_wto);
        }
    }
    __finally2 {}

    return client;
}

namespace {

std::string make_http_request_target(const std::string& url, const std::string& parsed_uri) {
    std::string target = parsed_uri;
    const size_t scheme_separator = url.find("://");
    if (std::string::npos != scheme_separator) {
        const size_t authority_start = scheme_separator + 3;
        const size_t target_start = url.find_first_of("/?#", authority_start);
        if ((std::string::npos == target_start) || ('#' == url[target_start])) {
            return "/";
        }

        // Use the original escaped path/query. split_url() decodes percent escapes
        // before exposing uri, so it cannot distinguish an encoded %23 from a
        // literal fragment delimiter after parsing.
        const size_t fragment_start = url.find('#', target_start);
        target = url.substr(target_start, (std::string::npos == fragment_start) ? std::string::npos : fragment_start - target_start);
    } else {
        const size_t fragment_start = target.find('#');
        if (std::string::npos != fragment_start) {
            target.erase(fragment_start);
        }
    }

    // HTTP origin-form requires an absolute path, including for a query-only URL.
    if (target.empty() || ('?' == target.front())) {
        target.insert(0, "/");
    }
    return target;
}

}  // namespace

http_client& http_client::request(const std::string& url, http_response** response) {
    url_info_t url_info;
    split_url(url.c_str(), &url_info);

    const std::string request_target = make_http_request_target(url, url_info.uri);
    http_request request;
    request.get_http_header().add("Host", basic_stream("%s:%i", url_info.host.c_str(), url_info.port).c_str());
    request.compose(http_method_t::HTTP_GET, request_target, "");

    set_url(url_info);
    return do_request_and_response(_url_info, request, response);
}

http_client& http_client::request(http_request& request, http_response** response) { return do_request_and_response(_url_info, request, response); }

http_client& http_client::do_request_and_response(const url_info_t& url_info, http_request& request, http_response** response) {
    return_t ret = errorcode_t::success;
    client_socket* client = nullptr;
    http_response* resp = nullptr;

    __try2 {
        if (nullptr == response) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        *response = nullptr;

        client = try_connect();
        if (nullptr == client) {
            ret = errorcode_t::not_open;
            __leave2;
        }

        // connected
        basic_stream request_stream;
        request.get_request(request_stream);

        size_t cbsent = 0;
        size_t request_offset = 0;
        while (request_offset < request_stream.size()) {
            cbsent = 0;
            ret = client->send(request_stream.c_str() + request_offset, request_stream.size() - request_offset, &cbsent);
            if (errorcode_t::success != ret) {
                break;
            }
            if ((0 == cbsent) || (cbsent > request_stream.size() - request_offset)) {
                ret = errorcode_t::internal_error;
                break;
            }
            request_offset += cbsent;
        }
        if (errorcode_t::success == ret) {
            network_protocol_group group;
            http_protocol http(http_message_type_t::response, request.get_method());
            network_stream stream_read;
            network_stream stream_interpreted;
            group.add(&http);

            std::vector<char> buf;
            const size_t bufsize = 1 << 7;
            size_t sizeread = 0;
            buf.resize(bufsize);

            return_t read_result = client->read(buf.data(), bufsize, &sizeread);
            bool response_complete = false;
            bool response_parse_failed = false;

            // A successful TCP read only means that this read operation returned.
            // Keep feeding every received chunk to the HTTP framer until a complete
            // final response (or a response parse error) is observed.
            while ((errorcode_t::success == read_result) || (errorcode_t::more_data == read_result) || (errorcode_t::closed == read_result)) {
                if (errorcode_t::closed == read_result) {
                    // EOF is part of HTTP response framing when neither
                    // Content-Length nor chunked Transfer-Encoding is present.
                    http.set_end_of_stream();
                    ret = stream_read.write(&group, &stream_interpreted);
                    if ((errorcode_t::success != ret) && (errorcode_t::more_data != ret)) {
                        break;
                    }
                } else if (sizeread) {
                    ret = stream_read.produce((byte_t*)buf.data(), sizeread);
                    if (errorcode_t::success != ret) {
                        break;
                    }

                    ret = stream_read.write(&group, &stream_interpreted);
                    if ((errorcode_t::success != ret) && (errorcode_t::more_data != ret)) {
                        break;
                    }
                }

                network_stream_data* data = nullptr;
                stream_interpreted.consume(&data);
                while (data) {
                    network_stream_data* current = data;
                    data = data->next();

                    if (false == response_complete) {
                        http_response* candidate = new http_response(request.get_method());
                        return_t parsed = candidate->open((char*)current->content(), current->size());
                        if (errorcode_t::success == parsed) {
                            const int status_code = candidate->status_code();
                            const bool interim = (100 <= status_code && status_code < 200 && 101 != status_code);
                            if (interim) {
                                candidate->release();
                            } else {
                                resp = candidate;
                                response_complete = true;
                            }
                        } else {
                            candidate->release();
                            ret = parsed;
                            response_complete = true;
                            response_parse_failed = true;
                        }
                    }

                    // consume() transfers a linked chain; release every node,
                    // including nodes after the final response in the same read.
                    current->release();
                }

                if (response_complete || (errorcode_t::closed == read_result)) {
                    break;
                }

                // more() only drains bytes already pending in the transport
                // reader. A successful short read requires a new read() operation.
                // Neither result says that the HTTP message itself is complete.
                if (errorcode_t::more_data == read_result) {
                    read_result = client->more(buf.data(), bufsize, &sizeread);
                } else {
                    read_result = client->read(buf.data(), bufsize, &sizeread);
                }
            }

            if (resp) {
                *response = resp;
            } else if (false == response_parse_failed && errorcode_t::success == ret) {
                ret = read_result;
            }
        }
    }
    __finally2 {}

    return *this;
}

http_client& http_client::close() {
    if (_tls_client_socket) {
        _tls_client_socket->close();
    }
    if (_client_socket) {
        _client_socket->close();
    }
    return *this;
}

http_client& http_client::set_url(const std::string& url) {
    url_info_t url_info;
    split_url(url.c_str(), &url_info);

    return set_url(url_info);
}

http_client& http_client::set_url(const url_info_t& url_info) {
    if ((_url_info.scheme != url_info.scheme) || (_url_info.host != url_info.host) || (_url_info.port != url_info.port)) {
        close();
    }
    _url_info = url_info;

    return *this;
}

http_client& http_client::set_wto(uint32 milliseconds) {
    if (milliseconds) {
        _wto = milliseconds;
    }
    return *this;
}

}  // namespace net
}  // namespace hotplace
