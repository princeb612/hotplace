/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http_client.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <algorithm>
#include <cstring>
#include <hotplace/sdk/net/basic/naive/naive_tcp_client_socket.hpp>
#include <hotplace/sdk/net/basic/naive/naive_udp_client_socket.hpp>
#include <hotplace/sdk/net/basic/openssl/openssl_dtls_client_socket.hpp>
#include <hotplace/sdk/net/basic/openssl/openssl_tls_client_socket.hpp>
#include <hotplace/sdk/net/basic/trial/trial_tls_client_socket.hpp>
#include <hotplace/sdk/net/http/http1/http_protocol.hpp>
#include <hotplace/sdk/net/http/http_client.hpp>
#include <hotplace/sdk/net/http/http_request.hpp>
#include <hotplace/sdk/net/http/http_response.hpp>

namespace hotplace {
namespace net {

http_client::http_client() : http_client(http_client_tls_backend_t::openssl) {}

http_client::http_client(http_client_tls_backend_t tls_backend)
    : _client_socket(nullptr),
      _tls_client_socket(nullptr),
      _tlsctx(nullptr),
      _wto(1000),
      _last_error(errorcode_t::success),
      _last_stage(http_client_stage_t::none),
      _active_client(nullptr),
      _raw_pending_offset(0),
      _raw_handoff(false),
      _raw_transport_more(false) {
    if (http_client_tls_backend_t::trial == tls_backend) {
        _tls_client_socket = new trial_tls_client_socket(tls1_3);
    } else {
        tlscontext_open_simple(&_tlsctx, tlscontext_flag_tls);
        openssl_tls* tls = new openssl_tls(_tlsctx);
        _tls_client_socket = new openssl_tls_client_socket(tls);
        tls->release();
    }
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
    if (_tlsctx) {
        SSL_CTX_free(_tlsctx);
    }
}

client_socket* http_client::try_connect() {
    return_t ret = errorcode_t::success;
    client_socket* client = nullptr;
    bool close_client_on_failure = false;
    __try2 {
        if ("https" == _url_info.scheme) {
            client = _tls_client_socket;
        } else if ("http" == _url_info.scheme) {
            client = _client_socket;
        } else {
            ret = errorcode_t::not_open;
            _last_error = ret;
            _last_stage = http_client_stage_t::connect;
            __leave2;
        }

        // The TLS handshake runs inside connect(); apply the configured wait
        // timeout before connecting so it also governs the initial handshake.
        client->set_wto(_wto);
        ret = client->connect(_url_info.host.c_str(), _url_info.port, 5);
        if (errorcode_t::success != ret) {
            _last_error = ret;
            _last_stage = http_client_stage_t::connect;
            close_client_on_failure = true;
        }
    }
    __finally2 {
        if (close_client_on_failure && nullptr != client) {
            client->close();
            client = nullptr;
        }
    }

    return client;
}

return_t http_client::send_all(client_socket* client, const char* data, size_t size_data) {
    return_t ret = errorcode_t::success;

    __try2 {
        if ((nullptr == client) || (nullptr == data && 0 != size_data)) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        size_t offset = 0;
        while (offset < size_data) {
            const size_t remaining = size_data - offset;
            size_t sent = 0;
            ret = client->send(data + offset, remaining, &sent);
            if (errorcode_t::success != ret) {
                break;
            }
            if ((0 == sent) || (sent > remaining)) {
                ret = errorcode_t::send_failure;
                break;
            }
            offset += sent;
        }
    }
    __finally2 {}

    return ret;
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

        // Preserve the original escaped path/query. split_url() decodes percent escapes
        // before exposing uri, so it cannot distinguish %23 from a literal fragment.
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

    return do_request_and_response(url_info, request, response);
}

http_client& http_client::request(http_request& request, http_response** response) { return do_request_and_response(_url_info, request, response); }

http_client& http_client::do_request_and_response(const url_info_t& url_info, http_request& request, http_response** response) {
    _last_error = errorcode_t::success;
    _last_stage = http_client_stage_t::none;
    return_t ret = errorcode_t::success;
    client_socket* client = nullptr;
    http_response* resp = nullptr;
    bool close_client_on_failure = false;

    __try2 {
        if (nullptr == response) {
            ret = errorcode_t::invalid_parameter;
            _last_error = ret;
            __leave2;
        }

        *response = nullptr;

        // A different endpoint closes the handed-off transport and starts a new HTTP connection.
        // The same endpoint remains in raw mode and cannot accept another HTTP request.
        set_url(url_info);
        if (_raw_handoff) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }
        client = try_connect();
        if (nullptr == client) {
            ret = _last_error;
            __leave2;
        }

        // connected
        basic_stream request_stream;
        request.get_request(request_stream);

        _last_stage = http_client_stage_t::send;
        ret = send_all(client, request_stream.c_str(), request_stream.size());
        if (errorcode_t::success != ret) {
            _last_error = ret;
            close_client_on_failure = true;
            __leave2;
        }
        if (errorcode_t::success == ret) {
            std::string pending_response;
            std::vector<char> buf;
            const size_t bufsize = 1 << 7;
            size_t sizeread = 0;
            buf.resize(bufsize);

            _last_stage = http_client_stage_t::receive;
            return_t read_result = client->read(buf.data(), bufsize, &sizeread);
            bool response_complete = false;
            bool response_parse_failed = false;
            bool response_bytes_seen = false;

            /*
             * The HTTP client already knows that it is reading a response. Parse
             * its accumulated bytes directly; do not construct a connection-local
             * http_protocol or register a temporary Protocol definition.
             */
            while ((errorcode_t::success == read_result) || (errorcode_t::more_data == read_result) || (errorcode_t::closed == read_result) ||
                   (errorcode_t::disconnect == read_result)) {
                const bool transport_eof = (errorcode_t::closed == read_result) || (errorcode_t::disconnect == read_result);
                if (sizeread) {
                    response_bytes_seen = true;
                    pending_response.append(buf.data(), sizeread);
                }

                /*
                 * A transport read boundary is not an HTTP message boundary.
                 * Re-run the stateless response framer against all accumulated
                 * bytes. A completed informational response is removed and the
                 * same buffer is immediately checked for a coalesced successor.
                 */
                while (false == pending_response.empty()) {
                    basic_stream response_stream;
                    response_stream.write(pending_response.data(), pending_response.size());

                    network_protocol_parse_result_t parse_result;
                    ret = http_protocol::read_response_stream(&response_stream, request.get_method(), transport_eof, &parse_result);
                    if (errorcode_t::success != ret) {
                        _last_stage = http_client_stage_t::parse;
                        _last_error = ret;
                        response_parse_failed = true;
                        break;
                    }

                    if (protocol_state_t::complete != parse_result.state) {
                        if (protocol_state_t::forged == parse_result.state || protocol_state_t::crash == parse_result.state ||
                            protocol_state_t::large == parse_result.state || protocol_state_t::invalid == parse_result.state) {
                            ret = errorcode_t::bad_data;
                            _last_stage = http_client_stage_t::parse;
                            _last_error = ret;
                            response_parse_failed = true;
                        }
                        break;
                    }

                    if ((0 == parse_result.consumed_size) || (parse_result.consumed_size > pending_response.size())) {
                        ret = errorcode_t::bad_data;
                        _last_stage = http_client_stage_t::parse;
                        _last_error = ret;
                        response_parse_failed = true;
                        break;
                    }

                    const std::string framed_response = pending_response.substr(0, parse_result.consumed_size);
                    pending_response.erase(0, parse_result.consumed_size);

                    http_response* candidate = new http_response(&request);
                    return_t parsed = candidate->open(framed_response.data(), framed_response.size());
                    if (errorcode_t::success != parsed) {
                        candidate->release();
                        ret = parsed;
                        _last_stage = http_client_stage_t::parse;
                        _last_error = ret;
                        response_complete = true;
                        response_parse_failed = true;
                        break;
                    }

                    const int status_code = candidate->status_code();
                    const bool interim = (100 <= status_code && status_code < 200 && 101 != status_code);
                    if (interim) {
                        candidate->release();
                        continue;
                    }

                    resp = candidate;
                    response_complete = true;
                    break;
                }

                if (response_complete || response_parse_failed) {
                    break;
                }

                if (transport_eof) {
                    /*
                     * EOF completes only a close-delimited response. If the
                     * response parser still reports incomplete bytes, the input
                     * is truncated; an empty transport remains a transport EOF.
                     */
                    if (response_bytes_seen) {
                        ret = errorcode_t::bad_data;
                        _last_stage = http_client_stage_t::parse;
                        _last_error = ret;
                        response_parse_failed = true;
                    }
                    break;
                }

                // more() drains transport data already pending after a full
                // buffer read. TLS may report pending when it needs another
                // socket read; in that case return to read() for its wait path.
                if (errorcode_t::more_data == read_result) {
                    read_result = client->more(buf.data(), bufsize, &sizeread);
                    if (errorcode_t::pending == read_result) {
                        read_result = client->read(buf.data(), bufsize, &sizeread);
                    }
                } else {
                    read_result = client->read(buf.data(), bufsize, &sizeread);
                }
            }

            if (nullptr != resp) {
                const int status_code = resp->status_code();
                const bool successful_connect = ("CONNECT" == request.get_method() && 200 <= status_code && status_code < 300);
                if (101 == status_code || successful_connect) {
                    _raw_pending.clear();
                    _raw_pending_offset = 0;
                    _raw_pending.assign(pending_response.begin(), pending_response.end());
                    _active_client = client;
                    _raw_handoff = true;
                }
            }

            if (nullptr != resp) {
                *response = resp;
                ret = errorcode_t::success;
                _last_error = errorcode_t::success;
                _last_stage = http_client_stage_t::complete;
            } else if (false == response_parse_failed) {
                ret = read_result;
                _last_error = ret;
                _last_stage = http_client_stage_t::receive;
            }
        }
    }
    __finally2 {
        if (close_client_on_failure && nullptr != client) {
            client->close();
        }
    }

    return *this;
}

return_t http_client::read_raw(char* data, size_t size_data, size_t* read_size) {
    if (nullptr == data || 0 == size_data || nullptr == read_size) {
        return errorcode_t::invalid_parameter;
    }
    *read_size = 0;
    if (false == _raw_handoff || nullptr == _active_client) {
        return errorcode_t::invalid_context;
    }

    if (_raw_pending_offset < _raw_pending.size()) {
        const size_t available = _raw_pending.size() - _raw_pending_offset;
        const size_t copied = std::min(size_data, available);
        std::memcpy(data, _raw_pending.data() + _raw_pending_offset, copied);
        _raw_pending_offset += copied;
        *read_size = copied;
        if (_raw_pending_offset == _raw_pending.size()) {
            _raw_pending.clear();
            _raw_pending_offset = 0;
            return errorcode_t::success;
        }
        return errorcode_t::more_data;
    }

    return_t ret = _raw_transport_more ? _active_client->more(data, size_data, read_size) : _active_client->read(data, size_data, read_size);
    if (errorcode_t::pending == ret) {
        ret = _active_client->read(data, size_data, read_size);
    }
    _raw_transport_more = (errorcode_t::more_data == ret);
    return ret;
}

return_t http_client::write_raw(const char* data, size_t size_data) {
    if (nullptr == data && 0 != size_data) {
        return errorcode_t::invalid_parameter;
    }
    if (false == _raw_handoff || nullptr == _active_client) {
        return errorcode_t::invalid_context;
    }
    return send_all(_active_client, data, size_data);
}

http_client& http_client::close() {
    if (_tls_client_socket) {
        _tls_client_socket->close();
    }
    if (_client_socket) {
        _client_socket->close();
    }
    _active_client = nullptr;
    _raw_pending.clear();
    _raw_pending_offset = 0;
    _raw_handoff = false;
    _raw_transport_more = false;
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

return_t http_client::get_last_error() const { return _last_error; }

http_client_stage_t http_client::get_last_stage() const { return _last_stage; }

}  // namespace net
}  // namespace hotplace
