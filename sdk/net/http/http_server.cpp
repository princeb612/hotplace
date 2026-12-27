/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http_server.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <cstring>
#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/net/http/http2/http2_session.hpp>
#include <hotplace/sdk/net/http/http_request.hpp>
#include <hotplace/sdk/net/http/http_server.hpp>
#include <hotplace/sdk/net/server/network_session.hpp>

namespace hotplace {
namespace net {

namespace {

enum http_expectation_result_t {
    http_expectation_none,
    http_expectation_continue,
    http_expectation_unsupported,
    http_expectation_malformed,
};

static bool http_token_char(unsigned char ch) {
    if ((48 <= ch && ch <= 57) || (65 <= ch && ch <= 90) || (97 <= ch && ch <= 122)) return true;
    switch (ch) {
        case 33:
        case 35:
        case 36:
        case 37:
        case 38:
        case 39:
        case 42:
        case 43:
        case 45:
        case 46:
        case 94:
        case 95:
        case 96:
        case 124:
        case 126:
            return true;
        default:
            return false;
    }
}

static std::string http_lower(const std::string& value) {
    std::string result = value;
    for (size_t i = 0; i < result.size(); ++i) {
        unsigned char ch = static_cast<unsigned char>(result[i]);
        if (65 <= ch && ch <= 90) result[i] = static_cast<char>(ch + 32);
    }
    return result;
}

static std::string http_ows(const std::string& value) {
    size_t first = 0, last = value.size();
    while (first < last && (32 == value[first] || 9 == value[first])) ++first;
    while (last > first && (32 == value[last - 1] || 9 == value[last - 1])) --last;
    return value.substr(first, last - first);
}

static bool http_expect_item(const std::string& source, bool* supported) {
    if (nullptr == supported) return false;
    *supported = false;
    const std::string item = http_ows(source);
    if (item.empty()) return false;

    size_t pos = 0;
    while (pos < item.size() && http_token_char(static_cast<unsigned char>(item[pos]))) ++pos;
    if (0 == pos) return false;
    const std::string token = http_lower(item.substr(0, pos));
    const bool is_continue = ("100-continue" == token);
    bool has_extension = false;

    auto skip_ows = [&]() {
        while (pos < item.size() && (32 == item[pos] || 9 == item[pos])) ++pos;
    };
    auto parse_value = [&]() -> bool {
        if (pos >= item.size()) return false;
        if (34 == item[pos]) {
            ++pos;
            bool closed = false;
            while (pos < item.size()) {
                unsigned char ch = static_cast<unsigned char>(item[pos]);
                if (34 == ch) {
                    ++pos;
                    closed = true;
                    break;
                }
                if (92 == ch) {
                    ++pos;
                    if (pos >= item.size()) return false;
                    const unsigned char escaped = static_cast<unsigned char>(item[pos]);
                    if ((escaped < 32 && 9 != escaped) || 126 < escaped) return false;
                } else if (32 > ch || 126 < ch) {
                    return false;
                }
                ++pos;
            }
            return closed;
        }
        size_t begin = pos;
        while (pos < item.size() && http_token_char(static_cast<unsigned char>(item[pos]))) ++pos;
        return begin != pos;
    };

    skip_ows();
    if (pos < item.size() && 61 == item[pos]) {
        has_extension = true;
        ++pos;
        skip_ows();
        if (false == parse_value()) return false;
        skip_ows();
    }
    while (pos < item.size()) {
        if (59 != item[pos]) return false;
        has_extension = true;
        ++pos;
        skip_ows();
        size_t begin = pos;
        while (pos < item.size() && http_token_char(static_cast<unsigned char>(item[pos]))) ++pos;
        if (begin == pos) return false;
        skip_ows();
        if (pos < item.size() && 61 == item[pos]) {
            ++pos;
            skip_ows();
            if (false == parse_value()) return false;
            skip_ows();
        }
    }
    *supported = is_continue && (false == has_extension);
    return true;
}

static http_expectation_result_t http_classify_expectation(const char* bytes, size_t size) {
    if (nullptr == bytes || 0 == size) return http_expectation_malformed;
    const std::string message(bytes, size);
    size_t line_end = message.find("\r\n");
    if (std::string::npos == line_end) return http_expectation_malformed;
    const std::string request_line = message.substr(0, line_end);
    size_t version_pos = request_line.rfind(' ');
    if (std::string::npos == version_pos || "HTTP/1.1" != request_line.substr(version_pos + 1)) return http_expectation_none;

    bool found = false;
    bool unsupported = false;
    size_t line_begin = line_end + 2;
    while (line_begin < message.size()) {
        line_end = message.find("\r\n", line_begin);
        if (std::string::npos == line_end) return http_expectation_malformed;
        if (line_begin == line_end) break;
        const std::string line = message.substr(line_begin, line_end - line_begin);
        size_t colon = line.find(':');
        if (std::string::npos == colon || 0 == colon) return http_expectation_malformed;
        if ("expect" == http_lower(line.substr(0, colon))) {
            found = true;
            const std::string value = line.substr(colon + 1);
            size_t begin = 0;
            bool quoted = false, escaped = false;
            for (size_t i = 0; i <= value.size(); ++i) {
                const bool end = (i == value.size());
                const char ch = end ? 0 : value[i];
                if (quoted) {
                    if (escaped)
                        escaped = false;
                    else if (92 == ch)
                        escaped = true;
                    else if (34 == ch)
                        quoted = false;
                    else if (end)
                        return http_expectation_malformed;
                } else if (34 == ch) {
                    quoted = true;
                } else if (44 == ch || end) {
                    bool supported = false;
                    if (false == http_expect_item(value.substr(begin, i - begin), &supported)) return http_expectation_malformed;
                    if (false == supported) unsupported = true;
                    begin = i + 1;
                }
            }
            if (quoted || escaped) return http_expectation_malformed;
        }
        line_begin = line_end + 2;
    }
    if (false == found) return http_expectation_none;
    return unsupported ? http_expectation_unsupported : http_expectation_continue;
}

static bool http_has_ambiguous_framing(const char* bytes, size_t size) {
    if (nullptr == bytes || 0 == size) {
        return false;
    }

    const std::string message(bytes, size);
    const size_t header_end = message.find("\r\n\r\n");
    if (std::string::npos == header_end) {
        return false;
    }

    size_t line_begin = message.find("\r\n");
    if (std::string::npos == line_begin || line_begin > header_end) {
        return false;
    }
    line_begin += 2;

    bool has_content_length = false;
    bool has_transfer_encoding = false;
    while (line_begin < header_end) {
        const size_t line_end = message.find("\r\n", line_begin);
        if (std::string::npos == line_end || line_end > header_end) {
            return false;
        }
        if (line_end == line_begin) {
            break;
        }

        const std::string line = message.substr(line_begin, line_end - line_begin);
        const size_t colon = line.find(':');
        if (std::string::npos == colon || 0 == colon) {
            return false;
        }

        const std::string field_name = http_lower(line.substr(0, colon));
        has_content_length = has_content_length || ("content-length" == field_name);
        has_transfer_encoding = has_transfer_encoding || ("transfer-encoding" == field_name);
        line_begin = line_end + 2;
    }

    return has_content_length && has_transfer_encoding;
}

static return_t http_control_send_failed(network_session* session, return_t failure) {
    if (nullptr != session) {
        /* The Network Server settles this marker after the current callback. */
        session->queue_abort();
    }
    return failure;
}

static return_t http_send_rejection(network_session* session, int status) {
    if (nullptr == session) return errorcode_t::invalid_parameter;
    const char* bytes = (417 == status) ? "HTTP/1.1 417 Expectation Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                        : "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    return_t ret = session->send(bytes, std::strlen(bytes));
    if (errorcode_t::success != ret) return http_control_send_failed(session, ret);
    ret = session->queue_close_after_flush();
    if (errorcode_t::success != ret) return http_control_send_failed(session, ret);
    ret = session->send("", 0);
    if (errorcode_t::success != ret) return http_control_send_failed(session, ret);
    return ret;
}

}  // namespace

http_server::http_server(server_socket_adapter* adapter) : _server_socket_adapter(adapter), _user_context(nullptr) {
    if (nullptr == adapter) {
        throw exception(errorcode_t::not_specified);
    }
    get_server_socket_adapter()->addref();
    get_http_router().set_owner(this);
    get_http_protocol().set_constraints(protocol_constraints_t::protocol_packet_size, 1 << 12);  // constraints maximum packet size to 4KB
}

http_server::~http_server() { shutdown(); }

return_t http_server::start() {
    return_t ret = errorcode_t::success;
    uint16 producers = get_server_conf().get(netserver_config_t::serverconf_concurrent_network);
    uint16 consumers = get_server_conf().get(netserver_config_t::serverconf_concurrent_consume);
    for (network_multiplexer_context_t* handle : _http_handles) {
        ret = get_network_server().consumer_loop_run(handle, consumers);
        if (errorcode_t::success != ret) {
            break;
        }
        ret = get_network_server().event_loop_run(handle, producers);
        if (errorcode_t::success != ret) {
            break;
        }
    }
    /* Successfully created worker groups are retained; a later start() resumes additively. */
    return ret;
}

return_t http_server::stop() {
    /*
     * Stop is the terminal shutdown of the active HTTP runtime handles.
     * network_server::close() owns the ordered shutdown sequence: it retires
     * Sessions, drains pending IOCP completions while producer dispatchers are
     * still alive, and only then joins producer and consumer threads.
     * Breaking the event loops here first would stop the IOCP dispatchers before
     * close() can drain their outstanding completions.
     */
    return shutdown_server();
}

return_t http_server::accept_handler(socket_t socket, sockaddr_storage_t* client_addr, CALLBACK_CONTROL* control, void* parameter) {
    return_t ret = errorcode_t::success;
    if (control) {
        http_server* server = (http_server*)parameter;
        bool result = false;
        server->get_ipaddr_acl().determine(client_addr, result);
        *control = result ? CONTINUE_CONTROL : STOP_CONTROL;
    }
    return ret;
}

return_t http_server::startup(uint32 scheme, const std::string& server_cert, const std::string& server_key, const std::string& cipher_list, int verify_peer) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto adapter = get_server_socket_adapter();
        if (nullptr == adapter) {
            ret = errorcode_t::not_specified;
            __leave2;
        }
        ret = adapter->startup(scheme, server_cert, server_key, cipher_list, verify_peer);
    }
    __finally2 {}
    return ret;
}

return_t http_server::shutdown(uint32 scheme) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto adapter = get_server_socket_adapter();
        if (nullptr == adapter) {
            ret = errorcode_t::not_specified;
            __leave2;
        }
        ret = adapter->shutdown(scheme);
    }
    __finally2 {}
    return ret;
}

return_t http_server::startup_server(http_service_t service, uint16 family, uint16 port, http_server_handler_t handler, void* user_context) {
    return_t ret = errorcode_t::success;
    network_multiplexer_context_t* handle = nullptr;
    server_socket* socket = nullptr;

    __try2 {
        if (nullptr == handler) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        _consumer = handler;
        _user_context = user_context;

        switch (service) {
            case service_http:
                socket = get_server_socket_adapter()->get_server_socket(socket_scheme_tcp);
                break;
            case service_http3:
                socket = get_server_socket_adapter()->get_server_socket(socket_scheme_quic);
                break;
            case service_https:
            default:
                socket = get_server_socket_adapter()->get_server_socket(socket_scheme_tls);
                break;
        }

        if (nullptr == socket) {
            ret = errorcode_t::not_specified;
            __leave2;
        }

        ret = get_network_server().open(&handle, family, port, socket, &get_server_conf(), &consume_routine, this);
        if (errorcode_t::success != ret) {
            __leave2;
        }
        get_network_server().set_accept_control_handler(handle, accept_handler);
        get_network_server().add_protocol(handle, &get_http_protocol());

        uint16 enable_h2 = get_server_conf().get(netserver_config_t::serverconf_enable_h2);
        if (enable_h2) {
            get_network_server().add_protocol(handle, &get_http2_protocol());
        }

        _http_handles.push_back(handle);
    }
    __finally2 {}
    return ret;
}

return_t http_server::shutdown_server() {
    return_t ret = errorcode_t::success;
    for (network_multiplexer_context_t* handle : _http_handles) {
        get_network_server().close(handle);
    }
    _http_handles.clear();
    return ret;
}

void http_server::shutdown() {
    shutdown_server();
    shutdown(socket_scheme_tcp);
    shutdown(socket_scheme_tls);
    shutdown(socket_scheme_quic);
    get_server_socket_adapter()->release();
}

return_t http_server::consume_routine(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* server_context) {
    http_server* server = (http_server*)server_context;
    return server->consume(type, data_count, data_array, callback_control, server->_user_context);
}

return_t http_server::consume(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* user_context) {
    return_t ret = errorcode_t::success;
    http_request request;
    http_request* h2request = nullptr;

    if (multiplexer_event_type_t::mux_protocol_header == type) {
        if (nullptr == data_array || data_count <= 3 || nullptr == data_array[3]) {
            return errorcode_t::invalid_parameter;
        }

        /*
         * The Protocol parser reports a call-local header-ready event for every
         * HTTP/1.1 Expect field while its framed body is incomplete. Classify
         * the original accumulated bytes here so unsupported and malformed
         * expectations receive a final 417 / 400 instead of waiting forever.
         */
        network_session* session = reinterpret_cast<network_session*>(data_array[3]);
        basic_stream request_buffer;
        ret = session->getnetwork_stream()->get_read_queue().copy_to(&request_buffer);
        if (errorcode_t::success != ret) {
            return ret;
        }

        if (http_has_ambiguous_framing(request_buffer.c_str(), request_buffer.size())) {
            return http_send_rejection(session, 400);
        }

        const http_expectation_result_t expectation = http_classify_expectation(request_buffer.c_str(), request_buffer.size());
        if (http_expectation_unsupported == expectation) {
            return http_send_rejection(session, 417);
        }
        if (http_expectation_malformed == expectation) {
            return http_send_rejection(session, 400);
        }
        if (http_expectation_none == expectation) {
            return errorcode_t::success;
        }

        static const char expect_marker[] = "http1.expect_continue.pending";
        network_session_data* session_data = session->get_session_data();
        ret = session_data->set(expect_marker, "1", key_value_mode_t::kv_keep);
        if (errorcode_t::already_exist == ret) {
            return errorcode_t::success;
        }
        if (errorcode_t::success != ret) {
            return ret;
        }

        static const char continue_response[] = "HTTP/1.1 100 Continue\r\n\r\n";
        ret = session->send(continue_response, sizeof(continue_response) - 1);
        if (errorcode_t::success != ret) {
            session_data->remove(expect_marker);
            return http_control_send_failed(session, ret);
        }
        return ret;
    }

    void* dispatch_data[5] = {data_array[0], data_array[1], data_array[2], data_array[3], nullptr};
    char* buf = (char*)data_array[1];
    size_t bufsize = (size_t)data_array[2];

#if defined DEBUG
    if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
        trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_consume, [&](basic_stream& dbs) -> void {
            netsocket_t* session_socket = (netsocket_t*)data_array[0];  // mux_tryconnect can be nullptr
            switch (type) {
                case mux_connect: {
                    socket_t clisock = session_socket->get_event_socket();
                    dbs.printf("connect %i\n", clisock);
                } break;
                case mux_read: {
                    socket_t clisock = session_socket->get_event_socket();
                    dbs.printf("read %i\n", clisock);
                    byte_t* buf = (byte_t*)data_array[1];
                    size_t bufsize = (size_t)data_array[2];
                    dump_memory((byte_t*)buf, bufsize, &dbs, 16, 2, 0, dump_memory_flag_t::dump_notrunc);
                } break;
                case mux_disconnect: {
                    socket_t clisock = session_socket->get_event_socket();
                    dbs.printf("disconnect %i\n", clisock);
                } break;
                default:
                    break;
            }
        });
    }
#endif

    if (mux_read == type || mux_dgram == type) {
        if (errorcode_t::success == get_http_protocol().is_kind_of(buf, bufsize)) {  // HTTP/1.1
            network_session* session = reinterpret_cast<network_session*>(data_array[3]);
            if (mux_read == type) {
                const http_expectation_result_t expectation = http_classify_expectation(buf, bufsize);
                if (http_expectation_unsupported == expectation) {
                    ret = http_send_rejection(session, 417);
                } else if (http_expectation_malformed == expectation) {
                    ret = http_send_rejection(session, 400);
                } else {
                    ret = request.open(buf, bufsize);
                    if (errorcode_t::success == ret) {
                        dispatch_data[4] = &request;
                    }
                }

                /*
                 * Retire the one-shot 100 marker when the complete TCP request
                 * reaches the application boundary, whether accepted or rejected.
                 */
                if (nullptr != session) {
                    session->get_session_data()->remove("http1.expect_continue.pending");
                }
            } else {
                ret = request.open(buf, bufsize);
                if (errorcode_t::success == ret) {
                    dispatch_data[4] = &request;
                }
            }
        } else if (get_server_conf().get(netserver_config_t::serverconf_enable_h2)) {
            network_session* session = (network_session*)data_array[3];
            if (session) {
                http2_session* h2state = static_cast<http2_session*>(session->get_protocol_extstate(&get_http2_protocol()));
                if (h2state) {
                    binary_t bin_resp;
                    get_http2_protocol().consume(h2state, reinterpret_cast<const byte_t*>(buf), bufsize, &h2request, bin_resp);
                    if (false == bin_resp.empty()) {
                        session->send(bin_resp.data(), bin_resp.size());
                    }
                }
            }
            dispatch_data[4] = h2request;
        }
    }

    /**
     * HTTP/1.1 dispatch_data[4] not nullptr
     * HTTP/2   dispatch_data[4] can be nullptr - if END_HEADERS, END_STREAM is not set
     */
    if (dispatch_data[4]) {
        ret = _consumer(type, RTL_NUMBER_OF(dispatch_data), dispatch_data, callback_control, user_context);
    }

    if (h2request) {
        h2request->release();
    }

    return ret;
}

network_server& http_server::get_network_server() { return _server; }

server_conf& http_server::get_server_conf() { return _conf; }

skey_value& http_server::get_http_conf() { return _httpconf; }

http_protocol& http_server::get_http_protocol() { return _protocol; }

http2_protocol& http_server::get_http2_protocol() { return _protocol2; }

http_router& http_server::get_http_router() { return _router; }

ipaddr_acl& http_server::get_ipaddr_acl() { return _acl; }

server_socket_adapter* http_server::get_server_socket_adapter() { return _server_socket_adapter; }

}  // namespace net
}  // namespace hotplace
