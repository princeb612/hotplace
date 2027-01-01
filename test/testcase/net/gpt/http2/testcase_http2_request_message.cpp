/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_http2_request_message.cpp
 * @desc   HTTP/2 inbound request authority, Content-Length, and trailer semantics.
 *
 * Scenario progression:
 *   1. Validate URI scheme, required authority, Host consistency, CONNECT port, and OPTIONS * target shape.
 *   2. Assemble request headers and DATA frames into independent stream state.
 *   3. Validate Content-Length against the accumulated DATA payload.
 *   4. Reject underflow, overflow, and invalid length metadata at END_STREAM.
 *   5. Preserve trailer fields while completing a request.
 *   6. Interleave GET and POST streams to verify stream isolation with a
 *      connection-shared HPACK table.
 *   7. Ensure diagnostic frame dumps do not mutate live HPACK state.
 *
 * Each block creates a fresh HTTP/2 Session and its own frame/HPACK fixtures.
 * The shared Protocol object is stateless; connection state remains in Session.
 */

#include <hotplace/test/testcase/net/sample.hpp>

#include "http2_frame_test_support.hpp"

namespace {

using header_field_t = std::pair<std::string, std::string>;

binary_t make_http2_headers(uint32 stream_id, uint8 flags, hpack_dynamic_table& table, const std::vector<header_field_t>& fields) {
    hpack_stream encoder;
    encoder.set_dyntable(&table).set_encode_flags(hpack_indexing | hpack_huffman);
    for (const auto& field : fields) {
        encoder.encode_header(field.first, field.second);
    }

    http2_frame_headers frame;
    frame.set_stream_id(stream_id);
    frame.set_flags(flags);
    frame.set_fragment(encoder.get_binary());
    frame.set_hpack_dyntable(&table);

    binary_t wire;
    frame.write(wire);
    return wire;
}

binary_t make_http2_data(uint32 stream_id, uint8 flags, const char* data, size_t size) {
    http2_frame_data frame;
    frame.set_stream_id(stream_id);
    frame.set_flags(flags);
    frame.set_data(data, size);

    binary_t wire;
    frame.write(wire);
    return wire;
}

bool consume_http2_frame(http2_session& session, const binary_t& wire, http_request** request, binary_t& response) {
    // The protocol interpreter is shared and stateless; connection state belongs to the session.
    static http2_protocol protocol;
    return errorcode_t::success == protocol.consume(&session, wire.data(), wire.size(), request, response);
}

bool is_only_window_updates(const binary_t& response, size_t expected_count) {
    size_t count = 0;
    const bool parsed = hotplace::test::net::http2::for_each_frame(response, [&count](http2_frame* frame) -> bool {
        if (h2_frame_t::h2_frame_window_update != frame->get_type()) {
            return false;
        }
        ++count;
        return true;
    });
    return parsed && (count == expected_count);
}

bool is_protocol_error_reset(const binary_t& response, uint32 stream_id) {
    bool found = false;
    const bool parsed = hotplace::test::net::http2::for_each_frame(response, [&found, stream_id](http2_frame* frame) -> bool {
        if (h2_frame_t::h2_frame_window_update == frame->get_type()) {
            return true;
        }
        if (h2_frame_t::h2_frame_rst_stream != frame->get_type()) {
            return false;
        }

        auto reset = static_cast<http2_frame_rst_stream*>(frame);
        if (found || (stream_id != frame->get_stream_id()) || (h2_protocol_error != reset->get_errorcode())) {
            return false;
        }
        found = true;
        return true;
    });
    return parsed && found;
}

void release_request(http_request*& request) {
    if (request) {
        request->release();
        request = nullptr;
    }
}

void test_http2_authority_consistency() {
    _test_case.begin("HTTP/2 Host and :authority consistency");

    const auto check_request = [](const std::vector<header_field_t>& fields, bool expected_valid) -> bool {
        http2_session session;
        hpack_dynamic_table table;
        binary_t response;
        http_request* request = nullptr;
        const auto headers = make_http2_headers(1, h2_flag_end_headers | h2_flag_end_stream, table, fields);
        const bool consumed = consume_http2_frame(session, headers, &request, response);
        const bool accepted = (nullptr != request) && response.empty();
        const bool rejected = (nullptr == request) && is_protocol_error_reset(response, 1);
        release_request(request);
        return consumed && (expected_valid ? accepted : rejected);
    };

    const std::vector<header_field_t> common = {{":method", "GET"}, {":scheme", "https"}, {":path", "/"}};
    auto fields = common;
    fields.emplace_back(":authority", "Example.Test");
    fields.emplace_back("host", "example.test");
    _test_case.test(check_request(fields, true) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "Host and :authority compare host names case-insensitively");

    fields = common;
    fields.emplace_back(":authority", "example.test:443");
    fields.emplace_back("host", "EXAMPLE.TEST");
    _test_case.test(check_request(fields, true) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "HTTPS default port is equivalent to an omitted port");

    fields = {{":method", "GET"}, {":scheme", "http"}, {":path", "/"}};
    fields.emplace_back(":authority", "example.test:80");
    fields.emplace_back("host", "example.test");
    _test_case.test(check_request(fields, true) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "HTTP default port is equivalent to an omitted port");

    fields = common;
    fields.emplace_back(":authority", "example.test:8443");
    fields.emplace_back("host", "example.test:8443");
    _test_case.test(check_request(fields, true) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "equal non-default ports remain equivalent");

    fields = common;
    fields.emplace_back(":authority", "example.test");
    fields.emplace_back("host", "other.test");
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "a different Host entity is rejected before request publication");

    fields = common;
    fields.emplace_back(":authority", "example.test:8443");
    fields.emplace_back("host", "example.test:9443");
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "a different non-default port is rejected");

    fields = common;
    fields.emplace_back(":authority", "%65xample.test");
    fields.emplace_back("host", "example.test");
    _test_case.test(check_request(fields, true) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "percent-encoded unreserved host characters are normalized");

    fields = common;
    fields.emplace_back(":authority", "[2001:db8::1]:443");
    fields.emplace_back("host", "[2001:0db8:0:0:0:0:0:1]");
    _test_case.test(check_request(fields, true) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "equivalent bracketed IPv6 literals compare by address");

    fields = common;
    fields.emplace_back(":authority", "[v1.example]");
    fields.emplace_back("host", "[V1.EXAMPLE]");
    _test_case.test(check_request(fields, true) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "IPvFuture literals are validated and compared case-insensitively");

    fields = common;
    fields.emplace_back(":authority", "example.test");
    _test_case.test(check_request(fields, true) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "Host may be absent when :authority supplies the target authority");

    fields = common;
    fields.emplace_back(":authority", "user@example.test");
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "userinfo is rejected in HTTP request authority");

    fields = {{":method", "GET"}, {":scheme", "ftp"}, {":path", "/"}};
    fields.emplace_back(":authority", "user@example.test");
    fields.emplace_back("host", "example.test");
    _test_case.test(check_request(fields, true) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "userinfo remains valid for a non-http URI scheme");

    fields = {{":method", "GET"}, {":scheme", "ftp"}, {":path", "/"}};
    fields.emplace_back(":authority", "example.test");
    fields.emplace_back("host", "user@example.test");
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "Host field syntax never permits userinfo");

    fields = common;
    fields.emplace_back(":authority", "example.test:not-a-port");
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "non-decimal authority port is rejected");

    fields = common;
    fields.emplace_back(":authority", "[2001:db8::zz]");
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "malformed bracketed IPv6 literal is rejected");

    fields = common;
    fields.emplace_back(":authority", "");
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "empty :authority is rejected");

    fields = common;
    fields.emplace_back(":authority", "example%GG.test");
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "malformed percent encoding in registered name is rejected");

    fields = common;
    fields.emplace_back(":authority", "example.test");
    fields.emplace_back("host", "example.test/path");
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "path delimiters are rejected in Host");

    fields = {{":method", "CONNECT"}, {":authority", "user@example.test:443"}};
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "CONNECT authority form rejects userinfo");

    fields = {{":method", "CONNECT"}, {":authority", "example.test"}};
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "CONNECT authority requires an explicit port");

    fields = {{":method", "CONNECT"}, {":authority", "example.test:"}};
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "CONNECT authority rejects an empty port");

    fields = {{":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {"host", "example.test"}};
    _test_case.test(check_request(fields, true) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "ordinary HTTPS request uses Host when :authority is absent");

    fields = {{":method", "GET"}, {":scheme", "http"}, {":path", "/"}, {"host", "example.test:80"}};
    _test_case.test(check_request(fields, true) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "ordinary HTTP request uses Host when :authority is absent");

    fields = {{":method", "GET"}, {":scheme", "https"}, {":path", "/"}};
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "ordinary HTTP request rejects missing Host and :authority");

    fields = {{":method", "GET"}, {":scheme", "custom"}, {":path", "/user@example.test"}};
    _test_case.test(check_request(fields, true) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "non-http URI scheme may carry a target without authority information");

    fields = {{":method", "GET"}, {":scheme", "1https"}, {":path", "/"}, {":authority", "example.test"}};
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "URI scheme must begin with an alphabetic character");

    fields = {{":method", "OPTIONS"}, {":scheme", "https"}, {":path", "*"}};
    _test_case.test(check_request(fields, true) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "asterisk-form OPTIONS omits :authority");

    fields = {{":method", "OPTIONS"}, {":scheme", "https"}, {":path", "*"}, {":authority", "example.test"}};
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "asterisk-form OPTIONS rejects :authority");

    fields = {{":method", "GET"}, {":scheme", "https"}, {":path", "*"}};
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "asterisk-form request target is restricted to OPTIONS");

    fields = {{":method", "CONNECT"}, {":authority", "example.test:443"}, {"host", "example.test:443"}};
    _test_case.test(check_request(fields, true) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "CONNECT authority and Host compare without a scheme default port");

    fields = {{":method", "CONNECT"}, {":authority", "example.test:443"}, {"host", "other.test:443"}};
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "CONNECT Host mismatch is rejected");

    fields = common;
    fields.emplace_back(":authority", "example.test");
    fields.emplace_back("host", "example.test");
    fields.emplace_back("host", "other.test");
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "duplicate Host fields are rejected");

    fields = {{":method", "M-SEARCH"}, {":scheme", "https"}, {":path", "/a;b=1/c:@!'()*+,~-._?q=a/b?c"}, {":authority", "example.test"}};
    _test_case.test(check_request(fields, true) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "method extension token and absolute-path query grammar accept permitted characters");

    fields = {{":method", "GET"}, {":scheme", "https"}, {":path", "//other.test/resource"}, {":authority", "example.test"}};
    _test_case.test(check_request(fields, true) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "absolute-path permits multiple leading slashes");

    fields = {{":method", "GET"}, {":scheme", "https"}, {":path", "/resource%2Fitem?next=%3F"}, {":authority", "example.test"}};
    _test_case.test(check_request(fields, true) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "valid percent-encoded path and query octets remain encoded");

    fields = {{":method", "GET"}, {":scheme", "https"}, {":path", "resource"}, {":authority", "example.test"}};
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "relative path is rejected as an HTTP request target");

    fields = {{":method", "GET"}, {":scheme", "https"}, {":path", "?q=value"}, {":authority", "example.test"}};
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "query without an absolute path is rejected");

    fields = {{":method", "GET"}, {":scheme", "https"}, {":path", "/resource#section"}, {":authority", "example.test"}};
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "fragment delimiter is rejected from the transmitted request target");

    fields = {{":method", "GET"}, {":scheme", "https"}, {":path", "/resource%2"}, {":authority", "example.test"}};
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "incomplete percent escape in path is rejected");

    fields = {{":method", "GET"}, {":scheme", "https"}, {":path", "/resource%GG"}, {":authority", "example.test"}};
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "non-hexadecimal percent escape in path is rejected");

    fields = {{":method", "GET"}, {":scheme", "https"}, {":path", "/resource name"}, {":authority", "example.test"}};
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "unescaped whitespace in request target is rejected");

    fields = {{":method", "GET"}, {":scheme", "https"}, {":path", "/resource\\name"}, {":authority", "example.test"}};
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "unescaped backslash in request target is rejected");

    fields = {{":method", "GET"}, {":scheme", "https"}, {":path", "/resource[1]"}, {":authority", "example.test"}};
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "unescaped brackets in request target are rejected");

    fields = {{":method", "GE/T"}, {":scheme", "https"}, {":path", "/"}, {":authority", "example.test"}};
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "method containing a delimiter is rejected by token grammar");

    fields = {{":method", std::string("G\xE9T", 3)}, {":scheme", "https"}, {":path", "/"}, {":authority", "example.test"}};
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "non-ASCII octets are rejected in method tokens");

    fields = {{":method", "GET"}, {":scheme", std::string("h\xE9ttps", 6)}, {":path", "/"}, {":authority", "example.test"}};
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "non-ASCII octets are rejected in URI schemes");

    fields = {{":method", "GET"}, {":scheme", "https"}, {":path", std::string("/x\xE9", 3)}, {":authority", "example.test"}};
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "non-ASCII octets are rejected in request paths");

    fields = {{":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {":authority", std::string("example.test:") + static_cast<char>(0xE9)}};
    _test_case.test(check_request(fields, false) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "non-ASCII octets are rejected in authority ports");
}

void test_http2_trailer_field_section_requirements() {
    _test_case.begin("HTTP/2 trailer field-section requirements");

    const auto check_trailer = [](const std::vector<header_field_t>& trailer_fields, uint8 trailer_flags) -> bool {
        http2_session session;
        hpack_dynamic_table table;
        binary_t response;
        http_request* request = nullptr;

        const auto initial = make_http2_headers(
            1, h2_flag_end_headers, table, {{":method", "POST"}, {":scheme", "https"}, {":path", "/trailers"}, {":authority", "example.test"}, {"content-length", "0"}});
        const bool initial_consumed = consume_http2_frame(session, initial, &request, response) && (nullptr == request) && response.empty();

        hpack_stream trailer_encoder;
        trailer_encoder.set_dyntable(&table).set_encode_flags(hpack_indexing | hpack_huffman);
        for (const auto& field : trailer_fields) {
            trailer_encoder.encode_header(field.first, field.second);
        }
        http2_frame_headers trailer_headers;
        trailer_headers.set_stream_id(1);
        trailer_headers.set_flags(trailer_flags);
        trailer_headers.set_fragment(trailer_encoder.get_binary());
        binary_t trailer_wire;
        const bool serialized = (errorcode_t::success == trailer_headers.write(trailer_wire));
        const bool trailer_consumed = serialized && consume_http2_frame(session, trailer_wire, &request, response);
        const bool rejected = (nullptr == request) && is_protocol_error_reset(response, 1);
        release_request(request);
        return initial_consumed && trailer_consumed && rejected;
    };

    _test_case.test(check_trailer({{"x-checksum", "ok"}}, h2_flag_end_headers) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "trailing HEADERS without END_STREAM produces stream PROTOCOL_ERROR");
    _test_case.test(check_trailer({{":path", "/late"}}, h2_flag_end_headers | h2_flag_end_stream) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "pseudo-header fields in trailers produce stream PROTOCOL_ERROR");
}

void test_http2_trailer_fields_remain_separate() {
    _test_case.begin("HTTP/2 trailer fields remain separate from request headers");

    http2_session session;
    hpack_dynamic_table table;
    binary_t response;
    http_request* request = nullptr;

    const auto initial = make_http2_headers(
        1, h2_flag_end_headers, table,
        {{":method", "POST"}, {":scheme", "https"}, {":path", "/trailer-isolation"}, {":authority", "example.test"}, {"host", "example.test"}, {"content-length", "0"}});
    const bool initial_consumed = consume_http2_frame(session, initial, &request, response) && (nullptr == request) && response.empty();

    hpack_stream trailer_encoder;
    trailer_encoder.set_dyntable(&table).set_encode_flags(hpack_indexing | hpack_huffman);
    trailer_encoder.encode_header("host", "other.test");
    trailer_encoder.encode_header("content-length", "999");
    trailer_encoder.encode_header("x-checksum", "ok");

    http2_frame_headers trailer_headers;
    trailer_headers.set_stream_id(1);
    trailer_headers.set_flags(h2_flag_end_headers | h2_flag_end_stream);
    trailer_headers.set_fragment(trailer_encoder.get_binary());
    binary_t trailer_wire;
    const bool serialized = (errorcode_t::success == trailer_headers.write(trailer_wire));
    const bool trailer_consumed = serialized && consume_http2_frame(session, trailer_wire, &request, response);

    const bool isolated = request && (request->get_http_header().get("host") == "example.test") && (request->get_http_header().get("content-length") == "0") &&
                          (request->get_trailer_header().get("host") == "other.test") && (request->get_trailer_header().get("content-length") == "999") &&
                          (request->get_trailer_header().get("x-checksum") == "ok");
    _test_case.test((initial_consumed && trailer_consumed && isolated) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "routing and message-framing fields received in trailers remain isolated and never overwrite initial headers");
    release_request(request);
}

void test_http2_request_content_length_and_trailers() {
    _test_case.begin("HTTP/2 request Content-Length and trailers");

    // 1. Content-Length: 0 completes at END_STREAM on the initial HEADERS.
    {
        http2_session session;
        hpack_dynamic_table table;
        binary_t response;
        http_request* request = nullptr;
        const auto headers = make_http2_headers(1, h2_flag_end_headers | h2_flag_end_stream, table,
                                                {{":method", "POST"}, {":scheme", "https"}, {":path", "/zero"}, {":authority", "example.test"}, {"content-length", "0"}});
        const bool consumed = consume_http2_frame(session, headers, &request, response);
        _test_case.test((consumed && request && request->get_content().empty() && response.empty()) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "zero-length request completes without DATA");
        release_request(request);
    }

    // 2. Matching Content-Length across multiple DATA frames.
    {
        http2_session session;
        hpack_dynamic_table table;
        binary_t response;
        http_request* request = nullptr;
        const auto headers = make_http2_headers(
            1, h2_flag_end_headers, table, {{":method", "POST"}, {":scheme", "https"}, {":path", "/multi"}, {":authority", "example.test"}, {"content-length", "5"}});
        consume_http2_frame(session, headers, &request, response);
        const auto first = make_http2_data(1, 0, "he", 2);
        consume_http2_frame(session, first, &request, response);
        const auto last = make_http2_data(1, h2_flag_end_stream, "llo", 3);
        const bool consumed = consume_http2_frame(session, last, &request, response);
        _test_case.test(
            (consumed && request && "hello" == request->get_content() && is_only_window_updates(response, 3)) ? errorcode_t::success : errorcode_t::invalid_parameter,
            __FUNCTION__, "Content-Length counts DATA content across frames");
        release_request(request);
    }

    // 3. Identical repeated Content-Length field occurrences are accepted.
    {
        http2_session session;
        hpack_dynamic_table table;
        binary_t response;
        http_request* request = nullptr;
        const auto headers = make_http2_headers(
            1, h2_flag_end_headers | h2_flag_end_stream, table,
            {{":method", "POST"}, {":scheme", "https"}, {":path", "/duplicate"}, {":authority", "example.test"}, {"content-length", "0"}, {"content-length", "00"}});
        const bool consumed = consume_http2_frame(session, headers, &request, response);
        _test_case.test((consumed && request && response.empty()) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "identical repeated Content-Length values are accepted");
        release_request(request);
    }

    // 4. Conflicting repeated Content-Length fields reset only the stream.
    {
        http2_session session;
        hpack_dynamic_table table;
        binary_t response;
        http_request* request = nullptr;
        const auto headers = make_http2_headers(
            1, h2_flag_end_headers, table,
            {{":method", "POST"}, {":scheme", "https"}, {":path", "/conflict"}, {":authority", "example.test"}, {"content-length", "1"}, {"content-length", "2"}});
        const bool consumed = consume_http2_frame(session, headers, &request, response);
        _test_case.test((consumed && nullptr == request && is_protocol_error_reset(response, 1)) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "conflicting Content-Length values produce stream PROTOCOL_ERROR");
    }

    // 5. A request without Content-Length remains valid.
    {
        http2_session session;
        hpack_dynamic_table table;
        binary_t response;
        http_request* request = nullptr;
        const auto headers =
            make_http2_headers(1, h2_flag_end_headers, table, {{":method", "POST"}, {":scheme", "https"}, {":path", "/no-length"}, {":authority", "example.test"}});
        consume_http2_frame(session, headers, &request, response);
        const auto data = make_http2_data(1, h2_flag_end_stream, "body", 4);
        const bool consumed = consume_http2_frame(session, data, &request, response);
        _test_case.test((consumed && request && "body" == request->get_content()) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "request without Content-Length is not length-checked");
        release_request(request);
    }

    // 6. Padded DATA counts only application content octets.
    {
        http2_session session;
        hpack_dynamic_table table;
        binary_t response;
        http_request* request = nullptr;
        const auto headers = make_http2_headers(
            1, h2_flag_end_headers, table, {{":method", "POST"}, {":scheme", "https"}, {":path", "/padded"}, {":authority", "example.test"}, {"content-length", "3"}});
        consume_http2_frame(session, headers, &request, response);
        binary_t padded = make_http2_data(1, h2_flag_end_stream, "abc", 3);
        padded[2] = 6;
        padded[4] = h2_flag_padded | h2_flag_end_stream;
        padded.insert(padded.end(), 2, 0);
        padded.insert(padded.begin() + 9, 1, 2);
        const bool consumed = consume_http2_frame(session, padded, &request, response);
        _test_case.test((consumed && request && "abc" == request->get_content()) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "DATA padding is excluded from Content-Length accounting");
        release_request(request);
    }

    // 7. Trailing HEADERS are exposed separately from initial request fields.
    {
        http2_session session;
        hpack_dynamic_table table;
        binary_t response;
        http_request* request = nullptr;
        const auto headers = make_http2_headers(
            1, h2_flag_end_headers, table,
            {{":method", "POST"}, {":scheme", "https"}, {":path", "/trailers"}, {":authority", "example.test"}, {"content-length", "3"}, {"x-initial", "one"}});
        consume_http2_frame(session, headers, &request, response);
        const auto data = make_http2_data(1, 0, "abc", 3);
        consume_http2_frame(session, data, &request, response);
        hpack_stream trailer_encoder;
        trailer_encoder.set_dyntable(&table).set_encode_flags(hpack_indexing | hpack_huffman).encode_header("x-checksum", "ok");
        http2_frame_headers trailer_headers;
        trailer_headers.set_stream_id(1);
        trailer_headers.set_flags(h2_flag_end_stream);
        trailer_headers.set_fragment(trailer_encoder.get_binary());
        binary_t trailer_head;
        trailer_headers.write(trailer_head);
        const bool header_consumed = consume_http2_frame(session, trailer_head, &request, response);
        const bool unpublished = (nullptr == request);

        trailer_encoder.get_binary().clear();
        trailer_encoder.encode_header("x-note", "end");
        http2_frame_continuation trailer_continuation;
        trailer_continuation.set_stream_id(1);
        trailer_continuation.set_flags(h2_flag_end_headers);
        trailer_continuation.set_fragment(trailer_encoder.get_binary());
        binary_t trailer_tail;
        trailer_continuation.write(trailer_tail);
        const bool continuation_consumed = consume_http2_frame(session, trailer_tail, &request, response);
        _test_case.test((header_consumed && unpublished && continuation_consumed && request && request->get_http_header().get("x-initial") == "one" &&
                         request->get_http_header().get("x-checksum").empty() && request->get_trailer_header().get("x-checksum") == "ok" &&
                         request->get_trailer_header().get("x-note") == "end")
                            ? errorcode_t::success
                            : errorcode_t::invalid_parameter,
                        __FUNCTION__, "trailing HEADERS and CONTINUATION remain separate and publish only at END_HEADERS");
        release_request(request);
    }

    // 8. A short body at END_STREAM is a stream error.
    {
        http2_session session;
        hpack_dynamic_table table;
        binary_t response;
        http_request* request = nullptr;
        const auto headers = make_http2_headers(
            1, h2_flag_end_headers, table, {{":method", "POST"}, {":scheme", "https"}, {":path", "/short"}, {":authority", "example.test"}, {"content-length", "4"}});
        consume_http2_frame(session, headers, &request, response);
        const auto data = make_http2_data(1, h2_flag_end_stream, "abc", 3);
        const bool consumed = consume_http2_frame(session, data, &request, response);
        _test_case.test((consumed && nullptr == request && is_protocol_error_reset(response, 1)) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "short body at END_STREAM produces stream PROTOCOL_ERROR");
    }

    // 9. An overlong body is rejected immediately and a later stream remains usable.
    {
        http2_session session;
        hpack_dynamic_table table;
        binary_t response;
        http_request* request = nullptr;
        const auto headers = make_http2_headers(1, h2_flag_end_headers, table,
                                                {{":method", "POST"}, {":scheme", "https"}, {":path", "/long"}, {":authority", "example.test"}, {"content-length", "2"}});
        consume_http2_frame(session, headers, &request, response);
        const auto data = make_http2_data(1, 0, "abc", 3);
        const bool rejected = consume_http2_frame(session, data, &request, response) && nullptr == request && is_protocol_error_reset(response, 1);
        response.clear();
        const auto later = make_http2_headers(3, h2_flag_end_headers | h2_flag_end_stream, table,
                                              {{":method", "GET"}, {":scheme", "https"}, {":path", "/later"}, {":authority", "example.test"}, {"content-length", "0"}});
        const bool later_ok = consume_http2_frame(session, later, &request, response) && request && std::string("/later") == request->get_http_uri().get_uri() &&
                              (session.get_hpack_dyntable() == table);
        _test_case.test((rejected && later_ok) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "overlong body resets one stream and preserves a later stream");
        release_request(request);
    }

    // 10. Malformed Content-Length is rejected before request publication.
    {
        http2_session session;
        hpack_dynamic_table table;
        binary_t response;
        http_request* request = nullptr;
        const auto headers =
            make_http2_headers(1, h2_flag_end_headers, table,
                               {{":method", "POST"}, {":scheme", "https"}, {":path", "/malformed"}, {":authority", "example.test"}, {"content-length", "3x"}});
        const bool consumed = consume_http2_frame(session, headers, &request, response);
        _test_case.test((consumed && nullptr == request && is_protocol_error_reset(response, 1)) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "malformed Content-Length produces stream PROTOCOL_ERROR");
    }

    // 11. HTTP/2 pseudo-header fields are singleton fields.
    {
        http2_session session;
        hpack_dynamic_table table;
        binary_t response;
        http_request* request = nullptr;
        const auto headers = make_http2_headers(1, h2_flag_end_headers | h2_flag_end_stream, table,
                                                {{":method", "GET"}, {":scheme", "https"}, {":path", "/first"}, {":path", "/second"}, {":authority", "example.test"}});
        const bool consumed = consume_http2_frame(session, headers, &request, response);
        _test_case.test((consumed && nullptr == request && is_protocol_error_reset(response, 1)) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "duplicate pseudo-header produces stream PROTOCOL_ERROR");
    }

    // 12. Interleaved stream 1 GET and stream 5 POST keep request state separate while sharing HPACK state.
    {
        http2_session session;
        hpack_dynamic_table encoder_table;
        binary_t response;
        http_request* request = nullptr;

        const auto get_headers = make_http2_headers(
            1, h2_flag_end_headers, encoder_table,
            {{":method", "GET"}, {":scheme", "https"}, {":path", "/get"}, {":authority", "example.test"}, {"x-route", "one"}, {"x-shared", "connection"}});
        const bool get_headers_consumed = consume_http2_frame(session, get_headers, &request, response) && nullptr == request;

        const auto post_headers = make_http2_headers(5, h2_flag_end_headers, encoder_table,
                                                     {{":method", "POST"},
                                                      {":scheme", "https"},
                                                      {":path", "/post"},
                                                      {":authority", "example.test"},
                                                      {"content-length", "4"},
                                                      {"x-route", "two"},
                                                      {"x-shared", "connection"}});
        const bool post_headers_consumed = consume_http2_frame(session, post_headers, &request, response) && nullptr == request;
        const bool header_table_synced = (session.get_hpack_dyntable() == encoder_table);

        const auto post_data = make_http2_data(5, h2_flag_end_stream, "post", 4);
        const bool post_completed = consume_http2_frame(session, post_data, &request, response) && request && ("POST" == request->get_method()) &&
                                    (std::string("/post") == request->get_http_uri().get_uri()) && ("post" == request->get_content()) &&
                                    ("two" == request->get_http_header().get("x-route"));
        http_request* post_request = request;
        request = nullptr;

        const auto get_end = make_http2_data(1, h2_flag_end_stream, "", 0);
        const bool get_completed = consume_http2_frame(session, get_end, &request, response) && request && ("GET" == request->get_method()) &&
                                   (std::string("/get") == request->get_http_uri().get_uri()) && request->get_content().empty() &&
                                   ("one" == request->get_http_header().get("x-route"));
        const bool requests_remain_independent = post_request && ("POST" == post_request->get_method()) &&
                                                 (std::string("/post") == post_request->get_http_uri().get_uri()) && ("post" == post_request->get_content());
        const bool table_synced = (session.get_hpack_dyntable() == encoder_table);

        _test_case.test((get_headers_consumed && post_headers_consumed && header_table_synced && post_completed && get_completed && requests_remain_independent &&
                         table_synced && is_only_window_updates(response, 1))
                            ? errorcode_t::success
                            : errorcode_t::invalid_parameter,
                        __FUNCTION__, "interleaved GET and POST streams retain isolated requests and a shared synchronized HPACK table");
        release_request(request);
        release_request(post_request);
    }

    // 13. Diagnostic frame dumps must not decode against or mutate the live HPACK table.
    {
        hpack_dynamic_table encoder_table;
        hpack_stream encoder;
        encoder.set_dyntable(&encoder_table).set_encode_flags(hpack_indexing | hpack_huffman).encode_header("x-dump", "value");

        hpack_dynamic_table decoder_table;
        http2_frame_headers frame;
        frame.set_hpack_dyntable(&decoder_table);
        frame.set_fragment(encoder.get_binary());
        basic_stream dump;
        frame.dump(&dump);

        _test_case.test((0 == decoder_table.get_entries()) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "diagnostic dump does not mutate connection-level HPACK state");
    }
}

}  // namespace

void testcase_http2_request_message() {
    test_http2_authority_consistency();
    test_http2_trailer_field_section_requirements();
    test_http2_trailer_fields_remain_separate();
    test_http2_request_content_length_and_trailers();
}
