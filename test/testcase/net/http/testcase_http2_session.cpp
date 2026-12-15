/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_http2_session.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/2 server-session field accumulation and connection-error tests.
 */

#include <hotplace/test/testcase/net/sample.hpp>
#include <vector>

void test_http2_repeated_fields() {
    _test_case.begin("HTTP/2 repeated field lines");

    hpack_stream hp;
    hpack_dynamic_table dyntable;
    hp.set_dyntable(&dyntable)
        .set_encode_flags(hpack_indexing | hpack_huffman)
        .encode_header(":method", "GET")
        .encode_header(":scheme", "https")
        .encode_header(":path", "/repeated")
        .encode_header(":authority", "example.com")
        .encode_header("x-repeat", "one")
        .encode_header("x-repeat", "two")
        .encode_header("cookie", "a=1")
        .encode_header("cookie", "b=2");

    http2_frame_headers headers;
    headers.set_flags(h2_flag_end_headers | h2_flag_end_stream).set_stream_id(1);
    headers.set_fragment(hp.get_binary());

    binary_t frame;
    headers.write(frame);

    http2_session session;
    http_request* request = nullptr;
    binary_t response;
    return_t ret = session.consume(frame.data(), frame.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "session.consume");
    _test_case.assert(nullptr != request, __FUNCTION__, "completed request");

    if (request) {
        const auto repeated = request->get_http_header().get_all("x-repeat");
        _test_case.assert(2 == repeated.size(), __FUNCTION__, "HEADERS preserves repeated field lines");
        if (2 == repeated.size()) {
            _test_case.assert(("one" == repeated[0]) && ("two" == repeated[1]), __FUNCTION__, "HEADERS preserves occurrence order");
        }

        const auto cookies = request->get_http_header().get_all("cookie");
        _test_case.assert(2 == cookies.size(), __FUNCTION__, "Cookie source field lines remain available");
        _test_case.assert("a=1; b=2" == request->get_http_header().get("cookie"), __FUNCTION__, "HTTP/2 Cookie values are combined with semicolon");

        request->release();
    }
}

void test_http2_continuation_repeated_fields() {
    _test_case.begin("HTTP/2 CONTINUATION repeated field lines");

    hpack_stream hp;
    hpack_dynamic_table dyntable;
    hp.set_dyntable(&dyntable)
        .set_encode_flags(hpack_indexing | hpack_huffman)
        .encode_header(":method", "GET")
        .encode_header(":scheme", "https")
        .encode_header(":path", "/continuation")
        .encode_header(":authority", "example.com");

    binary_t headers_fragment = hp.get_binary();
    hp.get_binary().clear();
    hp.encode_header("x-repeat", "one").encode_header("x-repeat", "two");
    binary_t continuation_fragment = hp.get_binary();

    http2_frame_headers headers;
    headers.set_flags(h2_flag_end_stream).set_stream_id(3);
    headers.set_fragment(headers_fragment);

    http2_frame_continuation continuation;
    continuation.set_flags(h2_flag_end_headers).set_stream_id(3);
    continuation.set_fragment(continuation_fragment);

    binary_t headers_bytes;
    binary_t continuation_bytes;
    headers.write(headers_bytes);
    continuation.write(continuation_bytes);

    http2_session session;
    http_request* request = nullptr;
    binary_t response;
    return_t ret = session.consume(headers_bytes.data(), headers_bytes.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "consume HEADERS fragment");
    _test_case.assert(nullptr == request, __FUNCTION__, "wait for END_HEADERS");

    ret = session.consume(continuation_bytes.data(), continuation_bytes.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "consume CONTINUATION fragment");
    _test_case.assert(nullptr != request, __FUNCTION__, "complete request after CONTINUATION");

    if (request) {
        const auto repeated = request->get_http_header().get_all("x-repeat");
        _test_case.assert(2 == repeated.size(), __FUNCTION__, "CONTINUATION preserves repeated field lines");
        if (2 == repeated.size()) {
            _test_case.assert(("one" == repeated[0]) && ("two" == repeated[1]), __FUNCTION__, "CONTINUATION preserves occurrence order");
        }
        request->release();
    }
}

static void verify_http2_form_body_content_type(const char* first_content_type, const char* second_content_type, const char* expected_query, const char* case_name) {
    hpack_stream hp;
    hpack_dynamic_table encode_table;
    hp.set_dyntable(&encode_table)
        .set_encode_flags(hpack_wo_indexing | hpack_huffman)
        .encode_header(":method", "POST")
        .encode_header(":scheme", "https")
        .encode_header(":path", "/form")
        .encode_header(":authority", "example.com")
        .encode_header("content-type", first_content_type);
    if (nullptr != second_content_type) {
        hp.encode_header("content-type", second_content_type);
    }

    http2_frame_headers headers;
    headers.set_flags(h2_flag_end_headers).set_stream_id(1);
    headers.set_fragment(hp.get_binary());

    binary_t headers_bytes;
    headers.write(headers_bytes);

    http2_session session;
    http_request* request = nullptr;
    binary_t response;
    return_t ret = session.consume(headers_bytes.data(), headers_bytes.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "%s.headers", case_name);
    _test_case.assert(nullptr == request, __FUNCTION__, "%s.wait_for_data", case_name);

    http2_frame_data data;
    data.set_flags(h2_flag_end_stream).set_stream_id(1);
    data.set_data(to_binary("client_id=case"));
    binary_t data_bytes;
    data.write(data_bytes);

    ret = session.consume(data_bytes.data(), data_bytes.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "%s.data", case_name);
    _test_case.assert(nullptr != request, __FUNCTION__, "%s.completed_request", case_name);

    if (request) {
        const auto content_types = request->get_http_header().get_all("content-type");
        const size_t expected_count = (nullptr == second_content_type) ? 1 : 2;
        _test_case.assert(expected_count == content_types.size(), __FUNCTION__, "%s.content_type_occurrences", case_name);
        if (1 == content_types.size()) {
            _test_case.assert("application/x-www-form-urlencoded" == content_types[0], __FUNCTION__, "%s.content_type_value", case_name);
        } else if (2 == content_types.size()) {
            _test_case.assert(("text/plain" == content_types[0]) && ("application/x-www-form-urlencoded" == content_types[1]), __FUNCTION__, "%s.content_type_order",
                              case_name);
        }
        const char* query = request->get_http_uri().get_query();
        const std::string actual_query = (nullptr != query) ? query : "";
        _test_case.assert(expected_query == actual_query, __FUNCTION__, "%s.form_query", case_name);
        if (nullptr == second_content_type) {
            std::string client_id;
            const return_t query_ret = request->get_http_uri().query("client_id", client_id);
            _test_case.assert(errorcode_t::success == query_ret, __FUNCTION__, "%s.form_query_parameter", case_name);
            _test_case.assert("case" == client_id, __FUNCTION__, "%s.form_query_parameter_value", case_name);
        } else {
            _test_case.assert(0 == request->get_http_uri().countof_query(), __FUNCTION__, "%s.no_form_query_parameters", case_name);
        }
        _test_case.assert("client_id=case" == request->get_content(), __FUNCTION__, "%s.body_preserved", case_name);
        request->release();
    }
}

void test_http2_content_type_field_cardinality_controls_form_decoding() {
    _test_case.begin("HTTP/2 Content-Type field cardinality controls form decoding");

    verify_http2_form_body_content_type("application/x-www-form-urlencoded", nullptr, "client_id=case", "single");
    verify_http2_form_body_content_type("text/plain", "application/x-www-form-urlencoded", "", "repeated");
}

void test_http_uri_set_query_replaces_raw_and_parsed_state() {
    _test_case.begin("HTTP URI set_query replaces raw and parsed query state");

    http_uri uri;
    return_t ret = uri.open("/form?old=value");
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "uri.open");
    ret = uri.set_query("client_id=case");
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "uri.set_query");

    const char* query = uri.get_query();
    _test_case.assert((nullptr != query) && ("client_id=case" == std::string(query)), __FUNCTION__, "uri.raw_query_replaced");
    _test_case.assert(1 == uri.countof_query(), __FUNCTION__, "uri.query_parameter_count_replaced");

    std::string client_id;
    ret = uri.query("client_id", client_id);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "uri.query_parameter");
    _test_case.assert("case" == client_id, __FUNCTION__, "uri.query_parameter_value");
}

void test_http2_response_repeated_set_cookie_fields() {
    _test_case.begin("HTTP/2 response preserves repeated Set-Cookie fields");

    hpack_dynamic_table encode_table;
    http_request request;
    request.set_hpack_dyntable(&encode_table).set_version(2).set_stream_id(1);

    http_response response(&request);
    response.compose(200, "text/plain", "ok");
    response.get_http_header().append("set-cookie", "a=1").append("set-cookie", "b=2");

    binary_t wire;
    response.get_response_h2(wire);
    _test_case.assert(9 <= wire.size(), __FUNCTION__, "response.headers_frame_present");

    if (9 <= wire.size()) {
        const size_t payload_size = (static_cast<size_t>(wire[0]) << 16) | (static_cast<size_t>(wire[1]) << 8) | static_cast<size_t>(wire[2]);
        const size_t frame_size = 9 + payload_size;
        _test_case.assert(frame_size <= wire.size(), __FUNCTION__, "response.headers_frame_complete");
        if (frame_size <= wire.size()) {
            hpack_dynamic_table decode_table;
            http2_frame_headers headers;
            headers.set_hpack_dyntable(&decode_table);
            size_t pos = 0;
            return_t ret = headers.read(wire.data(), frame_size, pos);
            _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "response.headers_frame_parse");
            _test_case.assert(frame_size == pos, __FUNCTION__, "response.headers_frame_consumed");

            std::vector<std::string> cookies;
            headers.read_compressed_header(headers.get_fragment(), [&cookies](const std::string& name, const std::string& value) {
                if ("set-cookie" == name) {
                    cookies.push_back(value);
                }
            });
            _test_case.assert(2 == cookies.size(), __FUNCTION__, "response.set_cookie_occurrences");
            if (2 == cookies.size()) {
                _test_case.assert(("a=1" == cookies[0]) && ("b=2" == cookies[1]), __FUNCTION__, "response.set_cookie_order");
            }
        }
    }
}

void test_http2_push_promise_client_sender_rejected() {
    _test_case.begin("HTTP/2 server rejects client PUSH_PROMISE with GOAWAY PROTOCOL_ERROR");

    hpack_stream hp;
    hpack_dynamic_table dyntable;
    hp.set_dyntable(&dyntable)
        .set_encode_flags(hpack_indexing | hpack_huffman)
        .encode_header(":method", "GET")
        .encode_header(":scheme", "https")
        .encode_header(":path", "/parent")
        .encode_header(":authority", "example.com");

    http2_frame_headers parent_headers;
    parent_headers.set_flags(h2_flag_end_headers).set_stream_id(5);
    parent_headers.set_fragment(hp.get_binary());

    hp.get_binary().clear();
    hp.encode_header(":method", "GET").encode_header(":scheme", "https").encode_header(":path", "/later").encode_header(":authority", "example.com");

    http2_frame_headers later_headers;
    later_headers.set_flags(h2_flag_end_headers).set_stream_id(7);
    later_headers.set_fragment(hp.get_binary());

    // The server rejects the frame type before inspecting its promised field block.
    http2_frame_push_promise push_promise;
    push_promise.set_flags(h2_flag_end_headers).set_stream_id(5);

    binary_t parent_headers_bytes;
    binary_t later_headers_bytes;
    binary_t push_promise_bytes;
    parent_headers.write(parent_headers_bytes);
    later_headers.write(later_headers_bytes);
    push_promise.write(push_promise_bytes);

    // PUSH_PROMISE carries a four-byte promised stream identifier after the frame header.
    // The current frame builder exposes the fragment but no promised-id setter.
    _test_case.assert(13 <= push_promise_bytes.size(), __FUNCTION__, "PUSH_PROMISE includes promised stream identifier");
    if (13 <= push_promise_bytes.size()) {
        push_promise_bytes[9] = 0;
        push_promise_bytes[10] = 0;
        push_promise_bytes[11] = 0;
        push_promise_bytes[12] = 7;
    }

    http2_session session;
    http_request* request = nullptr;
    binary_t response;
    return_t ret = session.consume(parent_headers_bytes.data(), parent_headers_bytes.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "consume parent HEADERS");
    _test_case.assert(nullptr == request, __FUNCTION__, "parent request remains incomplete");

    ret = session.consume(later_headers_bytes.data(), later_headers_bytes.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "consume higher-numbered request HEADERS");
    _test_case.assert(nullptr == request, __FUNCTION__, "higher-numbered request remains incomplete");

    ret = session.consume(push_promise_bytes.data(), push_promise_bytes.size(), &request, response);
    _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "client PUSH_PROMISE is rejected");
    _test_case.assert(nullptr == request, __FUNCTION__, "invalid frame does not publish an application request");

    const binary_t expected_goaway = base16_decode_rfc("00 00 08 07 00 00 00 00 00 00 00 00 07 00 00 00 01");
    _test_case.assert(expected_goaway == response, __FUNCTION__, "GOAWAY carries highest processed stream 7 and PROTOCOL_ERROR");
}

void testcase_http2_session() {
    test_http2_repeated_fields();
    test_http2_continuation_repeated_fields();
    test_http2_content_type_field_cardinality_controls_form_decoding();
    test_http_uri_set_query_replaces_raw_and_parsed_state();
    test_http2_response_repeated_set_cookie_fields();
    test_http2_push_promise_client_sender_rejected();
}
