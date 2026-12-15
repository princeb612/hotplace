/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http2_message.cpp
 * @author GPT
 * @desc   HTTP/2 request Content-Length accounting and trailer separation.
 *
 * Each scenario owns a fresh encoder table, session, stream ID, and frame sequence.
 * The encoder table is shared only inside a scenario so HPACK state follows that
 * scenario's initial and trailing field blocks.
 */
#include <hotplace/test/testcase/net/sample.hpp>

namespace {

static binary_t make_http2_headers_frame(hpack_stream& hp, uint32 stream_id, uint8 flags) {
    http2_frame_headers frame;
    frame.set_stream_id(stream_id);
    frame.set_flags(flags);
    frame.set_fragment(hp.get_binary());
    binary_t wire;
    frame.write(wire);
    return wire;
}

static binary_t make_http2_data_frame(uint32 stream_id, uint8 flags, const std::string& body) {
    http2_frame_data frame;
    frame.set_stream_id(stream_id);
    frame.set_flags(flags);
    frame.set_data(body.data(), body.size());
    binary_t wire;
    frame.write(wire);
    return wire;
}

static void encode_request_pseudo_headers(hpack_stream& hp, const std::string& path) {
    hp.encode_header(":method", "POST").encode_header(":scheme", "https").encode_header(":path", path).encode_header(":authority", "example.com");
}

static void assert_http2_protocol_reset(const binary_t& response, const char* case_name) {
    const binary_t expected = base16_decode_rfc("00 00 04 03 00 00 00 00 01 00 00 00 01");
    _test_case.assert(expected == response, __FUNCTION__, "%s.RST_STREAM_PROTOCOL_ERROR", case_name);
}

/**
 * @brief Accept a request whose declared Content-Length is zero.
 * @details Input: initial HEADERS carries Content-Length: 0 and END_STREAM.
 *          Procedure: consume that single frame. Expected: an empty request is
 *          published without DATA or RST_STREAM.
 */
static void test_http2_content_length_zero_body() {
    _test_case.begin("HTTP/2 Content-Length zero completes without DATA");
    hpack_stream hp;
    hpack_dynamic_table encode_table;
    hp.set_dyntable(&encode_table).set_encode_flags(hpack_wo_indexing | hpack_huffman);
    encode_request_pseudo_headers(hp, "/zero");
    hp.encode_header("content-length", "0");

    const binary_t headers = make_http2_headers_frame(hp, 1, h2_flag_end_headers | h2_flag_end_stream);
    http2_session session;
    http_request* request = nullptr;
    binary_t response;
    const return_t ret = session.consume(headers.data(), headers.size(), &request, response);

    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "session.consume");
    _test_case.assert(nullptr != request, __FUNCTION__, "zero-length request is complete");
    _test_case.assert(response.empty(), __FUNCTION__, "no stream reset for a valid zero-length body");
    if (request) {
        _test_case.assert(request->get_content().empty(), __FUNCTION__, "request body is empty");
        request->release();
    }
}

/**
 * @brief Count the body across multiple DATA frames.
 * @details Input: Content-Length: 4 followed by DATA("Wi") and DATA("ki").
 *          Procedure: consume the frames in order. Expected: no early dispatch,
 *          then a request body of "Wiki" when END_STREAM arrives.
 */
static void test_http2_content_length_across_data_frames() {
    _test_case.begin("HTTP/2 Content-Length counts content across multiple DATA frames");
    hpack_stream hp;
    hpack_dynamic_table encode_table;
    hp.set_dyntable(&encode_table).set_encode_flags(hpack_wo_indexing | hpack_huffman);
    encode_request_pseudo_headers(hp, "/split-body");
    hp.encode_header("content-length", "4");

    const binary_t headers = make_http2_headers_frame(hp, 1, h2_flag_end_headers);
    const binary_t first_data = make_http2_data_frame(1, 0, "Wi");
    const binary_t final_data = make_http2_data_frame(1, h2_flag_end_stream, "ki");

    http2_session session;
    http_request* request = nullptr;
    binary_t response;
    return_t ret = session.consume(headers.data(), headers.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "initial HEADERS");
    _test_case.assert(nullptr == request, __FUNCTION__, "wait for DATA");
    ret = session.consume(first_data.data(), first_data.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "first DATA");
    _test_case.assert(nullptr == request, __FUNCTION__, "partial body remains incomplete");
    ret = session.consume(final_data.data(), final_data.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "final DATA");
    _test_case.assert(nullptr != request, __FUNCTION__, "matching body completes request");
    _test_case.assert(response.empty(), __FUNCTION__, "valid body does not reset stream");
    if (request) {
        _test_case.assert("Wiki" == request->get_content(), __FUNCTION__, "DATA fragments concatenate in order");
        request->release();
    }
}

/**
 * @brief Reject a body shorter than Content-Length at END_STREAM.
 * @details Input: Content-Length: 4 followed by DATA("Wi", END_STREAM).
 *          Procedure: complete the stream with only two content octets.
 *          Expected: RST_STREAM/PROTOCOL_ERROR and no application request.
 */
static void test_http2_content_length_short_body_resets_stream() {
    _test_case.begin("HTTP/2 Content-Length shorter body is rejected at END_STREAM");
    hpack_stream hp;
    hpack_dynamic_table encode_table;
    hp.set_dyntable(&encode_table).set_encode_flags(hpack_wo_indexing | hpack_huffman);
    encode_request_pseudo_headers(hp, "/short-body");
    hp.encode_header("content-length", "4");

    const binary_t headers = make_http2_headers_frame(hp, 1, h2_flag_end_headers);
    const binary_t data = make_http2_data_frame(1, h2_flag_end_stream, "Wi");

    http2_session session;
    http_request* request = nullptr;
    binary_t response;
    return_t ret = session.consume(headers.data(), headers.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "initial HEADERS");
    ret = session.consume(data.data(), data.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "short DATA is handled as a stream error");
    _test_case.assert(nullptr == request, __FUNCTION__, "malformed request is not dispatched");
    assert_http2_protocol_reset(response, "short body");
}

/**
 * @brief Reject a DATA overrun before END_STREAM.
 * @details Input: Content-Length: 2 followed by DATA("Wiki") without END_STREAM.
 *          Procedure: consume the overlong DATA frame, then use a new stream.
 *          Expected: reset only the malformed stream; the later stream completes.
 */
static void test_http2_content_length_long_body_resets_stream() {
    _test_case.begin("HTTP/2 Content-Length overrun is rejected before END_STREAM");
    hpack_stream hp;
    hpack_dynamic_table encode_table;
    hp.set_dyntable(&encode_table).set_encode_flags(hpack_wo_indexing | hpack_huffman);
    encode_request_pseudo_headers(hp, "/long-body");
    hp.encode_header("content-length", "2");

    const binary_t headers = make_http2_headers_frame(hp, 1, h2_flag_end_headers);
    const binary_t data = make_http2_data_frame(1, 0, "Wiki");

    http2_session session;
    http_request* request = nullptr;
    binary_t response;
    return_t ret = session.consume(headers.data(), headers.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "initial HEADERS");
    ret = session.consume(data.data(), data.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "overrun is handled as a stream error");
    _test_case.assert(nullptr == request, __FUNCTION__, "malformed request is not dispatched");
    assert_http2_protocol_reset(response, "long body");

    // A stream-scoped reset must not prevent a later request on the same connection.
    response.clear();
    hpack_stream next_hp;
    hpack_dynamic_table next_encode_table;
    next_hp.set_dyntable(&next_encode_table).set_encode_flags(hpack_wo_indexing | hpack_huffman);
    encode_request_pseudo_headers(next_hp, "/after-reset");
    const binary_t next_headers = make_http2_headers_frame(next_hp, 3, h2_flag_end_headers | h2_flag_end_stream);
    ret = session.consume(next_headers.data(), next_headers.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "subsequent stream after RST_STREAM");
    _test_case.assert(nullptr != request, __FUNCTION__, "connection remains usable after stream reset");
    if (request) {
        _test_case.assert("/after-reset" == std::string(request->get_http_uri().get_uri()), __FUNCTION__, "subsequent stream request target");
        request->release();
    }
}

/**
 * @brief Accept identical repeated Content-Length field lines.
 * @details Input: two Content-Length: 2 occurrences followed by DATA("ok").
 *          Procedure: parse both declarations and complete the body.
 *          Expected: the agreed length is accepted and the request is published.
 */
static void test_http2_content_length_repeated_identical_fields() {
    _test_case.begin("HTTP/2 identical repeated Content-Length fields agree");
    hpack_stream hp;
    hpack_dynamic_table encode_table;
    hp.set_dyntable(&encode_table).set_encode_flags(hpack_wo_indexing | hpack_huffman);
    encode_request_pseudo_headers(hp, "/repeated-length");
    hp.encode_header("content-length", "2").encode_header("content-length", "2");

    const binary_t headers = make_http2_headers_frame(hp, 1, h2_flag_end_headers);
    const binary_t data = make_http2_data_frame(1, h2_flag_end_stream, "ok");
    http2_session session;
    http_request* request = nullptr;
    binary_t response;
    return_t ret = session.consume(headers.data(), headers.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "initial HEADERS");
    ret = session.consume(data.data(), data.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "matching repeated lengths");
    _test_case.assert(nullptr != request, __FUNCTION__, "identical repeated values are accepted");
    _test_case.assert(response.empty(), __FUNCTION__, "identical values do not reset stream");
    if (request) {
        _test_case.assert("ok" == request->get_content(), __FUNCTION__, "body matches repeated length");
        request->release();
    }
}

/**
 * @brief Preserve DATA content when Content-Length is absent.
 * @details Input: initial request fields without Content-Length and DATA("body").
 *          Procedure: end the stream with the DATA frame.
 *          Expected: the request completes with the four body octets unchanged.
 */
static void test_http2_content_length_absent_allows_body() {
    _test_case.begin("HTTP/2 request without Content-Length accepts DATA content");
    hpack_stream hp;
    hpack_dynamic_table encode_table;
    hp.set_dyntable(&encode_table).set_encode_flags(hpack_wo_indexing | hpack_huffman);
    encode_request_pseudo_headers(hp, "/no-length");

    const binary_t headers = make_http2_headers_frame(hp, 1, h2_flag_end_headers);
    const binary_t data = make_http2_data_frame(1, h2_flag_end_stream, "body");

    http2_session session;
    http_request* request = nullptr;
    binary_t response;
    return_t ret = session.consume(headers.data(), headers.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "initial HEADERS");
    ret = session.consume(data.data(), data.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "DATA without Content-Length");
    _test_case.assert(nullptr != request, __FUNCTION__, "request completes at END_STREAM");
    if (request) {
        _test_case.assert("body" == request->get_content(), __FUNCTION__, "body bytes are preserved");
        request->release();
    }
}

/**
 * @brief Exclude DATA padding from Content-Length accounting.
 * @details Input: Content-Length: 3 and a padded DATA payload containing "abc".
 *          Procedure: decode Pad Length, content, and padding through the frame.
 *          Expected: only "abc" enters the request body and satisfies the length.
 */
static void test_http2_padded_data_counts_only_content_octets() {
    _test_case.begin("HTTP/2 padded DATA counts only application content octets");
    hpack_stream hp;
    hpack_dynamic_table encode_table;
    hp.set_dyntable(&encode_table).set_encode_flags(hpack_wo_indexing | hpack_huffman);
    encode_request_pseudo_headers(hp, "/padded");
    hp.encode_header("content-length", "3");

    const binary_t headers = make_http2_headers_frame(hp, 1, h2_flag_end_headers);
    // DATA payload: Pad Length=2, content="abc", then two padding octets.
    const binary_t padded_data = base16_decode_rfc("00 00 06 00 09 00 00 00 01 02 61 62 63 00 00");

    http2_session session;
    http_request* request = nullptr;
    binary_t response;
    return_t ret = session.consume(headers.data(), headers.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "initial HEADERS");
    ret = session.consume(padded_data.data(), padded_data.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "padded DATA");
    _test_case.assert(nullptr != request, __FUNCTION__, "padding is excluded from Content-Length");
    _test_case.assert(response.empty(), __FUNCTION__, "valid padded body does not reset stream");
    if (request) {
        _test_case.assert("abc" == request->get_content(), __FUNCTION__, "only DATA content octets enter request body");
        request->release();
    }
}

/**
 * @brief Keep trailing HEADERS separate from the initial request field section.
 * @details Input: initial fields, DATA("Wiki"), then trailing x-checksum: verified.
 *          Procedure: consume all three frames on one stream.
 *          Expected: initial headers, body, and trailer collection remain distinct.
 */
static void test_http2_trailers_are_separate_from_initial_headers() {
    _test_case.begin("HTTP/2 trailing HEADERS are stored separately from initial fields");
    hpack_stream hp;
    hpack_dynamic_table encode_table;
    hp.set_dyntable(&encode_table).set_encode_flags(hpack_wo_indexing | hpack_huffman);
    encode_request_pseudo_headers(hp, "/trailers");
    hp.encode_header("content-length", "4").encode_header("x-initial", "header");
    const binary_t initial_headers = make_http2_headers_frame(hp, 1, h2_flag_end_headers);

    hp.get_binary().clear();
    hp.encode_header("x-checksum", "verified");
    const binary_t trailer_headers = make_http2_headers_frame(hp, 1, h2_flag_end_headers | h2_flag_end_stream);
    const binary_t data = make_http2_data_frame(1, 0, "Wiki");

    http2_session session;
    http_request* request = nullptr;
    binary_t response;
    return_t ret = session.consume(initial_headers.data(), initial_headers.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "initial HEADERS");
    ret = session.consume(data.data(), data.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "DATA body");
    _test_case.assert(nullptr == request, __FUNCTION__, "wait for trailing HEADERS");
    ret = session.consume(trailer_headers.data(), trailer_headers.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "trailing HEADERS");
    _test_case.assert(nullptr != request, __FUNCTION__, "request completes after trailing END_STREAM");
    if (request) {
        _test_case.assert("header" == request->get_http_header().get("x-initial"), __FUNCTION__, "initial field remains in header collection");
        _test_case.assert(request->get_http_header().get("x-checksum").empty(), __FUNCTION__, "trailer is not merged into initial headers");
        _test_case.assert("verified" == request->get_http_trailer().get("x-checksum"), __FUNCTION__, "trailer field is available separately");
        _test_case.assert("Wiki" == request->get_content(), __FUNCTION__, "body remains separate from trailer fields");
        request->release();
    }
}

/**
 * @brief Reject repeated Content-Length values that disagree.
 * @details Input: Content-Length: 2 and Content-Length: 3 in the initial block.
 *          Procedure: finish the initial field section without DATA.
 *          Expected: RST_STREAM/PROTOCOL_ERROR and no request publication.
 */
static void test_http2_conflicting_content_length_resets_stream() {
    _test_case.begin("HTTP/2 conflicting repeated Content-Length fields are rejected");
    hpack_stream hp;
    hpack_dynamic_table encode_table;
    hp.set_dyntable(&encode_table).set_encode_flags(hpack_wo_indexing | hpack_huffman);
    encode_request_pseudo_headers(hp, "/conflicting-length");
    hp.encode_header("content-length", "2").encode_header("content-length", "3");

    const binary_t headers = make_http2_headers_frame(hp, 1, h2_flag_end_headers);
    http2_session session;
    http_request* request = nullptr;
    binary_t response;
    const return_t ret = session.consume(headers.data(), headers.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "conflicting fields are handled as a stream error");
    _test_case.assert(nullptr == request, __FUNCTION__, "conflicting request is not dispatched");
    assert_http2_protocol_reset(response, "conflicting Content-Length");
}

/**
 * @brief Reject a comma-combined Content-Length value.
 * @details Input: one Content-Length field with the value "4, 4".
 *          Procedure: complete the initial HEADERS block.
 *          Expected: the non-decimal value is rejected with RST_STREAM/PROTOCOL_ERROR.
 */
static void test_http2_invalid_content_length_resets_stream() {
    _test_case.begin("HTTP/2 malformed Content-Length is rejected");
    hpack_stream hp;
    hpack_dynamic_table encode_table;
    hp.set_dyntable(&encode_table).set_encode_flags(hpack_wo_indexing | hpack_huffman);
    encode_request_pseudo_headers(hp, "/invalid-length");
    hp.encode_header("content-length", "4, 4");

    const binary_t headers = make_http2_headers_frame(hp, 1, h2_flag_end_headers);
    http2_session session;
    http_request* request = nullptr;
    binary_t response;
    const return_t ret = session.consume(headers.data(), headers.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "malformed field is handled as a stream error");
    _test_case.assert(nullptr == request, __FUNCTION__, "malformed request is not dispatched");
    assert_http2_protocol_reset(response, "malformed Content-Length");
}

}  // namespace

void testcase_gpt_http2_message() {
    // Study order: zero-length message, valid fragmented body, absent length,
    // padding accounting, trailer separation, then malformed length boundaries.
    test_http2_content_length_zero_body();
    test_http2_content_length_across_data_frames();
    test_http2_content_length_repeated_identical_fields();
    test_http2_content_length_absent_allows_body();
    test_http2_padded_data_counts_only_content_octets();
    test_http2_trailers_are_separate_from_initial_headers();
    test_http2_content_length_short_body_resets_stream();
    test_http2_content_length_long_body_resets_stream();
    test_http2_conflicting_content_length_resets_stream();
    test_http2_invalid_content_length_resets_stream();
}
