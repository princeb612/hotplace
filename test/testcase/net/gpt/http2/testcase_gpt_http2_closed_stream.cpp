/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http2_closed_stream.cpp
 * @desc   HTTP/2 RST_STREAM closure, in-flight frame processing, and stream isolation.
 *
 * Scenario progression:
 *   1. Open a request stream and close it with RST_STREAM.
 *   2. Deliver late DATA and verify that only connection-level flow-control
 *      credit is replenished; the closed stream is not recreated.
 *   3. Decode late HEADERS so connection-scoped HPACK state remains synchronized
 *      without publishing another request for the closed stream.
undefined
 *
 * The protocol interpreter is shared, while stream and HPACK state belong to
 * the HTTP/2 Session. The test uses production frame serialization and parsing
 * rather than duplicating wire-format logic in its fixtures.
 */

#include <hotplace/test/testcase/net/sample.hpp>

#include "http2_frame_test_support.hpp"

namespace {

binary_t make_closed_stream_headers(uint32 stream_id, hpack_dynamic_table& encoder_table, const std::vector<std::pair<std::string, std::string>>& fields,
                                    bool end_stream = false) {
    hpack_stream encoder;
    encoder.set_dyntable(&encoder_table).set_encode_flags(hpack_indexing | hpack_huffman);
    for (const auto& field : fields) {
        encoder.encode_header(field.first, field.second);
    }

    http2_frame_headers frame;
    frame.set_stream_id(stream_id);
    frame.set_flags(h2_flag_end_headers | (end_stream ? h2_flag_end_stream : 0));
    frame.set_fragment(encoder.get_binary());

    binary_t wire;
    frame.write(wire);
    return wire;
}

return_t consume_closed_stream_frame(http2_protocol& protocol, http2_session& session, const binary_t& wire, binary_t& response, bool* request_absent = nullptr) {
    http_request* request = nullptr;
    return_t ret = protocol.consume(&session, wire.data(), wire.size(), &request, response);
    if (request_absent) {
        *request_absent = (nullptr == request);
    }
    if (request) {
        request->release();
    }
    return ret;
}

void test_http2_closed_stream_after_reset() {
    _test_case.begin("HTTP/2 closed stream identity after RST_STREAM");

    http2_protocol protocol;
    http2_session session;
    hpack_dynamic_table client_encoder_table;
    binary_t response;

    const binary_t initial_headers =
        make_closed_stream_headers(1, client_encoder_table, {{":method", "POST"}, {":scheme", "https"}, {":path", "/reset"}, {":authority", "example.test"}});
    bool request_absent = false;
    return_t ret = consume_closed_stream_frame(protocol, session, initial_headers, response, &request_absent);
    _test_case.assert(errorcode_t::success == ret && request_absent && response.empty(), __FUNCTION__, "open stream 1 with a valid request field section");

    http2_frame_rst_stream reset;
    reset.set_stream_id(1);
    reset.set_errorcode(h2_cancel);
    binary_t reset_wire;
    reset.write(reset_wire);
    response.clear();
    ret = consume_closed_stream_frame(protocol, session, reset_wire, response, &request_absent);
    _test_case.assert(errorcode_t::success == ret && request_absent && response.empty(), __FUNCTION__, "receive RST_STREAM and close stream 1");

    // DATA on the closed stream is discarded, but its flow-controlled payload
    // still consumes and returns connection-level credit.
    http2_frame_data late_data;
    late_data.set_stream_id(1);
    late_data.set_data("late", 4);
    late_data.set_padding(2);
    binary_t late_data_wire;
    late_data.write(late_data_wire);
    response.clear();
    ret = consume_closed_stream_frame(protocol, session, late_data_wire, response, &request_absent);
    uint32 connection_update = 0;
    size_t update_count = 0;
    const bool data_response_parsed = hotplace::test::net::http2::for_each_frame(response, [&](http2_frame* frame) -> bool {
        if (h2_frame_t::h2_frame_window_update == frame->get_type()) {
            auto update = static_cast<http2_frame_window_update*>(frame);
            if (0 == frame->get_stream_id()) {
                connection_update = update->get_increment();
            }
            ++update_count;
        }
        return true;
    });
    _test_case.assert(errorcode_t::success == ret && request_absent && data_response_parsed && 1 == update_count && 7 == connection_update, __FUNCTION__,
                      "discard closed-stream DATA while replenishing connection credit only");

    // A late HEADERS block must still update the connection-scoped HPACK table,
    // even though its decoded fields are not exposed as an HTTP request.
    const binary_t late_headers = make_closed_stream_headers(1, client_encoder_table, {{"x-reset-followup", "retained"}});
    response.clear();
    ret = consume_closed_stream_frame(protocol, session, late_headers, response, &request_absent);
    _test_case.assert(errorcode_t::success == ret && request_absent && response.empty(), __FUNCTION__, "decode and discard late HEADERS without recreating stream 1");

    http2_frame_priority priority;
    priority.set_stream_id(1);
    binary_t priority_wire;
    priority.write(priority_wire);
    response.clear();
    ret = consume_closed_stream_frame(protocol, session, priority_wire, response, &request_absent);
    _test_case.assert(errorcode_t::success == ret && request_absent && response.empty(), __FUNCTION__, "accept PRIORITY on the closed stream");

    // Stream 3 must remain independent and resolve the dynamic entry learned
    // from the discarded HEADERS on stream 1.
    const binary_t stream3_headers = make_closed_stream_headers(
        3, client_encoder_table,
        {{":method", "POST"}, {":scheme", "https"}, {":path", "/independent"}, {":authority", "example.test"}, {"x-reset-followup", "retained"}});
    response.clear();
    ret = consume_closed_stream_frame(protocol, session, stream3_headers, response, &request_absent);
    _test_case.assert(errorcode_t::success == ret && request_absent && response.empty(), __FUNCTION__, "open independent stream 3 using the connection HPACK context");

    http2_frame_data stream3_data;
    stream3_data.set_stream_id(3);
    stream3_data.set_flags(h2_flag_end_stream);
    stream3_data.set_data("ok", 2);
    binary_t stream3_data_wire;
    stream3_data.write(stream3_data_wire);
    response.clear();
    http_request* request = nullptr;
    ret = protocol.consume(&session, stream3_data_wire.data(), stream3_data_wire.size(), &request, response);
    std::string retained_value;
    if (request) {
        request->get_http_header().get("x-reset-followup", retained_value);
    }
    const bool stream3_completed = (errorcode_t::success == ret) && (nullptr != request) && ("ok" == request->get_content()) && ("retained" == retained_value);
    _test_case.assert(stream3_completed, __FUNCTION__, "complete stream 3 and resolve the HPACK entry learned on closed stream 1");
    if (nullptr != request) {
        request->release();
    }

    // DATA and HEADERS received after the reset never produce another request.
    response.clear();
    ret = consume_closed_stream_frame(protocol, session, late_data_wire, response, &request_absent);
    _test_case.assert(errorcode_t::success == ret && request_absent, __FUNCTION__, "later DATA on stream 1 remains isolated from request assembly");
    response.clear();
    ret = consume_closed_stream_frame(protocol, session, late_headers, response, &request_absent);
    _test_case.assert(errorcode_t::success == ret && request_absent && response.empty(), __FUNCTION__, "later HEADERS on stream 1 remain isolated from request assembly");

    // A locally generated RST_STREAM must establish the same closed identity
    // as a peer-generated reset. A completed request whose Content-Length does
    // not match its empty body deterministically emits RST_STREAM(PROTOCOL_ERROR).
    http2_session local_reset_session;
    hpack_dynamic_table local_client_encoder_table;
    const binary_t invalid_complete_headers =
        make_closed_stream_headers(1, local_client_encoder_table,
                                   {{":method", "POST"}, {":scheme", "https"}, {":path", "/local-reset"}, {":authority", "example.test"}, {"content-length", "1"}}, true);
    response.clear();
    ret = consume_closed_stream_frame(protocol, local_reset_session, invalid_complete_headers, response, &request_absent);
    size_t reset_count = 0;
    uint32 reset_stream_id = 0;
    uint32 reset_error_code = 0;
    const bool reset_response_parsed = hotplace::test::net::http2::for_each_frame(response, [&](http2_frame* frame) -> bool {
        if (h2_frame_t::h2_frame_rst_stream == frame->get_type()) {
            ++reset_count;
            reset_stream_id = frame->get_stream_id();
            http2_frame_rst_stream* reset = static_cast<http2_frame_rst_stream*>(frame);
            reset_error_code = reset->get_errorcode();
        }
        return true;
    });
    _test_case.assert(
        errorcode_t::success == ret && request_absent && reset_response_parsed && 1 == reset_count && 1 == reset_stream_id && h2_protocol_error == reset_error_code,
        __FUNCTION__, "invalid completed request emits RST_STREAM and closes stream 1 locally");

    const binary_t late_local_headers = make_closed_stream_headers(
        1, local_client_encoder_table, {{":method", "POST"}, {":scheme", "https"}, {":path", "/after-local-reset"}, {":authority", "example.test"}}, true);
    response.clear();
    ret = consume_closed_stream_frame(protocol, local_reset_session, late_local_headers, response, &request_absent);
    _test_case.assert(errorcode_t::success == ret && request_absent && response.empty(), __FUNCTION__,
                      "HEADERS arriving after a locally generated RST_STREAM must not recreate request assembly");
}

}  // namespace

void testcase_gpt_http2_closed_stream() { test_http2_closed_stream_after_reset(); }
