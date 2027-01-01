/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http2_flow_control.cpp
 * @desc   HTTP/2 connection/stream flow-control accounting and response scheduling.
 *
undefined
 *
 * Fixtures use production frame writers/readers. Each scenario owns a fresh
 * HTTP/2 Session unless it explicitly tests state transitions within one
 * connection; stream windows remain subordinate to the connection window.
 */

#include <algorithm>
#include <hotplace/test/testcase/net/sample.hpp>

#include "http2_frame_test_support.hpp"

namespace {

struct http2_flow_frame_summary_t {
    size_t data_octets{0};
    size_t data_frames{0};
    size_t max_data_payload{0};
    bool data_end_stream{false};
    uint32 error_code{0xffffffff};
    uint32 error_stream_id{0xffffffff};
    size_t settings_frames{0};
    size_t settings_ack_frames{0};
    std::vector<std::pair<uint32, uint32>> window_updates;
};

binary_t make_flow_headers(uint32 stream_id, uint8 flags, hpack_dynamic_table& table) {
    hpack_stream encoder;
    encoder.set_dyntable(&table)
        .set_encode_flags(hpack_indexing | hpack_huffman)
        .encode_header(":method", "POST")
        .encode_header(":scheme", "https")
        .encode_header(":path", "/flow")
        .encode_header(":authority", "example.test");

    http2_frame_headers frame;
    frame.set_stream_id(stream_id);
    frame.set_flags(flags);
    frame.set_fragment(encoder.get_binary());
    frame.set_hpack_dyntable(&table);

    binary_t wire;
    frame.write(wire);
    return wire;
}

binary_t make_flow_headers(uint32 stream_id, uint8 flags) {
    hpack_dynamic_table table;
    hpack_stream encoder;
    encoder.set_dyntable(&table).set_encode_flags(hpack_wo_indexing).encode_header(":status", "200");

    http2_frame_headers frame;
    frame.set_stream_id(stream_id);
    frame.set_flags(flags);
    frame.set_fragment(encoder.get_binary());
    frame.set_hpack_dyntable(&table);

    binary_t wire;
    frame.write(wire);
    return wire;
}

binary_t make_flow_data(uint32 stream_id, uint8 flags, const char* data, size_t size) {
    http2_frame_data frame;
    frame.set_stream_id(stream_id);
    frame.set_flags(flags);
    frame.set_data(data, size);

    binary_t wire;
    frame.write(wire);
    return wire;
}

binary_t make_flow_window_update(uint32 stream_id, uint32 increment) {
    http2_frame_window_update frame;
    frame.set_stream_id(stream_id);
    frame.set_increment(0 == increment ? 1 : increment);

    binary_t wire;
    frame.write(wire);
    if (0 == increment) {
        // Start from a valid production frame and mutate only the increment to zero.
        std::fill(wire.end() - 4, wire.end(), 0);
    }
    return wire;
}

bool summarize_http2_frames(const binary_t& wire, http2_flow_frame_summary_t& summary) {
    return hotplace::test::net::http2::for_each_frame(wire, [&summary](http2_frame* frame) -> bool {
        switch (frame->get_type()) {
            case h2_frame_t::h2_frame_data: {
                summary.data_octets += frame->get_payload_size();
                summary.max_data_payload = std::max(summary.max_data_payload, frame->get_payload_size());
                ++summary.data_frames;
                if (frame->get_flags() & h2_flag_end_stream) {
                    summary.data_end_stream = true;
                }
            } break;
            case h2_frame_t::h2_frame_settings: {
                ++summary.settings_frames;
                if (frame->get_flags() & h2_flag_ack) {
                    ++summary.settings_ack_frames;
                }
            } break;
            case h2_frame_t::h2_frame_window_update: {
                auto update = static_cast<http2_frame_window_update*>(frame);
                summary.window_updates.emplace_back(frame->get_stream_id(), update->get_increment());
            } break;
            case h2_frame_t::h2_frame_rst_stream: {
                auto reset = static_cast<http2_frame_rst_stream*>(frame);
                summary.error_stream_id = frame->get_stream_id();
                summary.error_code = reset->get_errorcode();
            } break;
            case h2_frame_t::h2_frame_goaway: {
                auto goaway = static_cast<http2_frame_goaway*>(frame);
                summary.error_stream_id = 0;
                summary.error_code = goaway->get_errorcode();
            } break;
            default:
                break;
        }
        return true;
    });
}

return_t consume_flow_control_frame(http2_protocol& protocol, http2_session& session, const binary_t& wire, binary_t& response) {
    http_request* request = nullptr;
    return_t ret = protocol.consume(&session, wire.data(), wire.size(), &request, response);
    if (request) {
        request->release();
    }
    return ret;
}

void test_http2_flow_control_response_windows() {
    _test_case.begin("HTTP/2 connection and stream response windows");

    http2_protocol protocol;
    http2_session session;
    binary_t header_frames = make_flow_headers(1, h2_flag_end_headers);

    binary_t body(100000, static_cast<byte_t>('x'));
    binary_t initial_output;
    return_t ret = session.queue_response(1, header_frames, body, true, initial_output);
    http2_flow_frame_summary_t initial;
    const bool initial_parsed = summarize_http2_frames(initial_output, initial);
    _test_case.assert(errorcode_t::success == ret && initial_parsed, __FUNCTION__, "queue a response larger than the initial windows");
    _test_case.assert(65535 == initial.data_octets && initial.data_frames > 1 && initial.max_data_payload <= 16384 && false == initial.data_end_stream, __FUNCTION__,
                      "initial DATA is bounded by both default 65,535-byte windows and 16,384-byte frame payloads");

    // Stream credit alone cannot bypass an exhausted connection window.
    binary_t response;
    binary_t update = make_flow_window_update(1, 10000);
    update[5] |= 0x80;  // Reserved high bit of the frame-header stream identifier.
    ret = consume_flow_control_frame(protocol, session, update, response);
    _test_case.assert(errorcode_t::success == ret && response.empty(), __FUNCTION__, "stream credit alone does not bypass connection credit");

    update = make_flow_window_update(0, 10000);
    ret = consume_flow_control_frame(protocol, session, update, response);
    http2_flow_frame_summary_t first_chunk;
    const bool first_chunk_parsed = summarize_http2_frames(response, first_chunk);
    _test_case.assert(errorcode_t::success == ret && first_chunk_parsed && 10000 == first_chunk.data_octets, __FUNCTION__,
                      "both independent credits permit the next DATA fragment");

    // Connection credit alone cannot bypass the now-exhausted stream window.
    response.clear();
    update = make_flow_window_update(0, 30000);
    ret = consume_flow_control_frame(protocol, session, update, response);
    _test_case.assert(errorcode_t::success == ret && response.empty(), __FUNCTION__, "connection credit alone does not bypass stream credit");
    update = make_flow_window_update(1, 30000);
    ret = consume_flow_control_frame(protocol, session, update, response);
    http2_flow_frame_summary_t final;
    const bool final_parsed = summarize_http2_frames(response, final);
    _test_case.assert(errorcode_t::success == ret && final_parsed && 24465 == final.data_octets && final.data_end_stream, __FUNCTION__,
                      "final DATA is bounded by remaining body and both windows, then closes the stream");
    _test_case.assert(34465 == first_chunk.data_octets + final.data_octets, __FUNCTION__, "all deferred response bytes are emitted exactly once");
}

void test_http2_initial_window_size_delta() {
    _test_case.begin("HTTP/2 SETTINGS_INITIAL_WINDOW_SIZE delta across active streams");

    http2_protocol protocol;
    http2_session session;
    binary_t header_frames = make_flow_headers(1, h2_flag_end_headers);
    binary_t body(70000, static_cast<byte_t>('y'));
    binary_t output;
    return_t ret = session.queue_response(1, header_frames, body, true, output);
    http2_flow_frame_summary_t initial;
    const bool initial_parsed = summarize_http2_frames(output, initial);
    _test_case.assert(errorcode_t::success == ret && initial_parsed && 65535 == initial.data_octets, __FUNCTION__,
                      "first response consumes the shared connection window");

    // Open a second active response while connection credit is exhausted.
    binary_t second_header_frames = make_flow_headers(3, h2_flag_end_headers);
    binary_t second_body(1000, static_cast<byte_t>('s'));
    output.clear();
    ret = session.queue_response(3, second_header_frames, second_body, true, output);
    http2_flow_frame_summary_t second_initial;
    const bool second_parsed = summarize_http2_frames(output, second_initial);
    _test_case.assert(errorcode_t::success == ret && second_parsed && 0 == second_initial.data_octets, __FUNCTION__,
                      "second stream queues DATA while connection credit is exhausted");

    http2_frame_settings settings;
    settings.add(h2_settings_initial_window_size, 0);
    binary_t settings_wire;
    settings.write(settings_wire);
    output.clear();
    ret = consume_flow_control_frame(protocol, session, settings_wire, output);
    http2_flow_frame_summary_t settings_response;
    const bool settings_response_parsed = summarize_http2_frames(output, settings_response);
    _test_case.assert(errorcode_t::success == ret && settings_response_parsed && 0 == settings_response.data_octets, __FUNCTION__,
                      "lower initial window applies a negative delta to all active streams without changing connection credit");

    // Restore connection credit. Both stream windows remain blocked (one negative, one zero).
    output.clear();
    binary_t update = make_flow_window_update(0, 65535);
    ret = consume_flow_control_frame(protocol, session, update, output);
    _test_case.assert(errorcode_t::success == ret && output.empty(), __FUNCTION__, "connection update does not change either stream window");

    update = make_flow_window_update(1, 65535);
    ret = consume_flow_control_frame(protocol, session, update, output);
    _test_case.assert(errorcode_t::success == ret && output.empty(), __FUNCTION__, "negative first-stream window returns to zero");

    update = make_flow_window_update(3, 1);
    ret = consume_flow_control_frame(protocol, session, update, output);
    http2_flow_frame_summary_t second_resumed;
    const bool second_resumed_parsed = summarize_http2_frames(output, second_resumed);
    _test_case.assert(errorcode_t::success == ret && second_resumed_parsed && 1 == second_resumed.data_octets && false == second_resumed.data_end_stream, __FUNCTION__,
                      "second stream's zero window is also adjusted and requires its own credit");

    output.clear();
    update = make_flow_window_update(1, 4465);
    ret = consume_flow_control_frame(protocol, session, update, output);
    http2_flow_frame_summary_t resumed;
    const bool resumed_parsed = summarize_http2_frames(output, resumed);
    _test_case.assert(errorcode_t::success == ret && resumed_parsed && 4465 == resumed.data_octets && resumed.data_end_stream, __FUNCTION__,
                      "first stream resumes its exact remaining response body");
}

void test_http2_settings_unused_flags() {
    _test_case.begin("HTTP/2 SETTINGS ACK bit ignores unused flag bits");

    http2_protocol protocol;
    http2_session session;
    binary_t header_frames = make_flow_headers(1, h2_flag_end_headers);
    binary_t body(70000, static_cast<byte_t>('a'));
    binary_t response;
    return_t ret = session.queue_response(1, header_frames, body, true, response);
    http2_flow_frame_summary_t initial;
    const bool initial_parsed = summarize_http2_frames(response, initial);
    _test_case.assert(errorcode_t::success == ret && initial_parsed && 65535 == initial.data_octets, __FUNCTION__,
                      "prepare a response blocked by the default stream window");

    // Bit 0x02 is unused. With ACK clear, SETTINGS must still be applied and acknowledged.
    http2_frame_settings settings;
    settings.add(h2_settings_initial_window_size, 0);
    settings.set_flags(0x02);
    binary_t settings_wire;
    settings.write(settings_wire);
    response.clear();
    ret = consume_flow_control_frame(protocol, session, settings_wire, response);
    http2_flow_frame_summary_t update;
    const bool update_parsed = summarize_http2_frames(response, update);
    _test_case.assert(errorcode_t::success == ret && update_parsed && 2 == update.settings_frames && 1 == update.settings_ack_frames && 0 == update.data_octets,
                      __FUNCTION__, "unused flag 0x02 does not turn a setting update into an ACK; the setting is applied and ACKed");

    // Both bit 0x01 and unused bit 0x02 are set. This is an ACK, not a new setting update.
    http2_frame_settings ack;
    ack.set_flags(h2_flag_ack | 0x02);
    binary_t ack_wire;
    ack.write(ack_wire);
    response.clear();
    ret = consume_flow_control_frame(protocol, session, ack_wire, response);
    _test_case.assert(errorcode_t::success == ret && response.empty(), __FUNCTION__, "ACK bit 0x01 remains authoritative when unused bit 0x02 is also set");
}

void test_http2_initial_window_size_increase() {
    _test_case.begin("HTTP/2 SETTINGS_INITIAL_WINDOW_SIZE increase");

    http2_protocol protocol;
    http2_session session;
    binary_t header_frames = make_flow_headers(1, h2_flag_end_headers);
    binary_t body(70000, static_cast<byte_t>('i'));
    binary_t output;
    return_t ret = session.queue_response(1, header_frames, body, true, output);
    http2_flow_frame_summary_t initial;
    const bool initial_parsed = summarize_http2_frames(output, initial);
    _test_case.assert(errorcode_t::success == ret && initial_parsed && 65535 == initial.data_octets, __FUNCTION__, "response exhausts the default stream window");

    // Connection credit alone cannot resume the response while its stream window is zero.
    output.clear();
    binary_t update = make_flow_window_update(0, 4465);
    ret = consume_flow_control_frame(protocol, session, update, output);
    _test_case.assert(errorcode_t::success == ret && output.empty(), __FUNCTION__, "connection credit is independent of the stream window");

    http2_frame_settings settings;
    settings.add(h2_settings_initial_window_size, 131070);
    binary_t settings_wire;
    settings.write(settings_wire);
    output.clear();
    ret = consume_flow_control_frame(protocol, session, settings_wire, output);
    http2_flow_frame_summary_t resumed;
    const bool resumed_parsed = summarize_http2_frames(output, resumed);
    _test_case.assert(errorcode_t::success == ret && resumed_parsed && 4465 == resumed.data_octets && resumed.data_end_stream, __FUNCTION__,
                      "increased stream credit resumes pending DATA after SETTINGS is acknowledged");
}

void test_http2_empty_data_end_stream_without_credit() {
    _test_case.begin("HTTP/2 empty DATA END_STREAM without flow-control credit");

    http2_session session;
    binary_t first_header_frames = make_flow_headers(1, h2_flag_end_headers);
    binary_t full_window_body(65535, static_cast<byte_t>('f'));
    binary_t output;
    return_t ret = session.queue_response(1, first_header_frames, full_window_body, true, output);
    http2_flow_frame_summary_t consumed;
    const bool consumed_parsed = summarize_http2_frames(output, consumed);
    _test_case.assert(errorcode_t::success == ret && consumed_parsed && 65535 == consumed.data_octets, __FUNCTION__, "first response consumes connection credit");

    binary_t second_header_frames = make_flow_headers(3, h2_flag_end_headers);
    output.clear();
    ret = session.queue_response(3, second_header_frames, binary_t(), true, output);
    http2_flow_frame_summary_t empty;
    const bool parsed = summarize_http2_frames(output, empty);
    _test_case.assert(errorcode_t::success == ret && parsed && 1 == empty.data_frames && 0 == empty.data_octets && empty.data_end_stream, __FUNCTION__,
                      "empty DATA carrying END_STREAM is sent even when connection credit is exhausted");
}

void test_http2_window_update_error_scope() {
    _test_case.begin("HTTP/2 WINDOW_UPDATE error scope");

    http2_protocol protocol;
    {
        http2_session session;
        binary_t response;
        binary_t invalid_data = make_flow_data(0, h2_flag_end_stream, "x", 1);
        return_t ret = consume_flow_control_frame(protocol, session, invalid_data, response);
        http2_flow_frame_summary_t summary;
        const bool parsed = summarize_http2_frames(response, summary);
        _test_case.assert(errorcode_t::success == ret && parsed && 0 == summary.error_stream_id && h2_protocol_error == summary.error_code, __FUNCTION__,
                          "DATA on stream zero is rejected as a connection PROTOCOL_ERROR before flow accounting");
    }

    {
        http2_session session;
        binary_t response;
        binary_t update = make_flow_window_update(0, 0);
        return_t ret = consume_flow_control_frame(protocol, session, update, response);
        http2_flow_frame_summary_t summary;
        const bool parsed = summarize_http2_frames(response, summary);
        _test_case.assert(errorcode_t::success == ret && parsed && 0 == summary.error_stream_id && h2_protocol_error == summary.error_code, __FUNCTION__,
                          "zero connection increment emits connection PROTOCOL_ERROR");
    }

    {
        http2_session session;
        binary_t response;
        binary_t update = make_flow_window_update(3, 0);
        return_t ret = consume_flow_control_frame(protocol, session, update, response);
        http2_flow_frame_summary_t summary;
        const bool parsed = summarize_http2_frames(response, summary);
        _test_case.assert(errorcode_t::success == ret && parsed && 3 == summary.error_stream_id && h2_protocol_error == summary.error_code, __FUNCTION__,
                          "zero stream increment emits stream PROTOCOL_ERROR");
    }

    {
        http2_session session;
        binary_t header_frames = make_flow_headers(1, h2_flag_end_headers);
        binary_t body(70000, static_cast<byte_t>('z'));
        binary_t response;
        session.queue_response(1, header_frames, body, true, response);

        // Keep connection credit at zero while taking the stream window to its maximum.
        binary_t update = make_flow_window_update(1, 0x7fffffff);
        response.clear();
        return_t ret = consume_flow_control_frame(protocol, session, update, response);
        _test_case.assert(errorcode_t::success == ret && response.empty(), __FUNCTION__, "stream credit can grow independently while connection credit is zero");

        update = make_flow_window_update(1, 1);
        ret = consume_flow_control_frame(protocol, session, update, response);
        http2_flow_frame_summary_t summary;
        const bool parsed = summarize_http2_frames(response, summary);
        _test_case.assert(errorcode_t::success == ret && parsed && 1 == summary.error_stream_id && h2_flow_control_error == summary.error_code, __FUNCTION__,
                          "stream window overflow emits stream FLOW_CONTROL_ERROR");
    }

    {
        http2_session session;
        binary_t header_frames = make_flow_headers(1, h2_flag_end_headers);
        binary_t body(70000, static_cast<byte_t>('q'));
        binary_t response;
        session.queue_response(1, header_frames, body, true, response);

        binary_t update = make_flow_window_update(0, 0x7fffffff);
        response.clear();
        return_t ret = consume_flow_control_frame(protocol, session, update, response);
        _test_case.assert(errorcode_t::success == ret && response.empty(), __FUNCTION__, "connection credit can grow independently while stream credit is zero");

        update = make_flow_window_update(0, 1);
        ret = consume_flow_control_frame(protocol, session, update, response);
        http2_flow_frame_summary_t summary;
        const bool parsed = summarize_http2_frames(response, summary);
        _test_case.assert(errorcode_t::success == ret && parsed && 0 == summary.error_stream_id && h2_flow_control_error == summary.error_code, __FUNCTION__,
                          "connection window overflow emits connection FLOW_CONTROL_ERROR");
    }

    {
        http2_session session;
        binary_t header_frames = make_flow_headers(1, h2_flag_end_headers);
        binary_t body(70000, static_cast<byte_t>('w'));
        binary_t response;
        session.queue_response(1, header_frames, body, true, response);

        // Leave the connection window exhausted while increasing the active stream window.
        response.clear();
        binary_t update = make_flow_window_update(1, 65536);
        return_t ret = consume_flow_control_frame(protocol, session, update, response);
        _test_case.assert(errorcode_t::success == ret && response.empty(), __FUNCTION__, "stream credit remains independent of connection credit");

        http2_frame_settings settings;
        settings.add(h2_settings_initial_window_size, 0x7fffffff);
        binary_t settings_wire;
        settings.write(settings_wire);
        ret = consume_flow_control_frame(protocol, session, settings_wire, response);
        http2_flow_frame_summary_t summary;
        const bool parsed = summarize_http2_frames(response, summary);
        _test_case.assert(errorcode_t::success == ret && parsed && 0 == summary.error_stream_id && h2_flow_control_error == summary.error_code, __FUNCTION__,
                          "SETTINGS_INITIAL_WINDOW_SIZE delta that overflows an active stream emits connection FLOW_CONTROL_ERROR");
    }

    {
        http2_session session;
        http2_frame_settings settings;
        settings.add(h2_settings_initial_window_size, 0x80000000);
        binary_t settings_wire;
        settings.write(settings_wire);
        binary_t response;
        return_t ret = consume_flow_control_frame(protocol, session, settings_wire, response);
        http2_flow_frame_summary_t summary;
        const bool parsed = summarize_http2_frames(response, summary);
        _test_case.assert(errorcode_t::success == ret && parsed && 0 == summary.error_stream_id && h2_flow_control_error == summary.error_code, __FUNCTION__,
                          "SETTINGS_INITIAL_WINDOW_SIZE above 2^31-1 emits connection FLOW_CONTROL_ERROR");
    }

    {
        http2_session session;
        binary_t response;
        binary_t malformed = make_flow_window_update(0, 1);
        malformed[2] = 3;  // Declare three payload octets while retaining the production four-octet payload.
        return_t ret = consume_flow_control_frame(protocol, session, malformed, response);
        http2_flow_frame_summary_t summary;
        const bool parsed = summarize_http2_frames(response, summary);
        _test_case.assert(errorcode_t::success == ret && parsed && 0 == summary.error_stream_id && h2_frame_size_error == summary.error_code, __FUNCTION__,
                          "non-four-octet WINDOW_UPDATE emits connection FRAME_SIZE_ERROR");

        response.clear();
        malformed = make_flow_window_update(0, 1);
        malformed.pop_back();  // Truncate one octet from an otherwise valid production frame.
        ret = consume_flow_control_frame(protocol, session, malformed, response);
        summary = http2_flow_frame_summary_t();
        const bool truncated_parsed = summarize_http2_frames(response, summary);
        _test_case.assert(errorcode_t::success == ret && truncated_parsed && 0 == summary.error_stream_id && h2_frame_size_error == summary.error_code, __FUNCTION__,
                          "truncated four-octet WINDOW_UPDATE also emits FRAME_SIZE_ERROR");
    }
}

void test_http2_receive_connection_window_overflow() {
    _test_case.begin("HTTP/2 inbound DATA connection-window overflow");

    http2_protocol protocol;
    http2_session session;
    hpack_dynamic_table client_table;
    binary_t response;
    http_request* request = nullptr;

    binary_t headers = make_flow_headers(1, h2_flag_end_headers, client_table);
    return_t ret = protocol.consume(&session, headers.data(), headers.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret && nullptr == request, __FUNCTION__, "open request stream before oversized DATA");
    response.clear();

    // The connection receive window is 65,535 octets; stream credit is larger.
    std::string oversized_body(65536, 'o');
    binary_t oversized = make_flow_data(1, 0, oversized_body.data(), oversized_body.size());
    ret = consume_flow_control_frame(protocol, session, oversized, response);

    http2_flow_frame_summary_t summary;
    const bool parsed = summarize_http2_frames(response, summary);
    _test_case.assert(errorcode_t::success == ret && parsed && 0 == summary.error_stream_id && h2_flow_control_error == summary.error_code, __FUNCTION__,
                      "DATA exceeding connection credit emits connection FLOW_CONTROL_ERROR");
}

void test_http2_receive_window_accounting() {
    _test_case.begin("HTTP/2 inbound DATA flow-control accounting");

    http2_protocol protocol;
    http2_session session;
    hpack_dynamic_table client_table;
    binary_t response;
    http_request* request = nullptr;

    binary_t headers = make_flow_headers(1, h2_flag_end_headers, client_table);
    return_t ret = protocol.consume(&session, headers.data(), headers.size(), &request, response);
    _test_case.assert(errorcode_t::success == ret && nullptr == request, __FUNCTION__, "open request stream before DATA");
    response.clear();

    // Build a valid padded DATA frame through the production serializer.
    http2_frame_data padded_frame;
    padded_frame.set_stream_id(1);
    padded_frame.set_data("abc", 3);
    padded_frame.set_padding(2);
    binary_t padded;
    padded_frame.write(padded);

    ret = protocol.consume(&session, padded.data(), padded.size(), &request, response);
    http2_flow_frame_summary_t updates;
    const bool parsed = summarize_http2_frames(response, updates);
    _test_case.assert(errorcode_t::success == ret && nullptr == request, __FUNCTION__, "non-final DATA keeps the request open");
    _test_case.assert(parsed && 2 == updates.window_updates.size(), __FUNCTION__, "accepted non-final DATA replenishes both receive windows");
    if (2 == updates.window_updates.size()) {
        _test_case.assert(0 == updates.window_updates[0].first && 6 == updates.window_updates[0].second, __FUNCTION__,
                          "connection WINDOW_UPDATE accounts Pad Length, data, and padding");
        _test_case.assert(1 == updates.window_updates[1].first && 6 == updates.window_updates[1].second, __FUNCTION__,
                          "stream WINDOW_UPDATE accounts Pad Length, data, and padding");
    }

    // A final DATA frame still returns connection credit, but no longer needs stream receive credit.
    response.clear();
    binary_t final_data = make_flow_data(1, h2_flag_end_stream, "def", 3);
    ret = protocol.consume(&session, final_data.data(), final_data.size(), &request, response);
    http2_flow_frame_summary_t final_updates;
    const bool final_parsed = summarize_http2_frames(response, final_updates);
    _test_case.assert(errorcode_t::success == ret && nullptr != request && "abcdef" == request->get_content(), __FUNCTION__,
                      "final DATA completes the request after appending its body");
    _test_case.assert(
        final_parsed && 1 == final_updates.window_updates.size() && 0 == final_updates.window_updates[0].first && 3 == final_updates.window_updates[0].second,
        __FUNCTION__, "final DATA replenishes connection credit without a redundant stream update");
    if (request) {
        request->release();
    }
}

}  // namespace

void testcase_gpt_http2_flow_control() {
    test_http2_flow_control_response_windows();
    test_http2_initial_window_size_delta();
    test_http2_settings_unused_flags();
    test_http2_initial_window_size_increase();
    test_http2_empty_data_end_stream_without_credit();
    test_http2_window_update_error_scope();
    test_http2_receive_connection_window_overflow();
    test_http2_receive_window_accounting();
}
