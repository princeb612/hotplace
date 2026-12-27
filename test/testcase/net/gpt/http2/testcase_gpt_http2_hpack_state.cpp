/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http2_hpack_state.cpp
 * @author GPT
 * @desc   HTTP/2 connection-scoped HPACK state and peer SETTINGS scenarios.
 */

#include <hotplace/test/testcase/net/sample.hpp>
#include <map>

// Scenario: inbound decoder and outbound encoder are directional contexts on one connection.
// Action: decode request fields, serialize response fields, and interleave two HTTP/2 streams.
// Expected: each direction keeps independent dynamic state while streams share their connection context.
void test_http2_hpack_connection_context_isolation() {
    _test_case.begin("HTTP/2 HPACK connection context isolation");

    http2_session session;
    hpack_dynamic_table& inbound_decoder = session.get_hpack_dyntable();
    hpack_dynamic_table& outbound_encoder = session.get_hpack_encoder_dyntable();

    _test_case.assert(&inbound_decoder != &outbound_encoder, __FUNCTION__, "independent directional table instances");

    // A field learned from a client request belongs only to the inbound decoder table.
    inbound_decoder.insert("x-request-context", "request-value");
    return_t ret = inbound_decoder.commit();
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "commit inbound decoder entry");

    size_t inbound_index = 0;
    size_t outbound_index = 0;
    match_result_t inbound_match = inbound_decoder.match(hpack_indexing, "x-request-context", "request-value", inbound_index);
    match_result_t outbound_match = outbound_encoder.match(hpack_indexing, "x-request-context", "request-value", outbound_index);
    _test_case.assert(match_result_t::all_matched_dynamic == inbound_match, __FUNCTION__, "inbound table resolves its dynamic entry");
    _test_case.assert(match_result_t::not_matched == outbound_match, __FUNCTION__, "outbound table does not inherit inbound entry");

    std::string name;
    std::string value;
    ret = inbound_decoder.select(0, inbound_index, name, value);
    _test_case.assert(errorcode_t::success == ret && "x-request-context" == name && "request-value" == value, __FUNCTION__,
                      "inbound dynamic index resolves in inbound table");
    ret = outbound_encoder.select(0, inbound_index, name, value);
    _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "inbound dynamic index is unavailable in outbound table");

    // A field learned by the response encoder must not appear in the inbound decoder table.
    outbound_encoder.insert("x-response-context", "response-value");
    ret = outbound_encoder.commit();
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "commit outbound encoder entry");

    size_t response_index = 0;
    match_result_t response_match = outbound_encoder.match(hpack_indexing, "x-response-context", "response-value", response_index);
    match_result_t request_match = inbound_decoder.match(hpack_indexing, "x-response-context", "response-value", inbound_index);
    _test_case.assert(match_result_t::all_matched_dynamic == response_match, __FUNCTION__, "outbound table resolves its dynamic entry");
    _test_case.assert(match_result_t::not_matched == request_match, __FUNCTION__, "inbound table does not inherit outbound entry");
    ret = outbound_encoder.select(0, response_index, name, value);
    _test_case.assert(errorcode_t::success == ret && "x-response-context" == name && "response-value" == value, __FUNCTION__,
                      "outbound dynamic index resolves in outbound table");
    ret = inbound_decoder.select(0, response_index, name, value);
    _test_case.assert(errorcode_t::success == ret && "x-request-context" == name && "request-value" == value, __FUNCTION__,
                      "same numeric index resolves against independent inbound table state");

    // Two streams on one connection share the inbound decoder and outbound encoder contexts.
    http2_session stream_session;
    http2_protocol stream_protocol;
    hpack_dynamic_table client_encoder_table;
    hpack_stream client_encoder;
    client_encoder.set_dyntable(&client_encoder_table).set_encode_flags(hpack_indexing | hpack_huffman);

    auto send_stream_headers = [&](uint32 stream_id, const char* method, const char* path, http_request** completed) -> return_t {
        client_encoder.begin()
            .encode_header(":method", method)
            .encode_header(":scheme", "https")
            .encode_header(":path", path)
            .encode_header(":authority", "example.com")
            .encode_header("x-connection-shared", "shared-value")
            .encode_header("x-request-context", "request-value");

        http2_frame_headers headers;
        headers.set_flags(h2_flag_end_headers | h2_flag_end_stream).set_stream_id(stream_id);
        headers.set_fragment(client_encoder.get_binary());

        binary_t wire;
        binary_t response;
        return_t write_ret = headers.write(wire);
        if (errorcode_t::success != write_ret) {
            return write_ret;
        }
        *completed = nullptr;
        return stream_protocol.consume(&stream_session, wire.data(), wire.size(), completed, response);
    };

    http_request* stream1_request = nullptr;
    ret = send_stream_headers(1, "GET", "/first", &stream1_request);
    _test_case.assert(errorcode_t::success == ret && nullptr != stream1_request, __FUNCTION__, "decode stream 1 request");
    if (stream1_request) {
        std::string shared_header;
        stream1_request->get_http_header().get("x-connection-shared", shared_header);
        _test_case.assert("GET" == stream1_request->get_method() && 0 == strcmp("/first", stream1_request->get_http_uri().get_uri()), __FUNCTION__,
                          "stream 1 request fields");
        _test_case.assert("shared-value" == shared_header, __FUNCTION__, "stream 1 indexed header field");
        _test_case.assert(stream1_request->get_hpack_dyntable() == &stream_session.get_hpack_encoder_dyntable(), __FUNCTION__,
                          "stream 1 response uses connection-level encoder table");

        // Exercise the real response serializer. The request-only pair must be emitted
        // as a literal because the response encoder and peer response decoder start empty.
        http_response response(stream1_request);
        response.compose(200);
        response.get_http_header().add("x-request-context", "request-value");
        binary_t response_wire;
        response.get_response_h2(response_wire);

        hpack_dynamic_table peer_response_decoder;
        http2_frame_headers peer_response_headers;
        peer_response_headers.set_hpack_dyntable(&peer_response_decoder);
        // get_response_h2() emits a sequence of frames (HEADERS followed by DATA).
        // http2_frame::read() intentionally accepts exactly one complete frame.
        size_t response_header_frame_size = 0;
        if (response_wire.size() >= 9) {
            const size_t payload_size =
                (static_cast<size_t>(response_wire[0]) << 16) | (static_cast<size_t>(response_wire[1]) << 8) | static_cast<size_t>(response_wire[2]);
            response_header_frame_size = 9 + payload_size;
        }
        const bool has_complete_headers_frame = response_header_frame_size >= 9 && response_header_frame_size <= response_wire.size() && response_wire[3] == 0x1;
        _test_case.assert(has_complete_headers_frame, __FUNCTION__, "serialized response starts with a complete HEADERS frame");

        size_t response_pos = 0;
        if (has_complete_headers_frame) {
            binary_t response_headers_wire(response_wire.begin(), response_wire.begin() + response_header_frame_size);
            ret = peer_response_headers.read(response_headers_wire.data(), response_headers_wire.size(), response_pos);
        } else {
            ret = errorcode_t::bad_data;
        }
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "read serialized response HEADERS frame");

        std::map<std::string, std::string> decoded_response_headers;
        if (errorcode_t::success == ret) {
            ret = peer_response_headers.read_compressed_header(peer_response_headers.get_fragment(), [&](const std::string& field_name, const std::string& field_value) {
                decoded_response_headers[field_name] = field_value;
            });
        }
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "decode response with independent peer context");
        _test_case.assert("200" == decoded_response_headers[":status"], __FUNCTION__, "peer decodes response status");
        _test_case.assert("request-value" == decoded_response_headers["x-request-context"], __FUNCTION__,
                          "peer decodes request-only pair without an invalid dynamic reference");
        _test_case.assert(match_result_t::not_matched == peer_response_decoder.match(hpack_indexing, "x-request-context", "request-value", response_index), __FUNCTION__,
                          "non-indexed response field does not enter peer dynamic table");
        _test_case.assert(
            match_result_t::all_matched_dynamic == stream_session.get_hpack_dyntable().match(hpack_indexing, "x-request-context", "request-value", inbound_index),
            __FUNCTION__, "request-only pair remains in inbound decoder context");
        _test_case.assert(
            match_result_t::not_matched == stream_session.get_hpack_encoder_dyntable().match(hpack_indexing, "x-request-context", "request-value", outbound_index),
            __FUNCTION__, "response serialization does not consult inbound-only entry");

        // Verify that ordinary response-direction indexing is shared with the peer decoder.
        hpack_encoder response_encoder;
        hpack_encoder peer_decoder;
        binary_t first_response_field;
        binary_t indexed_response_field;
        ret = response_encoder.encode(&stream_session.get_hpack_encoder_dyntable(), first_response_field, "x-response-indexed", "response-indexed-value",
                                      hpack_indexing | hpack_huffman);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "encode first indexed response field");
        size_t decode_pos = 0;
        name.clear();
        value.clear();
        ret = peer_decoder.decode(&peer_response_decoder, first_response_field.data(), first_response_field.size(), decode_pos, name, value);
        _test_case.assert(errorcode_t::success == ret && "x-response-indexed" == name && "response-indexed-value" == value, __FUNCTION__,
                          "peer decodes first indexed response field");
        peer_response_decoder.commit();

        ret = response_encoder.encode(&stream_session.get_hpack_encoder_dyntable(), indexed_response_field, "x-response-indexed", "response-indexed-value",
                                      hpack_indexing | hpack_huffman);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "encode repeated response field");
        _test_case.assert(indexed_response_field.size() < first_response_field.size() && (indexed_response_field[0] & 0x80), __FUNCTION__,
                          "repeated response field uses dynamic index");
        decode_pos = 0;
        name.clear();
        value.clear();
        ret = peer_decoder.decode(&peer_response_decoder, indexed_response_field.data(), indexed_response_field.size(), decode_pos, name, value);
        _test_case.assert(errorcode_t::success == ret && "x-response-indexed" == name && "response-indexed-value" == value, __FUNCTION__,
                          "peer resolves same-direction dynamic index");
        peer_response_decoder.commit();
        _test_case.assert(
            match_result_t::not_matched == stream_session.get_hpack_dyntable().match(hpack_indexing, "x-response-indexed", "response-indexed-value", inbound_index),
            __FUNCTION__, "response-direction indexed field remains absent from inbound decoder");
        stream1_request->release();
    }

    http_request* stream5_request = nullptr;
    ret = send_stream_headers(5, "POST", "/later", &stream5_request);
    _test_case.assert(errorcode_t::success == ret && nullptr != stream5_request, __FUNCTION__, "decode stream 5 request using shared HPACK state");
    if (stream5_request) {
        std::string shared_header;
        stream5_request->get_http_header().get("x-connection-shared", shared_header);
        _test_case.assert("POST" == stream5_request->get_method() && 0 == strcmp("/later", stream5_request->get_http_uri().get_uri()), __FUNCTION__,
                          "stream 5 request fields");
        _test_case.assert("shared-value" == shared_header, __FUNCTION__, "stream 5 resolves dynamic entry inserted by stream 1");
        _test_case.assert(stream5_request->get_hpack_dyntable() == &stream_session.get_hpack_encoder_dyntable(), __FUNCTION__,
                          "stream 5 response uses the same connection-level encoder table");
        stream5_request->release();
    }

    // Each network_session owns a separate protocol-extstate provider. Exercise the
    // same provider mechanism used by network_session without constructing a socket.
    network_protocol_extstate_provider connection_a;
    network_protocol_extstate_provider connection_b;
    http2_protocol equivalent_stream_protocol;
    http2_session* connection_a_state = static_cast<http2_session*>(connection_a.get_protocol_extstate(&stream_protocol));
    http2_session* connection_a_state_by_id = static_cast<http2_session*>(connection_a.get_protocol_extstate(&equivalent_stream_protocol));
    http2_session* connection_b_state = static_cast<http2_session*>(connection_b.get_protocol_extstate(&stream_protocol));
    _test_case.assert(nullptr != connection_a_state && connection_a_state == connection_a_state_by_id, __FUNCTION__,
                      "one connection provider reuses HTTP/2 state by protocol id");
    _test_case.assert(nullptr != connection_b_state && connection_a_state != connection_b_state, __FUNCTION__, "two connection providers allocate distinct HTTP/2 state");

    if (connection_a_state && connection_b_state) {
        connection_a_state->get_hpack_dyntable().insert("x-session-a-request", "a-request");
        connection_a_state->get_hpack_dyntable().commit();
        connection_a_state->get_hpack_encoder_dyntable().insert("x-session-a-response", "a-response");
        connection_a_state->get_hpack_encoder_dyntable().commit();

        size_t other_index = 0;
        _test_case.assert(
            match_result_t::all_matched_dynamic == connection_a_state->get_hpack_dyntable().match(hpack_indexing, "x-session-a-request", "a-request", other_index),
            __FUNCTION__, "connection A retains its inbound entry");
        _test_case.assert(match_result_t::not_matched == connection_b_state->get_hpack_dyntable().match(hpack_indexing, "x-session-a-request", "a-request", other_index),
                          __FUNCTION__, "connection A inbound entry is absent from connection B");
        _test_case.assert(match_result_t::all_matched_dynamic ==
                              connection_a_state->get_hpack_encoder_dyntable().match(hpack_indexing, "x-session-a-response", "a-response", other_index),
                          __FUNCTION__, "connection A retains its outbound entry");
        _test_case.assert(
            match_result_t::not_matched == connection_b_state->get_hpack_encoder_dyntable().match(hpack_indexing, "x-session-a-response", "a-response", other_index),
            __FUNCTION__, "connection A outbound entry is absent from connection B");
    }
}

// Scenario: a peer SETTINGS_HEADER_TABLE_SIZE constrains only the local outbound encoder.
// Action: reduce, acknowledge, restore, maximize, and zero the peer-advertised capacity.
// Expected: outbound entries are evicted as required; inbound capacity and entries remain unchanged.
void test_http2_peer_settings_header_table_size() {
    _test_case.begin("HTTP/2 peer SETTINGS_HEADER_TABLE_SIZE direction");

    http2_session session;
    hpack_dynamic_table& inbound_decoder = session.get_hpack_dyntable();
    hpack_dynamic_table& outbound_encoder = session.get_hpack_encoder_dyntable();

    const std::string large_name(128, 'n');
    const std::string large_value(128, 'v');

    inbound_decoder.insert("x-inbound-only", "request-value");
    return_t ret = inbound_decoder.commit();
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "commit inbound decoder entry");

    outbound_encoder.insert(large_name, large_value);
    ret = outbound_encoder.commit();
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "commit outbound entry within the initial capacity");

    const size_t inbound_capacity = inbound_decoder.get_capacity();
    const size_t outbound_initial_capacity = outbound_encoder.get_capacity();
    _test_case.assert(4096 == inbound_capacity && 4096 == outbound_initial_capacity, __FUNCTION__, "default directional capacities");

    http2_protocol protocol;
    auto consume_peer_setting = [&](uint32 capacity) -> return_t {
        http2_frame_settings peer_settings;
        peer_settings.add(h2_settings_header_table_size, capacity);
        binary_t settings_wire;
        binary_t settings_response;
        return_t write_ret = peer_settings.write(settings_wire);
        if (errorcode_t::success != write_ret) {
            return write_ret;
        }
        http_request* completed_request = nullptr;
        return_t consume_ret = protocol.consume(&session, settings_wire.data(), settings_wire.size(), &completed_request, settings_response);
        _test_case.assert(nullptr == completed_request, __FUNCTION__, "SETTINGS does not complete a request");
        return consume_ret;
    };
    auto consume_peer_settings_ack = [&]() -> return_t {
        http2_frame_settings peer_ack;
        peer_ack.set_flags(h2_flag_ack);
        binary_t settings_wire;
        binary_t settings_response;
        return_t write_ret = peer_ack.write(settings_wire);
        if (errorcode_t::success != write_ret) {
            return write_ret;
        }
        http_request* completed_request = nullptr;
        return_t consume_ret = protocol.consume(&session, settings_wire.data(), settings_wire.size(), &completed_request, settings_response);
        _test_case.assert(nullptr == completed_request, __FUNCTION__, "SETTINGS ACK does not complete a request");
        return consume_ret;
    };

    ret = consume_peer_setting(256);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "consume peer SETTINGS_HEADER_TABLE_SIZE reduction");
    _test_case.assert(256 == outbound_encoder.get_capacity(), __FUNCTION__, "peer setting constrains outbound encoder capacity");
    _test_case.assert(inbound_capacity == inbound_decoder.get_capacity(), __FUNCTION__, "peer setting does not change inbound decoder capacity");
    _test_case.assert(1 == inbound_decoder.get_entries(), __FUNCTION__, "inbound decoder state remains intact");
    _test_case.assert(0 == outbound_encoder.get_entries(), __FUNCTION__, "reducing peer limit evicts the oversized outbound entry");

    // A peer's limit must not constrain entries learned while decoding its requests.
    // The same entry is larger than 256 octets but still fits the inbound 4096-octet table.
    inbound_decoder.insert(large_name, large_value);
    ret = inbound_decoder.commit();
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "inbound decoder accepts an entry larger than the peer's advertised limit");
    _test_case.assert(2 == inbound_decoder.get_entries(), __FUNCTION__, "inbound decoder retains its large entry");

    outbound_encoder.insert("x-outbound-small", "response-value");
    ret = outbound_encoder.commit();
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "outbound encoder accepts an entry within the peer's limit");
    _test_case.assert(1 == outbound_encoder.get_entries(), __FUNCTION__, "small outbound entry is retained");

    outbound_encoder.insert(large_name, large_value);
    ret = outbound_encoder.commit();
    _test_case.assert(errorcode_t::insufficient == ret, __FUNCTION__, "outbound encoder rejects an entry larger than the peer's limit");
    _test_case.assert(256 == outbound_encoder.get_capacity(), __FUNCTION__, "oversized outbound entry preserves the peer limit");
    _test_case.assert(0 == outbound_encoder.get_entries(), __FUNCTION__, "oversized outbound entry empties the outbound dynamic table");
    _test_case.assert(2 == inbound_decoder.get_entries(), __FUNCTION__, "outbound eviction leaves inbound decoder entries intact");

    ret = consume_peer_settings_ack();
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "consume peer SETTINGS acknowledgement");
    _test_case.assert(256 == outbound_encoder.get_capacity(), __FUNCTION__, "SETTINGS ACK does not alter outbound encoder capacity");
    _test_case.assert(inbound_capacity == inbound_decoder.get_capacity(), __FUNCTION__, "SETTINGS ACK does not alter inbound decoder capacity");

    ret = consume_peer_setting(4096);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "consume peer SETTINGS_HEADER_TABLE_SIZE increase");
    _test_case.assert(4096 == outbound_encoder.get_capacity(), __FUNCTION__, "peer setting restores outbound encoder capacity");
    _test_case.assert(inbound_capacity == inbound_decoder.get_capacity(), __FUNCTION__, "peer setting increase does not alter inbound decoder capacity");
    _test_case.assert(2 == inbound_decoder.get_entries(), __FUNCTION__, "inbound decoder entries survive outbound capacity increase");
    _test_case.assert(0 == outbound_encoder.get_entries(), __FUNCTION__, "increasing outbound capacity does not resurrect evicted entries");

    ret = consume_peer_setting(0xffffffffu);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "consume maximum 32-bit peer SETTINGS_HEADER_TABLE_SIZE");
    _test_case.assert(static_cast<size_t>(0xffffffffu) == outbound_encoder.get_capacity(), __FUNCTION__, "outbound encoder accepts the full 32-bit peer limit");
    _test_case.assert(inbound_capacity == inbound_decoder.get_capacity(), __FUNCTION__, "maximum peer setting does not alter inbound decoder capacity");
    _test_case.assert(2 == inbound_decoder.get_entries(), __FUNCTION__, "maximum peer setting preserves inbound decoder entries");

    ret = consume_peer_setting(0);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "consume zero peer SETTINGS_HEADER_TABLE_SIZE");
    _test_case.assert(0 == outbound_encoder.get_capacity(), __FUNCTION__, "zero peer setting disables outbound dynamic table capacity");
    _test_case.assert(inbound_capacity == inbound_decoder.get_capacity(), __FUNCTION__, "zero peer setting still leaves inbound decoder capacity unchanged");
    _test_case.assert(2 == inbound_decoder.get_entries(), __FUNCTION__, "inbound decoder entries survive outbound eviction");
    _test_case.assert(0 == outbound_encoder.get_entries(), __FUNCTION__, "zero outbound capacity leaves the outbound table empty");
}

// Scenario: HPACK size updates may span HEADERS and CONTINUATION only before the first field.
// Action: split leading updates across frames, then try a late update in another header block.
// Expected: leading updates apply; a late update is rejected without changing connection table capacity.
void test_http2_hpack_size_update_across_continuation() {
    _test_case.begin("HTTP/2 HPACK size update state across HEADERS and CONTINUATION");

    http2_session session;
    http2_protocol protocol;
    http_request* completed_request = nullptr;
    binary_t response;

    auto consume_frame = [&](http2_frame& frame) -> return_t {
        binary_t wire;
        return_t ret = frame.write(wire);
        if (errorcode_t::success != ret) {
            return ret;
        }
        completed_request = nullptr;
        response.clear();
        return protocol.consume(&session, wire.data(), wire.size(), &completed_request, response);
    };

    // Multiple size updates may span HEADERS and CONTINUATION while no field
    // representation has appeared in the header block.
    http2_frame_headers headers;
    headers.set_stream_id(1);
    headers.set_fragment(binary_t{0x3f, 0xe1, 0x07});  // 1024
    return_t ret = consume_frame(headers);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "HEADERS accepts the first size update");
    _test_case.assert(1024 == session.get_hpack_dyntable().get_capacity(), __FUNCTION__, "HEADERS applies the first capacity update");

    http2_frame_continuation continuation_update;
    continuation_update.set_stream_id(1);
    continuation_update.set_fragment(binary_t{0x3f, 0xe1, 0x0f});  // 2048
    ret = consume_frame(continuation_update);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "CONTINUATION accepts another leading size update");
    _test_case.assert(2048 == session.get_hpack_dyntable().get_capacity(), __FUNCTION__, "CONTINUATION applies the second capacity update");

    http2_frame_continuation continuation_field;
    continuation_field.set_flags(h2_flag_end_headers).set_stream_id(1);
    continuation_field.set_fragment(binary_t{0x82});  // :method: GET
    ret = consume_frame(continuation_field);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "CONTINUATION accepts the first field after size updates");
    _test_case.assert(nullptr == completed_request, __FUNCTION__, "header block without END_STREAM does not complete a request");

    // A new header block starts on another stream. Once its first field is seen,
    // a size update in the following CONTINUATION must be rejected.
    http2_frame_headers field_headers;
    field_headers.set_stream_id(3);
    field_headers.set_fragment(binary_t{0x82});
    ret = consume_frame(field_headers);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "second HEADERS frame decodes its first field");

    http2_frame_continuation late_update;
    late_update.set_flags(h2_flag_end_headers).set_stream_id(3);
    late_update.set_fragment(binary_t{0x3f, 0xe1, 0x07});  // 1024
    ret = consume_frame(late_update);
    _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "CONTINUATION rejects a size update after a field");
    _test_case.assert(2048 == session.get_hpack_dyntable().get_capacity(), __FUNCTION__, "rejected late update leaves connection table capacity unchanged");
    _test_case.assert(nullptr == completed_request, __FUNCTION__, "invalid header block does not produce a request");
}

void testcase_gpt_http2_hpack_state() {
    test_http2_hpack_connection_context_isolation();
    test_http2_peer_settings_header_table_size();
    test_http2_hpack_size_update_across_continuation();
}
