/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_http2_frame.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 *
 */
#include <hotplace/test/testcase/net/sample.hpp>
#include <limits>

void do_test_http2_frame(http2_frame* frame1, http2_frame* frame2, const char* text, const char* expect) {
    binary_t bin_f1;
    binary_t bin_f2;
    binary_t bin_expect = base16_decode_rfc(expect);

    // write a composed http2_frame context into binary
    frame1->write(bin_f1);
    _logger->hdump("frame", bin_f1, 16, 3);

    // human-readable
    _logger->write([&](basic_stream& bs) -> void { frame1->dump(&bs); });

    // comparison
    _test_case.assert(bin_f1 == bin_expect, __FUNCTION__, "%s #compose", text);

    // read from bytestream
    size_t pos = 0;
    frame2->read(bin_expect.data(), bin_expect.size(), pos);
    frame2->write(bin_f2);

    _logger->hdump("dump", bin_f2, 16, 3);

    // comparison
    _test_case.assert(bin_f1 == bin_f2, __FUNCTION__, "%s #read", text);
}

void test_http2_frame() {
    // const OPTION& option = _cmdline->value();
    _test_case.begin("HTTP/2 Frame");

    basic_stream bs;

    // A client connection preface may be followed by a partial frame header.
    // consume() must validate the remaining bytes at the post-preface offset
    // before reading any header fields.
    {
        const binary_t preface = to_binary("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        http2_frame_settings settings;
        binary_t frame_header;
        settings.write(frame_header);

        http2_protocol protocol;
        binary_t partial_type_input = preface;
        partial_type_input.insert(partial_type_input.end(), frame_header.begin(), frame_header.begin() + RTL_FIELD_SIZE(http2_frame_header_t, len));
        basic_stream partial_type_stream;
        partial_type_stream.write(partial_type_input.data(), partial_type_input.size());
        size_t consumed_size = 0;
        protocol_state_t partial_type_state = protocol_state_t::complete;
        return_t partial_type_ret = protocol.read_stream(&partial_type_stream, &consumed_size, &partial_type_state);
        _test_case.assert((errorcode_t::success == partial_type_ret) && (protocol_state_t::data == partial_type_state) && (0 == consumed_size), __FUNCTION__,
                          "wait for the frame type octet after the client connection preface");

        // Every proper prefix of the 24-octet client preface is incomplete,
        // not a frame and not a completed protocol unit.
        for (size_t preface_size = 1; preface_size < preface.size(); ++preface_size) {
            basic_stream fragmented_preface;
            fragmented_preface.write(preface.data(), preface_size);
            size_t fragmented_consumed = 0;
            protocol_state_t fragmented_state = protocol_state_t::complete;
            return_t fragmented_ret = protocol.read_stream(&fragmented_preface, &fragmented_consumed, &fragmented_state);
            _test_case.assert((errorcode_t::success == fragmented_ret) && (protocol_state_t::data == fragmented_state) && (0 == fragmented_consumed), __FUNCTION__,
                              "wait for the remaining client-preface octets (%llu/24)", static_cast<unsigned long long>(preface_size));

            fragmented_preface.write(preface.data() + preface_size, preface.size() - preface_size);
            fragmented_preface.write(frame_header.data(), frame_header.size());
            fragmented_consumed = 0;
            fragmented_state = protocol_state_t::data;
            fragmented_ret = protocol.read_stream(&fragmented_preface, &fragmented_consumed, &fragmented_state);
            _test_case.assert((errorcode_t::success == fragmented_ret) && (protocol_state_t::complete == fragmented_state) &&
                                  (preface.size() + frame_header.size() == fragmented_consumed),
                              __FUNCTION__, "complete the preface and initial SETTINGS after a %llu-octet fragment", static_cast<unsigned long long>(preface_size));
        }

        // After the "PRI *" discriminator, any received octet that differs
        // from the corresponding preface octet is a malformed preface.
        for (size_t altered_offset = 5; altered_offset < preface.size(); ++altered_offset) {
            binary_t altered_preface = preface;
            altered_preface[altered_offset] ^= 0x01;
            basic_stream altered_stream;
            altered_stream.write(altered_preface.data(), altered_preface.size());
            size_t altered_consumed = 0;
            protocol_state_t altered_state = protocol_state_t::data;
            return_t altered_ret = protocol.read_stream(&altered_stream, &altered_consumed, &altered_state);
            _test_case.assert((errorcode_t::bad_data == altered_ret) && (protocol_state_t::crash == altered_state) && (0 == altered_consumed), __FUNCTION__,
                              "report altered client-preface octet at offset %llu as a connection error", static_cast<unsigned long long>(altered_offset));

            // The first mismatching octet is sufficient to identify the
            // malformed preface; do not wait for the remaining preface bytes.
            binary_t altered_prefix(altered_preface.begin(), altered_preface.begin() + altered_offset + 1);
            basic_stream altered_prefix_stream;
            altered_prefix_stream.write(altered_prefix.data(), altered_prefix.size());
            size_t altered_prefix_consumed = 0;
            protocol_state_t altered_prefix_state = protocol_state_t::data;
            return_t altered_prefix_ret = protocol.read_stream(&altered_prefix_stream, &altered_prefix_consumed, &altered_prefix_state);
            _test_case.assert((errorcode_t::bad_data == altered_prefix_ret) && (protocol_state_t::crash == altered_prefix_state) && (0 == altered_prefix_consumed),
                              __FUNCTION__, "report the first mismatching preface octet immediately at offset %llu", static_cast<unsigned long long>(altered_offset));
        }

        // A complete preface is accepted only when its first frame is SETTINGS.
        {
            binary_t initial_settings = preface;
            initial_settings.insert(initial_settings.end(), frame_header.begin(), frame_header.end());
            basic_stream initial_stream;
            initial_stream.write(initial_settings.data(), initial_settings.size());
            size_t initial_consumed = 0;
            protocol_state_t initial_state = protocol_state_t::data;
            return_t initial_ret = protocol.read_stream(&initial_stream, &initial_consumed, &initial_state);
            _test_case.assert((errorcode_t::success == initial_ret) && (protocol_state_t::complete == initial_state) && (initial_settings.size() == initial_consumed),
                              __FUNCTION__, "consume the complete client preface and initial SETTINGS frame");

            http2_session initial_session;
            http_request* initial_request = nullptr;
            binary_t initial_response;
            return_t initial_consume_ret = protocol.consume(&initial_session, initial_settings.data(), initial_settings.size(), &initial_request, initial_response);

            // The server answers the client's initial SETTINGS with its own
            // SETTINGS frame followed by a SETTINGS acknowledgement. This is
            // connection setup, not an HTTP request/response.
            basic_stream initial_response_stream;
            return_t initial_response_stream_ret = initial_response_stream.write(initial_response.data(), initial_response.size());
            http2_protocol initial_response_protocol;
            size_t initial_server_settings_size = 0;
            protocol_state_t initial_server_settings_state = protocol_state_t::data;
            return_t initial_server_settings_framing_ret =
                (errorcode_t::success == initial_response_stream_ret)
                    ? initial_response_protocol.read_stream(&initial_response_stream, &initial_server_settings_size, &initial_server_settings_state)
                    : initial_response_stream_ret;

            size_t initial_server_settings_pos = 0;
            http2_frame_settings initial_server_settings;
            return_t initial_server_settings_ret = errorcode_t::bad_data;
            if ((errorcode_t::success == initial_server_settings_framing_ret) && (protocol_state_t::complete == initial_server_settings_state) &&
                (initial_server_settings_size <= initial_response.size())) {
                initial_server_settings_ret = initial_server_settings.read(initial_response.data(), initial_server_settings_size, initial_server_settings_pos);
            }
            uint32 initial_server_push = 1;
            return_t initial_server_push_ret = initial_server_settings.find(h2_settings_enable_push, initial_server_push);

            const size_t initial_ack_size = (initial_server_settings_size <= initial_response.size()) ? initial_response.size() - initial_server_settings_size : 0;
            size_t initial_ack_pos = 0;
            http2_frame_settings initial_settings_ack;
            return_t initial_ack_ret = errorcode_t::bad_data;
            if (initial_ack_size >= sizeof(http2_frame_header_t)) {
                initial_ack_ret = initial_settings_ack.read(initial_response.data() + initial_server_settings_size, initial_ack_size, initial_ack_pos);
            }
            const bool initial_handshake_response_valid =
                (errorcode_t::success == initial_consume_ret) && (nullptr == initial_request) && (errorcode_t::success == initial_server_settings_framing_ret) &&
                (protocol_state_t::complete == initial_server_settings_state) && (errorcode_t::success == initial_server_settings_ret) &&
                (initial_server_settings_size == initial_server_settings_pos) && (0 == initial_server_settings.get_stream_id()) &&
                (errorcode_t::success == initial_server_push_ret) && (0 == initial_server_push) && (errorcode_t::success == initial_ack_ret) &&
                (0 == initial_settings_ack.get_stream_id()) && (0 != (initial_settings_ack.get_flags() & h2_flag_ack)) &&
                (0 == initial_settings_ack.get_payload_size()) && (initial_ack_pos == initial_ack_size) &&
                (initial_server_settings_size + initial_ack_size == initial_response.size());
            _test_case.assert(initial_handshake_response_valid, __FUNCTION__,
                              "consume initial preface and SETTINGS without an HTTP request, returning server SETTINGS and ACK");
            if (nullptr != initial_request) {
                initial_request->release();
            }

            binary_t following_frames = initial_settings;
            following_frames.insert(following_frames.end(), frame_header.begin(), frame_header.end());
            basic_stream following_stream;
            following_stream.write(following_frames.data(), following_frames.size());
            size_t first_consumed = 0;
            protocol_state_t first_state = protocol_state_t::data;
            return_t first_ret = protocol.read_stream(&following_stream, &first_consumed, &first_state);
            _test_case.assert((errorcode_t::success == first_ret) && (protocol_state_t::complete == first_state) && (initial_settings.size() == first_consumed),
                              __FUNCTION__, "stop at the initial preface/SETTINGS frame boundary");
            following_stream.cut(0, first_consumed);
            size_t next_consumed = 0;
            protocol_state_t next_state = protocol_state_t::data;
            return_t next_ret = protocol.read_stream(&following_stream, &next_consumed, &next_state);
            _test_case.assert((errorcode_t::success == next_ret) && (protocol_state_t::complete == next_state) && (frame_header.size() == next_consumed), __FUNCTION__,
                              "parse the frame following the initial client SETTINGS frame");

            http2_frame_headers first_headers;
            first_headers.set_stream_id(1);
            binary_t non_settings = preface;
            first_headers.write(non_settings);
            basic_stream non_settings_stream;
            non_settings_stream.write(non_settings.data(), non_settings.size());
            size_t non_settings_consumed = 0;
            protocol_state_t non_settings_state = protocol_state_t::data;
            return_t non_settings_ret = protocol.read_stream(&non_settings_stream, &non_settings_consumed, &non_settings_state);
            _test_case.assert((errorcode_t::bad_data == non_settings_ret) && (protocol_state_t::crash == non_settings_state) && (0 == non_settings_consumed),
                              __FUNCTION__, "report a non-SETTINGS first frame as a connection error");
        }

        // A mutated discriminator does not identify the HTTP/2 client-preface path.
        // It must not be claimed as an HTTP/2 protocol unit by either classifier or parser.
        // The altered bytes may be unrelated input; do not force them into a connection
        // preface error solely because they resemble part of the fixed magic.
        for (size_t altered_offset = 0; altered_offset < 5; ++altered_offset) {
            binary_t altered_preface = preface;
            altered_preface[altered_offset] ^= 0x01;
            return_t altered_kind = protocol.is_kind_of(altered_preface.data(), altered_preface.size());
            _test_case.assert(errorcode_t::mismatch == altered_kind, __FUNCTION__, "do not classify altered preface discriminator octet %llu as HTTP/2",
                              static_cast<unsigned long long>(altered_offset));

            basic_stream altered_stream;
            altered_stream.write(altered_preface.data(), altered_preface.size());
            size_t altered_consumed = 0;
            protocol_state_t altered_state = protocol_state_t::complete;
            return_t altered_ret = protocol.read_stream(&altered_stream, &altered_consumed, &altered_state);
            _test_case.assert((errorcode_t::success == altered_ret) && (protocol_state_t::complete != altered_state) && (0 == altered_consumed), __FUNCTION__,
                              "do not accept altered preface discriminator octet at offset %llu", static_cast<unsigned long long>(altered_offset));
        }

        for (size_t header_size = 1; header_size < sizeof(http2_frame_header_t); ++header_size) {
            binary_t input = preface;
            input.insert(input.end(), frame_header.begin(), frame_header.begin() + header_size);

            http2_session session;
            http_request* request = nullptr;
            binary_t response;
            return_t ret = protocol.consume(&session, input.data(), input.size(), &request, response);
            const bool rejected = (errorcode_t::bad_data == ret) && (nullptr == request) && response.empty();
            _test_case.assert(rejected, __FUNCTION__, "reject %llu-byte partial frame header after client connection preface",
                              static_cast<unsigned long long>(header_size));
            if (nullptr != request) {
                request->release();
            }
        }
    }

    // A frame reader must reject invalid caller cursors before adding the
    // fixed header width or passing the cursor to the payload decoder.
    {
        http2_frame_settings valid_settings;
        valid_settings.add(h2_settings_initial_window_size, 65535);
        binary_t wire;
        valid_settings.write(wire);

        const size_t invalid_positions[] = {wire.size() + 1, std::numeric_limits<size_t>::max()};
        for (const size_t invalid_pos : invalid_positions) {
            http2_frame_settings reader;
            size_t pos = invalid_pos;
            return_t ret = reader.read(wire.data(), wire.size(), pos);
            _test_case.assert(errorcode_t::bad_data == ret && invalid_pos == pos, __FUNCTION__,
                              "reject an out-of-range HTTP/2 frame cursor without changing it (pos=%llu)", static_cast<unsigned long long>(invalid_pos));
        }
    }

    // RFC 9113 §4.1: locally supplied stream identifiers are 31-bit values.
    // The frame setter normalizes the reserved high bit before serialization.
    {
        http2_frame_data source_frame;
        source_frame.set_stream_id(0x80000001);
        binary_t wire;
        return_t write_ret = source_frame.write(wire);
        const bool normalized = (errorcode_t::success == write_ret) && (1 == source_frame.get_stream_id()) && (0 == (wire[5] & 0x80));

        http2_frame_data decoded_frame;
        size_t pos = 0;
        return_t read_ret = (errorcode_t::success == write_ret) ? decoded_frame.read(wire.data(), wire.size(), pos) : write_ret;
        const bool roundtrip = (errorcode_t::success == read_ret) && (wire.size() == pos) && (1 == decoded_frame.get_stream_id());
        _test_case.assert(normalized && roundtrip, __FUNCTION__, "mask reserved high bit from caller-supplied stream identifier before frame serialization");
    }

    // RFC 9113 §6.8 requires GOAWAY to use stream identifier zero.
    // SETTINGS and PING are connection-scoped as well. Changing a frame type
    // must not retain a stream identifier assigned while it had another type.
    {
        http2_frame_goaway goaway;
        goaway.set_stream_id(1);
        binary_t goaway_wire;
        return_t goaway_write = goaway.write(goaway_wire);
        const bool direct_setter = (errorcode_t::success == goaway_write) && (0 == goaway.get_stream_id()) && (0 == goaway_wire[5]);

        http2_frame_goaway typed_frame;
        typed_frame.set_type(h2_frame_data).set_stream_id(3).set_type(h2_frame_goaway);
        binary_t typed_wire;
        return_t typed_write = typed_frame.write(typed_wire);
        const bool type_transition = (errorcode_t::success == typed_write) && (0 == typed_frame.get_stream_id()) && (typed_wire.size() == 17) && (0 == typed_wire[5]);

        http2_frame_settings settings;
        settings.set_stream_id(5);
        binary_t settings_wire;
        return_t settings_write = settings.write(settings_wire);
        const bool settings_scope = (errorcode_t::success == settings_write) && (0 == settings.get_stream_id()) &&
                                    (settings_wire.size() >= sizeof(http2_frame_header_t)) && (0 == settings_wire[5]) && (0 == settings_wire[6]) &&
                                    (0 == settings_wire[7]) && (0 == settings_wire[8]);

        http2_frame_ping ping;
        ping.set_stream_id(7);
        binary_t ping_wire;
        return_t ping_write = ping.write(ping_wire);
        const bool ping_scope = (errorcode_t::success == ping_write) && (0 == ping.get_stream_id()) && (ping_wire.size() >= sizeof(http2_frame_header_t)) &&
                                (0 == ping_wire[5]) && (0 == ping_wire[6]) && (0 == ping_wire[7]) && (0 == ping_wire[8]);

        _test_case.assert(direct_setter && type_transition && settings_scope && ping_scope, __FUNCTION__,
                          "GOAWAY, SETTINGS, and PING always serialize a zero common-header Stream Identifier");
    }

    // ALTSVC supports both connection-level (zero) and stream-level identifiers.
    {
        http2_frame_alt_svc altsvc;
        altsvc.set_origin(to_binary("https://example.com"));
        altsvc.set_altsvc(to_binary("h3=\":443\""));
        altsvc.set_stream_id(0x80000007);
        binary_t wire;
        return_t ret = altsvc.write(wire);
        _test_case.assert(errorcode_t::success == ret && 7 == altsvc.get_stream_id() && 0 == (wire[5] & 0x80), __FUNCTION__,
                          "ALTSVC retains its stream scope while masking the reserved high bit");
    }

    // SETTINGS

    http2_frame_settings frame_settings;
    frame_settings.add(h2_settings_enable_push, 0).add(h2_settings_max_concurrent_streams, 100).add(h2_settings_initial_window_size, 0xa00000);

    // test
    {
        const char* expect_settings =
            "00 00 12 04 00 00 00 00 00 00 02 00 00 00 00 00"
            "03 00 00 00 64 00 04 00 A0 00 00 -- -- -- -- --";

        http2_frame_settings frame;
        do_test_http2_frame(&frame_settings, &frame, "SETTINGS Frame", expect_settings);
    }

    // RFC 9113 §6.5.2: the peer may advertise its willingness to receive push,
    // but this server must advertise ENABLE_PUSH as zero (or omit it).
    {
        auto verify_server_enable_push = [](bool include_peer_setting, uint32 peer_value, bool check_peer_preference, bool expected_peer_preference,
                                            const char* scenario) -> void {
            http2_frame_settings peer_settings;
            if (include_peer_setting) {
                peer_settings.add(h2_settings_enable_push, peer_value);
            }
            binary_t input;
            peer_settings.write(input);

            http2_protocol protocol;
            http2_session session;
            http_request* request = nullptr;
            binary_t response;
            return_t ret = protocol.consume(&session, input.data(), input.size(), &request, response);

            basic_stream response_stream;
            return_t stream_ret = response_stream.write(response.data(), response.size());
            http2_protocol response_protocol;
            size_t server_settings_size = 0;
            protocol_state_t server_settings_state = protocol_state_t::data;
            return_t framing_ret =
                (errorcode_t::success == stream_ret) ? response_protocol.read_stream(&response_stream, &server_settings_size, &server_settings_state) : stream_ret;

            size_t pos = 0;
            http2_frame_settings server_settings;
            return_t settings_ret = errorcode_t::bad_data;
            if ((errorcode_t::success == framing_ret) && (protocol_state_t::complete == server_settings_state) && (server_settings_size <= response.size())) {
                settings_ret = server_settings.read(response.data(), server_settings_size, pos);
            }
            uint32 server_push = 1;
            return_t find_ret = server_settings.find(h2_settings_enable_push, server_push);

            const size_t ack_size = (server_settings_size <= response.size()) ? response.size() - server_settings_size : 0;
            size_t ack_pos = 0;
            http2_frame_settings ack_settings;
            return_t ack_ret = errorcode_t::bad_data;
            if (ack_size >= sizeof(http2_frame_header_t)) {
                ack_ret = ack_settings.read(response.data() + server_settings_size, ack_size, ack_pos);
            }
            const bool peer_preference_valid = (false == check_peer_preference) || (session.is_push_enabled() == expected_peer_preference);
            const bool valid = (errorcode_t::success == ret) && (nullptr == request) && (errorcode_t::success == framing_ret) &&
                               (protocol_state_t::complete == server_settings_state) && (errorcode_t::success == settings_ret) && (server_settings_size == pos) &&
                               (0 == server_settings.get_stream_id()) && (errorcode_t::success == find_ret) && (0 == server_push) && (errorcode_t::success == ack_ret) &&
                               (0 == ack_settings.get_stream_id()) && (0 != (ack_settings.get_flags() & h2_flag_ack)) && (0 == ack_settings.get_payload_size()) &&
                               (ack_pos == ack_size) && (server_settings_size + ack_size == response.size()) && peer_preference_valid;
            _test_case.assert(valid, __FUNCTION__, "%s", scenario);
            if (nullptr != request) {
                request->release();
            }
        };

        verify_server_enable_push(true, 1, true, true, "accept peer ENABLE_PUSH=1, preserve peer push preference, and advertise server ENABLE_PUSH=0");
        verify_server_enable_push(true, 0, true, false, "preserve peer ENABLE_PUSH=0 and advertise server ENABLE_PUSH=0");
        verify_server_enable_push(false, 0, false, false, "advertise server ENABLE_PUSH=0 when the peer omits the setting");

        http2_frame_settings invalid_peer_settings;
        invalid_peer_settings.add(h2_settings_enable_push, 2);
        binary_t invalid_input;
        invalid_peer_settings.write(invalid_input);
        http2_protocol protocol;
        http2_session session;
        http_request* request = nullptr;
        binary_t response;
        return_t ret = protocol.consume(&session, invalid_input.data(), invalid_input.size(), &request, response);
        http2_frame_goaway goaway;
        size_t pos = 0;
        return_t decode_ret = goaway.read(response.data(), response.size(), pos);
        const bool invalid_peer_value_rejected = (errorcode_t::success == ret) && (nullptr == request) && (errorcode_t::success == decode_ret) &&
                                                 (0 == goaway.get_stream_id()) && (h2_protocol_error == goaway.get_errorcode()) && (pos == response.size());
        _test_case.assert(invalid_peer_value_rejected, __FUNCTION__, "reject peer SETTINGS_ENABLE_PUSH values other than zero or one");
        if (nullptr != request) {
            request->release();
        }
    }

    // Malformed SETTINGS inputs start with production-serialized valid frames and
    // receive only the mutation needed to exercise the invalid payload boundary.
    {
        auto make_valid_settings = []() -> binary_t {
            http2_frame_settings valid;
            valid.add(h2_settings_initial_window_size, 65535);
            binary_t wire;
            valid.write(wire);
            return wire;
        };
        auto set_payload_length = [](binary_t& wire, uint32 length) -> void {
            wire[0] = static_cast<byte_t>((length >> 16) & 0xff);
            wire[1] = static_cast<byte_t>((length >> 8) & 0xff);
            wire[2] = static_cast<byte_t>(length & 0xff);
        };

        for (uint32 payload_size = 1; payload_size < sizeof(http2_setting_t); ++payload_size) {
            binary_t input = make_valid_settings();
            input.resize(sizeof(http2_frame_header_t) + payload_size);
            set_payload_length(input, payload_size);

            http2_frame_settings frame;
            size_t pos = 0;
            return_t ret = frame.read(input.data(), input.size(), pos);
            _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "reject incomplete SETTINGS tuple payload length %u", payload_size);
            _test_case.assert(0 == pos, __FUNCTION__, "preserve input position for %u-octet SETTINGS payload", payload_size);
        }

        binary_t ack_with_payload = make_valid_settings();
        ack_with_payload[4] |= h2_flag_ack;
        http2_frame_settings ack_frame;
        size_t pos = 0;
        return_t ret = ack_frame.read(ack_with_payload.data(), ack_with_payload.size(), pos);
        _test_case.assert(errorcode_t::bad_data == ret && 0 == pos, __FUNCTION__, "reject non-empty SETTINGS ACK payload");

        binary_t truncated = make_valid_settings();
        truncated.pop_back();  // Keep the production header's declared length; remove one payload octet.
        http2_frame_settings truncated_frame;
        pos = 0;
        ret = truncated_frame.read(truncated.data(), truncated.size(), pos);
        _test_case.assert(errorcode_t::bad_data == ret && 0 == pos, __FUNCTION__, "reject truncated declared SETTINGS payload");

        // A malformed tuple length is a connection-level FRAME_SIZE_ERROR on the protocol path.
        binary_t malformed_tuple = make_valid_settings();
        malformed_tuple.push_back(0);
        set_payload_length(malformed_tuple, static_cast<uint32>(sizeof(http2_setting_t) + 1));
        http2_protocol protocol;
        http2_session session;
        http_request* request = nullptr;
        binary_t response;
        ret = protocol.consume(&session, malformed_tuple.data(), malformed_tuple.size(), &request, response);
        http2_frame_goaway goaway;
        pos = 0;
        return_t decoded = goaway.read(response.data(), response.size(), pos);
        _test_case.assert(errorcode_t::success == ret && nullptr == request && errorcode_t::success == decoded && 0 == goaway.get_stream_id() &&
                              h2_frame_size_error == goaway.get_errorcode(),
                          __FUNCTION__, "map malformed SETTINGS tuple length to connection FRAME_SIZE_ERROR");
        if (request) {
            request->release();
        }

        binary_t truncated_protocol = make_valid_settings();
        truncated_protocol.pop_back();
        http2_session truncated_session;
        request = nullptr;
        response.clear();
        ret = protocol.consume(&truncated_session, truncated_protocol.data(), truncated_protocol.size(), &request, response);
        http2_frame_goaway truncated_goaway;
        pos = 0;
        decoded = truncated_goaway.read(response.data(), response.size(), pos);
        _test_case.assert(errorcode_t::success == ret && nullptr == request && errorcode_t::success == decoded && 0 == truncated_goaway.get_stream_id() &&
                              h2_frame_size_error == truncated_goaway.get_errorcode(),
                          __FUNCTION__, "map truncated SETTINGS payload to connection FRAME_SIZE_ERROR");

        auto expect_settings_goaway = [&protocol](const binary_t& input, uint32 expected_error, const char* scenario) -> void {
            http2_session test_session;
            http_request* test_request = nullptr;
            binary_t test_response;
            return_t consume_ret = protocol.consume(&test_session, input.data(), input.size(), &test_request, test_response);
            http2_frame_goaway test_goaway;
            size_t response_pos = 0;
            return_t decode_ret = test_goaway.read(test_response.data(), test_response.size(), response_pos);
            const bool valid = (errorcode_t::success == consume_ret) && (nullptr == test_request) && (errorcode_t::success == decode_ret) &&
                               (0 == test_goaway.get_stream_id()) && (expected_error == test_goaway.get_errorcode());
            _test_case.assert(valid, __FUNCTION__, "%s", scenario);
            if (nullptr != test_request) {
                test_request->release();
            }
        };

        // SETTINGS is connection-scoped: a non-zero stream identifier is PROTOCOL_ERROR.
        binary_t settings_stream_one = make_valid_settings();
        settings_stream_one[8] = 1;  // Mutate only the low octet of the stream identifier.
        expect_settings_goaway(settings_stream_one, h2_protocol_error, "reject non-zero SETTINGS stream identifier with connection PROTOCOL_ERROR");

        // RFC 9113 §4.1: the reserved high bit of the 32-bit wire field is ignored.
        // Start with a production-generated SETTINGS frame and mutate only that bit.
        binary_t reserved_bit_settings = make_valid_settings();
        reserved_bit_settings[5] |= 0x80;
        http2_frame_settings reserved_bit_frame;
        pos = 0;
        ret = reserved_bit_frame.read(reserved_bit_settings.data(), reserved_bit_settings.size(), pos);
        _test_case.assert(errorcode_t::success == ret && reserved_bit_settings.size() == pos && 0 == reserved_bit_frame.get_stream_id(), __FUNCTION__,
                          "ignore the reserved high bit when decoding a connection-scoped frame identifier");

        binary_t reserved_bit_stream_one = settings_stream_one;
        reserved_bit_stream_one[5] |= 0x80;
        http2_frame_settings reserved_bit_stream_one_frame;
        pos = 0;
        ret = reserved_bit_stream_one_frame.read(reserved_bit_stream_one.data(), reserved_bit_stream_one.size(), pos);
        _test_case.assert(errorcode_t::success == ret && reserved_bit_stream_one.size() == pos && 1 == reserved_bit_stream_one_frame.get_stream_id(), __FUNCTION__,
                          "ignore the reserved high bit while preserving the remaining 31-bit stream identifier");
        expect_settings_goaway(reserved_bit_stream_one, h2_protocol_error, "apply SETTINGS stream rules to the masked non-zero stream identifier");

        http2_session reserved_bit_session;
        request = nullptr;
        response.clear();
        ret = protocol.consume(&reserved_bit_session, reserved_bit_settings.data(), reserved_bit_settings.size(), &request, response);
        basic_stream reserved_bit_response_stream;
        return_t reserved_bit_stream_ret = reserved_bit_response_stream.write(response.data(), response.size());
        http2_protocol reserved_bit_response_protocol;
        size_t reserved_bit_response_size = 0;
        protocol_state_t reserved_bit_response_state = protocol_state_t::data;
        return_t reserved_bit_framing_ret =
            (errorcode_t::success == reserved_bit_stream_ret)
                ? reserved_bit_response_protocol.read_stream(&reserved_bit_response_stream, &reserved_bit_response_size, &reserved_bit_response_state)
                : reserved_bit_stream_ret;
        http2_frame_settings reserved_bit_response_frame;
        size_t reserved_bit_response_pos = 0;
        return_t reserved_bit_decode_ret = errorcode_t::bad_data;
        if ((errorcode_t::success == reserved_bit_framing_ret) && (protocol_state_t::complete == reserved_bit_response_state)) {
            reserved_bit_decode_ret = reserved_bit_response_frame.read(response.data(), reserved_bit_response_size, reserved_bit_response_pos);
        }
        const bool reserved_bit_protocol_valid = (errorcode_t::success == ret) && (nullptr == request) && (errorcode_t::success == reserved_bit_framing_ret) &&
                                                 (protocol_state_t::complete == reserved_bit_response_state) && (errorcode_t::success == reserved_bit_decode_ret) &&
                                                 (reserved_bit_response_size == reserved_bit_response_pos) &&
                                                 (h2_frame_t::h2_frame_settings == reserved_bit_response_frame.get_type()) &&
                                                 (0 == reserved_bit_response_frame.get_stream_id());
        _test_case.assert(reserved_bit_protocol_valid, __FUNCTION__, "ignore the reserved high bit before applying connection-level SETTINGS stream rules");
        if (nullptr != request) {
            request->release();
        }

        binary_t ack_with_payload_protocol = make_valid_settings();
        ack_with_payload_protocol[4] |= h2_flag_ack;
        expect_settings_goaway(ack_with_payload_protocol, h2_frame_size_error, "reject non-empty SETTINGS ACK payload with connection FRAME_SIZE_ERROR");

        http2_frame_settings empty_ack;
        empty_ack.set_flags(h2_flag_ack);
        binary_t empty_ack_stream_zero;
        ret = empty_ack.write(empty_ack_stream_zero);
        _test_case.assert(errorcode_t::success == ret && sizeof(http2_frame_header_t) == empty_ack_stream_zero.size(), __FUNCTION__,
                          "serialize an empty SETTINGS ACK on stream zero");
        if (errorcode_t::success == ret && sizeof(http2_frame_header_t) == empty_ack_stream_zero.size()) {
            http2_session ack_session;
            http_request* ack_request = nullptr;
            binary_t ack_response;
            ret = protocol.consume(&ack_session, empty_ack_stream_zero.data(), empty_ack_stream_zero.size(), &ack_request, ack_response);
            _test_case.assert(errorcode_t::success == ret && nullptr == ack_request && ack_response.empty(), __FUNCTION__,
                              "accept an empty SETTINGS ACK on stream zero without replying");
            if (nullptr != ack_request) {
                ack_request->release();
            }
        }

        binary_t empty_ack_stream_one = empty_ack_stream_zero;
        if (sizeof(http2_frame_header_t) == empty_ack_stream_one.size()) {
            empty_ack_stream_one[8] = 1;
            expect_settings_goaway(empty_ack_stream_one, h2_protocol_error, "reject non-zero stream identifier on empty SETTINGS ACK with connection PROTOCOL_ERROR");
        }

        // Coalesced SETTINGS frames are separated by the protocol stream reader before
        // the one-frame codec receives each exact frame range.
        binary_t coalesced = make_valid_settings();
        binary_t following = make_valid_settings();
        binary_append(coalesced, following);
        basic_stream coalesced_stream;
        ret = coalesced_stream.write(coalesced.data(), coalesced.size());
        http2_protocol framing_protocol;
        size_t consumed = 0;
        protocol_state_t state = protocol_state_t::data;
        ret = (errorcode_t::success == ret) ? framing_protocol.read_stream(&coalesced_stream, &consumed, &state) : ret;
        _test_case.assert(errorcode_t::success == ret && protocol_state_t::complete == state && make_valid_settings().size() == consumed, __FUNCTION__,
                          "separate the first coalesced SETTINGS frame at its declared boundary");

        http2_frame_settings first_decoded;
        pos = 0;
        ret = first_decoded.read(coalesced_stream.data(), consumed, pos);
        uint32 setting_value = 0;
        const bool first_valid = (errorcode_t::success == ret) && (consumed == pos) &&
                                 (errorcode_t::success == first_decoded.find(h2_settings_initial_window_size, setting_value)) && (65535 == setting_value);
        _test_case.assert(first_valid, __FUNCTION__, "decode the first exact SETTINGS frame without consuming the following frame");

        ret = coalesced_stream.cut(0, consumed);
        consumed = 0;
        state = protocol_state_t::data;
        ret = (errorcode_t::success == ret) ? framing_protocol.read_stream(&coalesced_stream, &consumed, &state) : ret;
        http2_frame_settings second_decoded;
        pos = 0;
        ret = (errorcode_t::success == ret) ? second_decoded.read(coalesced_stream.data(), consumed, pos) : ret;
        const bool second_valid = (errorcode_t::success == ret) && (protocol_state_t::complete == state) && (coalesced_stream.size() == consumed) && (consumed == pos);
        _test_case.assert(second_valid, __FUNCTION__, "decode the second coalesced SETTINGS frame independently");

        // Reusing a SETTINGS reader must replace the previous frame's setting set.
        {
            http2_frame_settings first_settings;
            first_settings.add(h2_settings_initial_window_size, 65535).add(h2_settings_max_frame_size, 16384);
            binary_t first_wire;
            first_settings.write(first_wire);

            http2_frame_settings next_settings;
            next_settings.add(h2_settings_max_frame_size, 32768);
            binary_t next_wire;
            next_settings.write(next_wire);

            http2_frame_settings reused_reader;
            size_t first_pos = 0;
            return_t first_ret = reused_reader.read(first_wire.data(), first_wire.size(), first_pos);
            size_t next_pos = 0;
            return_t next_ret = reused_reader.read(next_wire.data(), next_wire.size(), next_pos);
            uint32 max_frame_size = 0;
            uint32 removed_setting = 0;
            const bool replaced = (errorcode_t::success == first_ret) && (first_wire.size() == first_pos) && (errorcode_t::success == next_ret) &&
                                  (next_wire.size() == next_pos) && (errorcode_t::success == reused_reader.find(h2_settings_max_frame_size, max_frame_size)) &&
                                  (32768 == max_frame_size) && (errorcode_t::not_found == reused_reader.find(h2_settings_initial_window_size, removed_setting));
            _test_case.assert(replaced, __FUNCTION__, "replace prior SETTINGS entries when a frame reader is reused");

            // A malformed replacement must not partially replace the last committed set.
            binary_t malformed_replacement = next_wire;
            malformed_replacement.resize(sizeof(http2_frame_header_t) + 5);
            malformed_replacement[0] = 0;
            malformed_replacement[1] = 0;
            malformed_replacement[2] = 5;
            size_t malformed_pos = 0;
            return_t malformed_ret = reused_reader.read(malformed_replacement.data(), malformed_replacement.size(), malformed_pos);
            uint32 retained_max_frame_size = 0;
            const bool preserved_after_failure = (errorcode_t::success != malformed_ret) && (0 == malformed_pos) &&
                                                 (errorcode_t::success == reused_reader.find(h2_settings_max_frame_size, retained_max_frame_size)) &&
                                                 (32768 == retained_max_frame_size) &&
                                                 (errorcode_t::not_found == reused_reader.find(h2_settings_initial_window_size, removed_setting));
            _test_case.assert(preserved_after_failure, __FUNCTION__, "preserve committed SETTINGS entries after malformed replacement");

            http2_frame_settings empty_ack;
            empty_ack.set_flags(h2_flag_ack);
            binary_t empty_ack_wire;
            empty_ack.write(empty_ack_wire);
            size_t empty_ack_pos = 0;
            return_t empty_ack_ret = reused_reader.read(empty_ack_wire.data(), empty_ack_wire.size(), empty_ack_pos);
            const bool cleared_by_ack = (errorcode_t::success == empty_ack_ret) && (empty_ack_wire.size() == empty_ack_pos) &&
                                        (errorcode_t::not_found == reused_reader.find(h2_settings_max_frame_size, retained_max_frame_size));
            _test_case.assert(cleared_by_ack, __FUNCTION__, "clear prior decoded SETTINGS entries when an empty ACK frame is read");
        }

        // Reusing HEADERS and PUSH_PROMISE readers for frames that omit optional
        // fields must replace the prior decoded padding and priority metadata.
        {
            auto set_payload_length = [](binary_t& wire, uint32 length) -> void {
                wire[0] = static_cast<byte_t>((length >> 16) & 0xff);
                wire[1] = static_cast<byte_t>((length >> 8) & 0xff);
                wire[2] = static_cast<byte_t>(length & 0xff);
            };

            http2_frame_headers priority_headers;
            priority_headers.set_stream_id(1);
            priority_headers.set_fragment(to_binary("a"));
            binary_t priority_headers_wire;
            priority_headers.write(priority_headers_wire);
            const binary_t optional_headers_fields = {0, 0, 0, 0, 1, 15};
            priority_headers_wire.insert(priority_headers_wire.begin() + sizeof(http2_frame_header_t), optional_headers_fields.begin(), optional_headers_fields.end());
            priority_headers_wire[4] |= h2_flag_padded | h2_flag_priority;
            set_payload_length(priority_headers_wire, 7);

            http2_frame_headers plain_headers;
            plain_headers.set_stream_id(1);
            plain_headers.set_fragment(to_binary("b"));
            binary_t plain_headers_wire;
            plain_headers.write(plain_headers_wire);

            http2_frame_headers reused_headers_reader;
            size_t priority_headers_pos = 0;
            return_t priority_headers_ret = reused_headers_reader.read(priority_headers_wire.data(), priority_headers_wire.size(), priority_headers_pos);
            size_t plain_headers_pos = 0;
            return_t plain_headers_ret = reused_headers_reader.read(plain_headers_wire.data(), plain_headers_wire.size(), plain_headers_pos);
            binary_t reencoded_headers;
            return_t reencoded_headers_ret = reused_headers_reader.write(reencoded_headers);
            const bool headers_optional_state_replaced = (errorcode_t::success == priority_headers_ret) && (priority_headers_wire.size() == priority_headers_pos) &&
                                                         (errorcode_t::success == plain_headers_ret) && (plain_headers_wire.size() == plain_headers_pos) &&
                                                         (errorcode_t::success == reencoded_headers_ret) && (plain_headers_wire == reencoded_headers);
            _test_case.assert(headers_optional_state_replaced, __FUNCTION__, "replace prior HEADERS padding and priority state when optional fields are omitted");

            http2_frame_push_promise padded_push_promise;
            padded_push_promise.set_stream_id(1);
            padded_push_promise.set_fragment(to_binary("a"));
            binary_t padded_push_promise_wire;
            padded_push_promise.write(padded_push_promise_wire);
            padded_push_promise_wire.insert(padded_push_promise_wire.begin() + sizeof(http2_frame_header_t), 1, 1);
            padded_push_promise_wire.push_back(0);
            padded_push_promise_wire[4] |= h2_flag_padded;
            set_payload_length(padded_push_promise_wire, 7);

            http2_frame_push_promise plain_push_promise;
            plain_push_promise.set_stream_id(1);
            plain_push_promise.set_fragment(to_binary("b"));
            binary_t plain_push_promise_wire;
            plain_push_promise.write(plain_push_promise_wire);

            http2_frame_push_promise reused_push_promise_reader;
            size_t padded_push_promise_pos = 0;
            return_t padded_push_promise_ret = reused_push_promise_reader.read(padded_push_promise_wire.data(), padded_push_promise_wire.size(), padded_push_promise_pos);
            size_t plain_push_promise_pos = 0;
            return_t plain_push_promise_ret = reused_push_promise_reader.read(plain_push_promise_wire.data(), plain_push_promise_wire.size(), plain_push_promise_pos);
            binary_t reencoded_push_promise;
            return_t reencoded_push_promise_ret = reused_push_promise_reader.write(reencoded_push_promise);
            const bool push_promise_optional_state_replaced =
                (errorcode_t::success == padded_push_promise_ret) && (padded_push_promise_wire.size() == padded_push_promise_pos) &&
                (errorcode_t::success == plain_push_promise_ret) && (plain_push_promise_wire.size() == plain_push_promise_pos) &&
                (errorcode_t::success == reencoded_push_promise_ret) && (plain_push_promise_wire == reencoded_push_promise);
            _test_case.assert(push_promise_optional_state_replaced, __FUNCTION__, "replace prior PUSH_PROMISE padding state when padding is omitted");
        }

        // Reused readers must also replace optional payload state for other frame types.
        {
            http2_frame_data padded_data;
            padded_data.set_stream_id(1);
            padded_data.set_data(to_binary("a"));
            padded_data.set_padding(1);
            binary_t padded_data_wire;
            padded_data.write(padded_data_wire);

            http2_frame_data empty_data;
            empty_data.set_stream_id(1);
            binary_t empty_data_wire;
            empty_data.write(empty_data_wire);

            http2_frame_data reused_data_reader;
            size_t padded_data_pos = 0;
            return_t padded_data_ret = reused_data_reader.read(padded_data_wire.data(), padded_data_wire.size(), padded_data_pos);
            size_t empty_data_pos = 0;
            return_t empty_data_ret = reused_data_reader.read(empty_data_wire.data(), empty_data_wire.size(), empty_data_pos);
            binary_t reencoded_data;
            return_t reencoded_data_ret = reused_data_reader.write(reencoded_data);
            const bool data_payload_state_replaced = (errorcode_t::success == padded_data_ret) && (padded_data_wire.size() == padded_data_pos) &&
                                                     (errorcode_t::success == empty_data_ret) && (empty_data_wire.size() == empty_data_pos) &&
                                                     reused_data_reader.get_data().empty() && (errorcode_t::success == reencoded_data_ret) &&
                                                     (empty_data_wire == reencoded_data);
            _test_case.assert(data_payload_state_replaced, __FUNCTION__, "clear prior DATA bytes and padding when an empty DATA frame is decoded");

            http2_frame_continuation nonempty_continuation;
            nonempty_continuation.set_stream_id(1);
            nonempty_continuation.set_fragment(to_binary("a"));
            binary_t nonempty_continuation_wire;
            nonempty_continuation.write(nonempty_continuation_wire);

            http2_frame_continuation empty_continuation;
            empty_continuation.set_stream_id(1);
            binary_t empty_continuation_wire;
            empty_continuation.write(empty_continuation_wire);

            http2_frame_continuation reused_continuation_reader;
            size_t nonempty_continuation_pos = 0;
            return_t nonempty_continuation_ret =
                reused_continuation_reader.read(nonempty_continuation_wire.data(), nonempty_continuation_wire.size(), nonempty_continuation_pos);
            size_t empty_continuation_pos = 0;
            return_t empty_continuation_ret = reused_continuation_reader.read(empty_continuation_wire.data(), empty_continuation_wire.size(), empty_continuation_pos);
            binary_t reencoded_continuation;
            return_t reencoded_continuation_ret = reused_continuation_reader.write(reencoded_continuation);
            const bool continuation_fragment_replaced = (errorcode_t::success == nonempty_continuation_ret) &&
                                                        (nonempty_continuation_wire.size() == nonempty_continuation_pos) &&
                                                        (errorcode_t::success == empty_continuation_ret) && (empty_continuation_wire.size() == empty_continuation_pos) &&
                                                        reused_continuation_reader.get_fragment().empty() && (errorcode_t::success == reencoded_continuation_ret) &&
                                                        (empty_continuation_wire == reencoded_continuation);
            _test_case.assert(continuation_fragment_replaced, __FUNCTION__, "clear prior CONTINUATION fragment when an empty fragment is decoded");

            http2_frame_goaway diagnostic_goaway;
            diagnostic_goaway.set_debug(to_binary("diagnostic"));
            binary_t diagnostic_goaway_wire;
            diagnostic_goaway.write(diagnostic_goaway_wire);

            http2_frame_goaway empty_debug_goaway;
            binary_t empty_debug_goaway_wire;
            empty_debug_goaway.write(empty_debug_goaway_wire);

            http2_frame_goaway reused_goaway_reader;
            size_t diagnostic_goaway_pos = 0;
            return_t diagnostic_goaway_ret = reused_goaway_reader.read(diagnostic_goaway_wire.data(), diagnostic_goaway_wire.size(), diagnostic_goaway_pos);
            size_t empty_debug_goaway_pos = 0;
            return_t empty_debug_goaway_ret = reused_goaway_reader.read(empty_debug_goaway_wire.data(), empty_debug_goaway_wire.size(), empty_debug_goaway_pos);
            binary_t reencoded_goaway;
            return_t reencoded_goaway_ret = reused_goaway_reader.write(reencoded_goaway);
            const bool goaway_debug_replaced = (errorcode_t::success == diagnostic_goaway_ret) && (diagnostic_goaway_wire.size() == diagnostic_goaway_pos) &&
                                               (errorcode_t::success == empty_debug_goaway_ret) && (empty_debug_goaway_wire.size() == empty_debug_goaway_pos) &&
                                               reused_goaway_reader.get_debug().empty() && (errorcode_t::success == reencoded_goaway_ret) &&
                                               (empty_debug_goaway_wire == reencoded_goaway);
            _test_case.assert(goaway_debug_replaced, __FUNCTION__, "clear prior GOAWAY debug data when omitted by a subsequent frame");

            http2_frame_alt_svc populated_alt_svc;
            populated_alt_svc.set_origin(to_binary("https://example.com"));
            populated_alt_svc.set_altsvc(to_binary("h3=\"443\""));
            binary_t populated_alt_svc_wire;
            populated_alt_svc.write(populated_alt_svc_wire);

            http2_frame_alt_svc empty_alt_svc;
            binary_t empty_alt_svc_wire;
            empty_alt_svc.write(empty_alt_svc_wire);

            http2_frame_alt_svc reused_alt_svc_reader;
            size_t populated_alt_svc_pos = 0;
            return_t populated_alt_svc_ret = reused_alt_svc_reader.read(populated_alt_svc_wire.data(), populated_alt_svc_wire.size(), populated_alt_svc_pos);
            size_t empty_alt_svc_pos = 0;
            return_t empty_alt_svc_ret = reused_alt_svc_reader.read(empty_alt_svc_wire.data(), empty_alt_svc_wire.size(), empty_alt_svc_pos);
            binary_t reencoded_alt_svc;
            return_t reencoded_alt_svc_ret = reused_alt_svc_reader.write(reencoded_alt_svc);
            const bool alt_svc_fields_replaced = (errorcode_t::success == populated_alt_svc_ret) && (populated_alt_svc_wire.size() == populated_alt_svc_pos) &&
                                                 (errorcode_t::success == empty_alt_svc_ret) && (empty_alt_svc_wire.size() == empty_alt_svc_pos) &&
                                                 reused_alt_svc_reader.get_origin().empty() && reused_alt_svc_reader.get_altsvc().empty() &&
                                                 (errorcode_t::success == reencoded_alt_svc_ret) && (empty_alt_svc_wire == reencoded_alt_svc);
            _test_case.assert(alt_svc_fields_replaced, __FUNCTION__, "clear prior ALTSVC origin and field value when empty fields are decoded");
        }
        if (request) {
            request->release();
        }
    }

    // RFC 9113 §8.2.1: HTTP/2 field names must be lowercase field-name tokens.
    {
        auto make_request_headers = [](const std::string& field_name, const std::string& field_value) -> binary_t {
            binary_t fragment;
            binary_t wire;
            hpack_dynamic_table encoder_table;
            http2_frame_headers headers;
            headers.set_hpack_dyntable(&encoder_table);
            headers.write_compressed_header(fragment, ":method", "GET", hpack_wo_indexing);
            headers.write_compressed_header(fragment, ":scheme", "https", hpack_wo_indexing);
            headers.write_compressed_header(fragment, ":path", "/", hpack_wo_indexing);
            headers.write_compressed_header(fragment, ":authority", "example.com", hpack_wo_indexing);
            headers.write_compressed_header(fragment, field_name, field_value, hpack_wo_indexing);
            headers.set_fragment(fragment);
            headers.set_stream_id(1).set_flags(h2_flag_end_headers | h2_flag_end_stream);
            headers.write(wire);
            return wire;
        };

        http2_protocol protocol;
        http2_session valid_session;
        http_request* request = nullptr;
        binary_t response;
        binary_t valid_wire = make_request_headers("x-test", "value");
        return_t ret = protocol.consume(&valid_session, valid_wire.data(), valid_wire.size(), &request, response);
        _test_case.assert(errorcode_t::success == ret && nullptr != request && response.empty(), __FUNCTION__,
                          "accept a production-encoded request with a lowercase field-name token");
        if (nullptr != request) {
            request->release();
        }

        // Start from the same production-encoded valid request and mutate only the
        // first field-name octet from lowercase to uppercase.
        binary_t uppercase_wire = make_request_headers("x-test", "value");
        bool mutated = false;
        for (size_t i = sizeof(http2_frame_header_t); i + 6 <= uppercase_wire.size(); ++i) {
            if ('x' == uppercase_wire[i] && '-' == uppercase_wire[i + 1] && 't' == uppercase_wire[i + 2] && 'e' == uppercase_wire[i + 3] &&
                's' == uppercase_wire[i + 4] && 't' == uppercase_wire[i + 5]) {
                uppercase_wire[i] = 'X';
                mutated = true;
                break;
            }
        }

        http2_session invalid_session;
        request = nullptr;
        response.clear();
        ret = protocol.consume(&invalid_session, uppercase_wire.data(), uppercase_wire.size(), &request, response);
        http2_frame_rst_stream rst_stream;
        size_t response_pos = 0;
        return_t decoded = rst_stream.read(response.data(), response.size(), response_pos);
        const bool rejected = mutated && errorcode_t::success == ret && nullptr == request && errorcode_t::success == decoded && response.size() == response_pos &&
                              1 == rst_stream.get_stream_id() && h2_protocol_error == rst_stream.get_errorcode();
        _test_case.assert(rejected, __FUNCTION__, "reject an uppercase HTTP/2 field name with stream PROTOCOL_ERROR");
        if (nullptr != request) {
            request->release();
        }
    }

    // RFC 9113 §8.2.1: validate generic field-value octets before storing decoded fields.
    {
        struct field_value_mutation_t {
            const char* scenario;
            size_t offset;
            byte_t value;
        };
        const field_value_mutation_t mutations[] = {
            {"NUL", 0, 0x00},          {"SOH", 0, 0x01},         {"STX", 0, 0x02},
            {"ETX", 0, 0x03},          {"EOT", 0, 0x04},         {"ENQ", 0, 0x05},
            {"ACK", 0, 0x06},          {"BEL", 0, 0x07},         {"BS", 0, 0x08},
            {"VT", 0, 0x0b},           {"FF", 0, 0x0c},          {"SO", 0, 0x0e},
            {"SI", 0, 0x0f},           {"DLE", 0, 0x10},         {"DC1", 0, 0x11},
            {"DC2", 0, 0x12},          {"DC3", 0, 0x13},         {"DC4", 0, 0x14},
            {"NAK", 0, 0x15},          {"SYN", 0, 0x16},         {"ETB", 0, 0x17},
            {"CAN", 0, 0x18},          {"EM", 0, 0x19},          {"SUB", 0, 0x1a},
            {"ESC", 0, 0x1b},          {"FS", 0, 0x1c},          {"GS", 0, 0x1d},
            {"RS", 0, 0x1e},           {"US", 0, 0x1f},          {"leading SP", 0, 0x20},
            {"leading HTAB", 0, 0x09}, {"trailing SP", 4, 0x20}, {"trailing HTAB", 4, 0x09},
            {"DEL", 0, 0x7f},
        };

        for (size_t i = 0; i < RTL_NUMBER_OF(mutations); ++i) {
            binary_t fragment;
            binary_t wire;
            hpack_dynamic_table encoder_table;
            http2_frame_headers headers;
            headers.set_hpack_dyntable(&encoder_table);
            headers.write_compressed_header(fragment, ":method", "GET", hpack_wo_indexing);
            headers.write_compressed_header(fragment, ":scheme", "https", hpack_wo_indexing);
            headers.write_compressed_header(fragment, ":path", "/", hpack_wo_indexing);
            headers.write_compressed_header(fragment, ":authority", "example.com", hpack_wo_indexing);
            headers.write_compressed_header(fragment, "x-test", "value", hpack_wo_indexing);
            headers.set_fragment(fragment);
            headers.set_stream_id(1).set_flags(h2_flag_end_headers | h2_flag_end_stream);
            headers.write(wire);

            const std::string valid_value = "value";
            auto value = std::search(wire.begin(), wire.end(), valid_value.begin(), valid_value.end());
            const bool found = (wire.end() != value);
            _test_case.assert(found, __FUNCTION__, "locate the production-encoded field value for %s mutation", mutations[i].scenario);
            if (found) {
                value[mutations[i].offset] = mutations[i].value;
                http2_protocol protocol;
                http2_session session;
                http_request* request = nullptr;
                binary_t response;
                return_t ret = protocol.consume(&session, wire.data(), wire.size(), &request, response);
                http2_frame_rst_stream rst_stream;
                size_t pos = 0;
                return_t decoded = rst_stream.read(response.data(), response.size(), pos);
                const bool rejected = (errorcode_t::success == ret) && (nullptr == request) && (errorcode_t::success == decoded) && (response.size() == pos) &&
                                      (1 == rst_stream.get_stream_id()) && (h2_protocol_error == rst_stream.get_errorcode());
                _test_case.assert(rejected, __FUNCTION__, "reject HTTP/2 field value containing %s", mutations[i].scenario);
                if (nullptr != request) {
                    request->release();
                }
            }
        }

        binary_t fragment;
        binary_t wire;
        hpack_dynamic_table encoder_table;
        http2_frame_headers headers;
        headers.set_hpack_dyntable(&encoder_table);
        headers.write_compressed_header(fragment, ":method", "GET", hpack_wo_indexing);
        headers.write_compressed_header(fragment, ":scheme", "https", hpack_wo_indexing);
        headers.write_compressed_header(fragment, ":path", "/", hpack_wo_indexing);
        headers.write_compressed_header(fragment, ":authority", "example.com", hpack_wo_indexing);
        headers.write_compressed_header(fragment, "x-test", "one two\tthree", hpack_wo_indexing);
        headers.set_fragment(fragment);
        headers.set_stream_id(1).set_flags(h2_flag_end_headers | h2_flag_end_stream);
        headers.write(wire);
        http2_protocol protocol;
        http2_session session;
        http_request* request = nullptr;
        binary_t response;
        return_t ret = protocol.consume(&session, wire.data(), wire.size(), &request, response);
        _test_case.assert(errorcode_t::success == ret && nullptr != request && response.empty(), __FUNCTION__, "accept SP and HTAB inside an HTTP/2 field value");
        if (nullptr != request) {
            request->release();
        }

        binary_t obs_text_fragment;
        http2_frame_headers obs_text_headers;
        hpack_dynamic_table obs_text_encoder_table;
        obs_text_headers.set_hpack_dyntable(&obs_text_encoder_table);
        obs_text_headers.write_compressed_header(obs_text_fragment, ":method", "GET", hpack_wo_indexing);
        obs_text_headers.write_compressed_header(obs_text_fragment, ":scheme", "https", hpack_wo_indexing);
        obs_text_headers.write_compressed_header(obs_text_fragment, ":path", "/", hpack_wo_indexing);
        obs_text_headers.write_compressed_header(obs_text_fragment, ":authority", "example.com", hpack_wo_indexing);
        const std::string obs_text_value("value\x80\xff", 7);
        obs_text_headers.write_compressed_header(obs_text_fragment, "x-test", obs_text_value, hpack_wo_indexing);
        obs_text_headers.set_fragment(obs_text_fragment);
        obs_text_headers.set_stream_id(1).set_flags(h2_flag_end_headers | h2_flag_end_stream);
        binary_t obs_text_wire;
        obs_text_headers.write(obs_text_wire);
        http2_protocol obs_text_protocol;
        http2_session obs_text_session;
        http_request* obs_text_request = nullptr;
        binary_t obs_text_response;
        return_t obs_text_ret = obs_text_protocol.consume(&obs_text_session, obs_text_wire.data(), obs_text_wire.size(), &obs_text_request, obs_text_response);
        _test_case.assert(errorcode_t::success == obs_text_ret && nullptr != obs_text_request && obs_text_response.empty(), __FUNCTION__,
                          "accept obs-text octets in an HTTP/2 field value");
        if (nullptr != obs_text_request) {
            obs_text_request->release();
        }

        hpack_dynamic_table trailer_encoder_table;
        binary_t initial_fragment;
        http2_frame_headers initial_headers;
        initial_headers.set_hpack_dyntable(&trailer_encoder_table);
        initial_headers.write_compressed_header(initial_fragment, ":method", "GET", hpack_wo_indexing);
        initial_headers.write_compressed_header(initial_fragment, ":scheme", "https", hpack_wo_indexing);
        initial_headers.write_compressed_header(initial_fragment, ":path", "/", hpack_wo_indexing);
        initial_headers.write_compressed_header(initial_fragment, ":authority", "example.com", hpack_wo_indexing);
        initial_headers.set_fragment(initial_fragment);
        initial_headers.set_stream_id(1).set_flags(h2_flag_end_headers);
        binary_t initial_wire;
        initial_headers.write(initial_wire);

        binary_t trailer_fragment;
        http2_frame_headers trailer_headers;
        trailer_headers.set_hpack_dyntable(&trailer_encoder_table);
        trailer_headers.write_compressed_header(trailer_fragment, "x-trailer", "valid", hpack_wo_indexing);
        trailer_headers.set_fragment(trailer_fragment);
        trailer_headers.set_stream_id(1).set_flags(h2_flag_end_headers | h2_flag_end_stream);
        binary_t trailer_wire;
        trailer_headers.write(trailer_wire);
        const std::string valid_trailer_value = "valid";
        auto trailer_value = std::search(trailer_wire.begin(), trailer_wire.end(), valid_trailer_value.begin(), valid_trailer_value.end());
        const bool trailer_value_found = (trailer_wire.end() != trailer_value);
        _test_case.assert(trailer_value_found, __FUNCTION__, "locate the production-encoded trailer value");
        if (trailer_value_found) {
            trailer_value[0] = 0x0d;
            http2_protocol trailer_protocol;
            http2_session trailer_session;
            http_request* trailer_request = nullptr;
            binary_t trailer_response;
            return_t trailer_ret = trailer_protocol.consume(&trailer_session, initial_wire.data(), initial_wire.size(), &trailer_request, trailer_response);
            _test_case.assert(errorcode_t::success == trailer_ret && nullptr == trailer_request && trailer_response.empty(), __FUNCTION__,
                              "retain the request after its initial HEADERS field section");
            trailer_ret = trailer_protocol.consume(&trailer_session, trailer_wire.data(), trailer_wire.size(), &trailer_request, trailer_response);
            http2_frame_rst_stream trailer_rst_stream;
            size_t trailer_pos = 0;
            return_t trailer_decoded = trailer_rst_stream.read(trailer_response.data(), trailer_response.size(), trailer_pos);
            const bool trailer_rejected = (errorcode_t::success == trailer_ret) && (nullptr == trailer_request) && (errorcode_t::success == trailer_decoded) &&
                                          (trailer_response.size() == trailer_pos) && (1 == trailer_rst_stream.get_stream_id()) &&
                                          (h2_protocol_error == trailer_rst_stream.get_errorcode());
            _test_case.assert(trailer_rejected, __FUNCTION__, "reject CR in an HTTP/2 trailer field value");
            if (nullptr != trailer_request) {
                trailer_request->release();
            }
        }
    }

    // RFC 9113 §8.2.2: reject connection-specific fields and TE values other than trailers.
    {
        auto make_request_headers = [](const std::string& field_name, const std::string& field_value) -> binary_t {
            binary_t fragment;
            binary_t wire;
            hpack_dynamic_table encoder_table;
            http2_frame_headers headers;
            headers.set_hpack_dyntable(&encoder_table);
            headers.write_compressed_header(fragment, ":method", "GET", hpack_wo_indexing);
            headers.write_compressed_header(fragment, ":scheme", "https", hpack_wo_indexing);
            headers.write_compressed_header(fragment, ":path", "/", hpack_wo_indexing);
            headers.write_compressed_header(fragment, ":authority", "example.com", hpack_wo_indexing);
            headers.write_compressed_header(fragment, field_name, field_value, hpack_wo_indexing);
            headers.set_fragment(fragment);
            headers.set_stream_id(1).set_flags(h2_flag_end_headers | h2_flag_end_stream);
            headers.write(wire);
            return wire;
        };
        auto expect_stream_protocol_error = [](const binary_t& wire, const char* scenario) -> void {
            http2_protocol protocol;
            http2_session session;
            http_request* request = nullptr;
            binary_t response;
            return_t ret = protocol.consume(&session, wire.data(), wire.size(), &request, response);
            http2_frame_rst_stream rst_stream;
            size_t pos = 0;
            return_t decoded = rst_stream.read(response.data(), response.size(), pos);
            const bool rejected = (errorcode_t::success == ret) && (nullptr == request) && (errorcode_t::success == decoded) && (response.size() == pos) &&
                                  (1 == rst_stream.get_stream_id()) && (h2_protocol_error == rst_stream.get_errorcode());
            _test_case.assert(rejected, __FUNCTION__, "%s", scenario);
            if (nullptr != request) {
                request->release();
            }
        };

        const char* forbidden_fields[] = {"connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade"};
        for (size_t i = 0; i < RTL_NUMBER_OF(forbidden_fields); ++i) {
            binary_t wire = make_request_headers(forbidden_fields[i], "close");
            expect_stream_protocol_error(wire, forbidden_fields[i]);
        }

        http2_protocol protocol;
        http2_session valid_te_session;
        http_request* request = nullptr;
        binary_t response;
        binary_t valid_te = make_request_headers("te", "trailers");
        return_t ret = protocol.consume(&valid_te_session, valid_te.data(), valid_te.size(), &request, response);
        _test_case.assert(errorcode_t::success == ret && nullptr != request && response.empty(), __FUNCTION__, "accept the HTTP/2 TE field with the trailers value");
        if (nullptr != request) {
            request->release();
        }

        // Start from a production-encoded valid TE field and mutate one value octet.
        binary_t invalid_te = make_request_headers("te", "trailers");
        bool mutated = false;
        for (size_t i = sizeof(http2_frame_header_t); i + 8 <= invalid_te.size(); ++i) {
            if ('t' == invalid_te[i] && 'r' == invalid_te[i + 1] && 'a' == invalid_te[i + 2] && 'i' == invalid_te[i + 3] && 'l' == invalid_te[i + 4] &&
                'e' == invalid_te[i + 5] && 'r' == invalid_te[i + 6] && 's' == invalid_te[i + 7]) {
                invalid_te[i] = 'g';
                mutated = true;
                break;
            }
        }
        _test_case.assert(mutated, __FUNCTION__, "locate the production-encoded TE value for one-octet mutation");
        expect_stream_protocol_error(invalid_te, "reject an HTTP/2 TE value other than trailers");
    }

    // RFC 9113 §8.2.2: TE is a request field and is not permitted in trailers.
    {
        hpack_dynamic_table encoder_table;
        binary_t initial_fragment;
        http2_frame_headers initial_headers;
        initial_headers.set_hpack_dyntable(&encoder_table);
        initial_headers.write_compressed_header(initial_fragment, ":method", "GET", hpack_wo_indexing);
        initial_headers.write_compressed_header(initial_fragment, ":scheme", "https", hpack_wo_indexing);
        initial_headers.write_compressed_header(initial_fragment, ":path", "/", hpack_wo_indexing);
        initial_headers.write_compressed_header(initial_fragment, ":authority", "example.com", hpack_wo_indexing);
        initial_headers.set_fragment(initial_fragment);
        initial_headers.set_stream_id(1).set_flags(h2_flag_end_headers);
        binary_t initial_wire;
        initial_headers.write(initial_wire);

        binary_t trailer_fragment;
        http2_frame_headers trailer_headers;
        trailer_headers.set_hpack_dyntable(&encoder_table);
        trailer_headers.write_compressed_header(trailer_fragment, "te", "trailers", hpack_wo_indexing);
        trailer_headers.set_fragment(trailer_fragment);
        trailer_headers.set_stream_id(1).set_flags(h2_flag_end_headers | h2_flag_end_stream);
        binary_t trailer_wire;
        trailer_headers.write(trailer_wire);

        http2_protocol protocol;
        http2_session session;
        http_request* request = nullptr;
        binary_t response;
        return_t ret = protocol.consume(&session, initial_wire.data(), initial_wire.size(), &request, response);
        _test_case.assert(errorcode_t::success == ret && nullptr == request && response.empty(), __FUNCTION__,
                          "retain an incomplete request after its initial HEADERS block");
        ret = protocol.consume(&session, trailer_wire.data(), trailer_wire.size(), &request, response);
        http2_frame_rst_stream rst_stream;
        size_t pos = 0;
        return_t decoded = rst_stream.read(response.data(), response.size(), pos);
        const bool rejected = (errorcode_t::success == ret) && (nullptr == request) && (errorcode_t::success == decoded) && (response.size() == pos) &&
                              (1 == rst_stream.get_stream_id()) && (h2_protocol_error == rst_stream.get_errorcode());
        _test_case.assert(rejected, __FUNCTION__, "reject TE in an HTTP/2 trailer field section");
        if (nullptr != request) {
            request->release();
        }
    }

    // RFC 9113 §8.3.1: validate request pseudo-header order, uniqueness and request shape.
    {
        using field_pair_t = std::pair<std::string, std::string>;
        auto make_field_section = [](const std::vector<field_pair_t>& fields) -> binary_t {
            binary_t fragment;
            binary_t wire;
            hpack_dynamic_table encoder_table;
            http2_frame_headers headers;
            headers.set_hpack_dyntable(&encoder_table);
            for (const auto& field : fields) {
                headers.write_compressed_header(fragment, field.first, field.second, hpack_wo_indexing);
            }
            headers.set_fragment(fragment);
            headers.set_stream_id(1).set_flags(h2_flag_end_headers | h2_flag_end_stream);
            headers.write(wire);
            return wire;
        };
        auto expect_request = [](const binary_t& wire, bool expected_valid, const char* scenario) -> void {
            http2_protocol protocol;
            http2_session session;
            http_request* request = nullptr;
            binary_t response;
            return_t ret = protocol.consume(&session, wire.data(), wire.size(), &request, response);
            if (expected_valid) {
                _test_case.assert(errorcode_t::success == ret && nullptr != request && response.empty(), __FUNCTION__, "%s", scenario);
            } else {
                http2_frame_rst_stream rst_stream;
                size_t pos = 0;
                return_t decoded = rst_stream.read(response.data(), response.size(), pos);
                const bool rejected = (errorcode_t::success == ret) && (nullptr == request) && (errorcode_t::success == decoded) && (response.size() == pos) &&
                                      (1 == rst_stream.get_stream_id()) && (h2_protocol_error == rst_stream.get_errorcode());
                _test_case.assert(rejected, __FUNCTION__, "%s", scenario);
            }
            if (nullptr != request) {
                request->release();
            }
        };

        expect_request(make_field_section({{":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {":authority", "example.com"}, {"x-test", "value"}}), true,
                       "accept a complete ordinary HTTP/2 request field section");
        expect_request(make_field_section({{":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {"x-test", "value"}, {":authority", "example.com"}}), false,
                       "reject a pseudo-header that follows a regular field");

        // Preserve pseudo-header ordering across the HEADERS / CONTINUATION boundary.
        hpack_dynamic_table encoder_table;
        binary_t initial_fragment;
        http2_frame_headers initial_headers;
        initial_headers.set_hpack_dyntable(&encoder_table);
        initial_headers.write_compressed_header(initial_fragment, ":method", "GET", hpack_wo_indexing);
        initial_headers.write_compressed_header(initial_fragment, ":scheme", "https", hpack_wo_indexing);
        initial_headers.write_compressed_header(initial_fragment, ":path", "/", hpack_wo_indexing);
        initial_headers.write_compressed_header(initial_fragment, "x-test", "value", hpack_wo_indexing);
        initial_headers.set_fragment(initial_fragment);
        initial_headers.set_stream_id(1).set_flags(h2_flag_end_stream);
        binary_t initial_wire;
        initial_headers.write(initial_wire);

        binary_t continuation_fragment;
        http2_frame_continuation continuation;
        continuation.set_hpack_dyntable(&encoder_table);
        continuation.write_compressed_header(continuation_fragment, ":authority", "example.com", hpack_wo_indexing);
        continuation.set_fragment(continuation_fragment);
        continuation.set_stream_id(1).set_flags(h2_flag_end_headers);
        binary_t continuation_wire;
        continuation.write(continuation_wire);

        http2_protocol continuation_protocol;
        http2_session continuation_session;
        http_request* continuation_request = nullptr;
        binary_t continuation_response;
        return_t continuation_ret =
            continuation_protocol.consume(&continuation_session, initial_wire.data(), initial_wire.size(), &continuation_request, continuation_response);
        _test_case.assert(errorcode_t::success == continuation_ret && nullptr == continuation_request && continuation_response.empty(), __FUNCTION__,
                          "retain an incomplete HEADERS block before CONTINUATION");
        continuation_ret =
            continuation_protocol.consume(&continuation_session, continuation_wire.data(), continuation_wire.size(), &continuation_request, continuation_response);
        http2_frame_rst_stream continuation_rst;
        size_t continuation_pos = 0;
        return_t continuation_decoded = continuation_rst.read(continuation_response.data(), continuation_response.size(), continuation_pos);
        const bool continuation_rejected = (errorcode_t::success == continuation_ret) && (nullptr == continuation_request) &&
                                           (errorcode_t::success == continuation_decoded) && (continuation_response.size() == continuation_pos) &&
                                           (1 == continuation_rst.get_stream_id()) && (h2_protocol_error == continuation_rst.get_errorcode());
        _test_case.assert(continuation_rejected, __FUNCTION__, "reject a pseudo-header after a regular field across CONTINUATION");
        if (nullptr != continuation_request) {
            continuation_request->release();
        }
        expect_request(make_field_section({{":method", "GET"}, {":method", "POST"}, {":scheme", "https"}, {":path", "/"}}), false,
                       "reject a duplicate request pseudo-header");
        expect_request(make_field_section({{":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {":unknown", "value"}}), false,
                       "reject an unknown request pseudo-header");
        expect_request(make_field_section({{":method", "GET"}, {":scheme", "https"}, {":authority", "example.com"}}), false, "reject an ordinary request missing :path");
        expect_request(make_field_section({{":method", "CONNECT"}, {":authority", "example.com:443"}, {"x-test", "value"}}), true,
                       "accept an ordinary CONNECT request with :authority and without :scheme or :path");
        expect_request(make_field_section({{":method", "CONNECT"}, {":authority", "example.com"}, {":scheme", "https"}, {":path", "/"}}), false,
                       "reject CONNECT when :scheme or :path is present");
        expect_request(make_field_section({{":method", "CONNECT"}, {":scheme", "https"}, {":path", "/"}}), false, "reject CONNECT without :authority");
    }

    // WINDOW_UPDATE

    {
        http2_frame_window_update frame_update;
        frame_update.set_stream_id(0);
        frame_update.set_increment(0x000f0001);

        const char* expect_window_update = "00 00 04 08 00 00 00 00 00 00 0F 00 01";
        http2_frame_window_update decoded;
        do_test_http2_frame(&frame_update, &decoded, "WINDOW_UPDATE Frame", expect_window_update);
        _test_case.assert(0x000f0001 == decoded.get_increment(), __FUNCTION__, "decode 31-bit window increment");
    }

    // The reserved high bit is ignored; malformed payload lengths roll back the cursor.
    {
        http2_frame_window_update frame;
        frame.set_increment(1);
        binary_t input;
        return_t ret = frame.write(input);
        input[9] |= 0x80;  // Mutate only the reserved increment bit.
        size_t pos = 0;
        ret = frame.read(input.data(), input.size(), pos);
        _test_case.assert(errorcode_t::success == ret && 1 == frame.get_increment() && input.size() == pos, __FUNCTION__,
                          "ignore reserved high bit in WINDOW_UPDATE increment");

        frame.set_stream_id(1);
        input.clear();
        ret = frame.write(input);
        input[5] |= 0x80;  // Mutate only the reserved stream-identifier bit.
        pos = 0;
        ret = frame.read(input.data(), input.size(), pos);
        _test_case.assert(errorcode_t::success == ret && 1 == frame.get_stream_id() && 1 == frame.get_increment(), __FUNCTION__,
                          "ignore reserved high bit in WINDOW_UPDATE stream identifier");

        const auto make_valid_window_update = []() -> binary_t {
            http2_frame_window_update valid;
            valid.set_increment(1);
            binary_t wire;
            valid.write(wire);
            return wire;
        };

        // Start from production output and mutate only the declared payload length.
        input = make_valid_window_update();
        input.resize(sizeof(http2_frame_header_t));
        input[0] = input[1] = input[2] = 0;
        const char* malformed_length_names[] = {"zero", "three", "five"};
        for (size_t i = 0; i < RTL_NUMBER_OF(malformed_length_names); ++i) {
            if (0 != i) {
                input = make_valid_window_update();
                const uint32 length = (1 == i) ? 3 : 5;
                input[0] = static_cast<byte_t>((length >> 16) & 0xff);
                input[1] = static_cast<byte_t>((length >> 8) & 0xff);
                input[2] = static_cast<byte_t>(length & 0xff);
            }
            pos = 0;
            ret = frame.read(input.data(), input.size(), pos);
            _test_case.assert(errorcode_t::bad_data == ret && 0 == pos, __FUNCTION__, "reject %s-octet WINDOW_UPDATE payload", malformed_length_names[i]);
        }

        input = make_valid_window_update();
        std::fill(input.end() - 4, input.end(), 0);
        pos = 0;
        ret = frame.read(input.data(), input.size(), pos);
        _test_case.assert(errorcode_t::success == ret && 0 == frame.get_increment(), __FUNCTION__, "decode zero increment for connection/stream error handling");
        binary_t invalid_output;
        ret = frame.write(invalid_output);
        _test_case.assert(errorcode_t::bad_data == ret && invalid_output.empty(), __FUNCTION__, "do not serialize zero WINDOW_UPDATE increment");
    }

    {
        http2_frame_window_update frame_update;
        frame_update.set_stream_id(3);
        frame_update.set_increment(0x7fffffff);
        binary_t output;
        return_t ret = frame_update.write(output);
        _test_case.assert(errorcode_t::success == ret && 13 == output.size(), __FUNCTION__, "serialize maximum 31-bit increment");
    }

    // HEADERS

    hpack_stream hp;
    hpack_dynamic_table dyntable;  // dynamic table
    hp.get_binary().clear();
    hp.set_dyntable(&dyntable)
        .set_encode_flags(hpack_indexing | hpack_huffman)
        .encode_header(":method", "GET")
        .encode_header(":scheme", "https")
        .encode_header(":path", "/index.html")
        .encode_header(":authority", "www.example.com");

    http2_frame_headers frame_headers;
    frame_headers.set_flags(0).set_stream_id(1);
    frame_headers.set_fragment(hp.get_binary());
    frame_headers.set_hpack_dyntable(&dyntable);  // dump

    // test
    {
        const char* expect_headers =
            "00 00 11 01 00 00 00 00 01 82 87 85 41 8C F1 E3 "
            "C2 E5 F2 3A 6B A0 AB 90 F4 FF";

        http2_frame_headers frame;
        do_test_http2_frame(&frame_headers, &frame, "HEADERS Frame", expect_headers);
    }

    // CONTINUATION

    hp.get_binary().clear();
    hp.encode_header("custom-key", "custom-value");

    http2_frame_continuation frame_continuation;
    frame_continuation.set_flags(h2_flag_end_headers).set_stream_id(1);
    frame_continuation.set_fragment(hp.get_binary());
    frame_continuation.set_hpack_dyntable(&dyntable);  // dump

    // test
    {
        const char* expect_continuation =
            "00 00 14 09 04 00 00 00 01 40 88 25 A8 49 E9 5B "
            "A9 7D 7F 89 25 A8 49 E9 5B B8 E8 B4 BF -- -- -- ";

        http2_frame_continuation frame;
        do_test_http2_frame(&frame_continuation, &frame, "CONTINUATION Frame", expect_continuation);
    }

    // DATA

    http2_frame_data frame_data;
    frame_data.set_flags(h2_flag_end_stream).set_stream_id(1);
    frame_data.set_data(to_binary("hello world"));

    // test
    {
        const char* expect_data =
            "00 00 0B 00 01 00 00 00 01 68 65 6C 6C 6F 20 77"
            "6F 72 6C 64 -- -- -- -- -- -- -- -- -- -- -- --";

        http2_frame_data frame;
        do_test_http2_frame(&frame_data, &frame, "DATA Frame", expect_data);
    }

    // DATA padding is excluded from application data and must fit within the payload.
    {
        http2_frame_data padded_frame;
        padded_frame.set_stream_id(1);
        padded_frame.set_data("abc", 3);
        padded_frame.set_padding(2);
        binary_t input;
        return_t ret = padded_frame.write(input);

        http2_frame_data frame;
        size_t pos = 0;
        ret = (errorcode_t::success == ret) ? frame.read(input.data(), input.size(), pos) : ret;
        _test_case.assert(errorcode_t::success == ret && "abc" == std::string(frame.get_data().begin(), frame.get_data().end()) && 6 == frame.get_payload_size() &&
                              input.size() == pos && (frame.get_flags() & h2_flag_padded),
                          __FUNCTION__, "production serialization and decoding exclude Pad Length and trailing padding from DATA application bytes");

        // Create malformed PADDED DATA by mutating valid production frames.
        http2_frame_data empty_frame;
        empty_frame.set_stream_id(1);
        empty_frame.set_data("", 0);
        input.clear();
        ret = empty_frame.write(input);
        input[4] |= h2_flag_padded;  // PADDED with a zero-length payload has no Pad Length octet.
        pos = 0;
        ret = (errorcode_t::success == ret) ? frame.read(input.data(), input.size(), pos) : ret;
        _test_case.assert(errorcode_t::bad_data == ret && 0 == pos, __FUNCTION__, "reject PADDED DATA without a Pad Length octet");

        http2_frame_data one_padding_frame;
        one_padding_frame.set_stream_id(1);
        one_padding_frame.set_data("a", 1);
        one_padding_frame.set_padding(1);
        input.clear();
        ret = one_padding_frame.write(input);
        input[9] = 3;  // Exceed the two payload octets remaining after Pad Length.
        pos = 0;
        ret = (errorcode_t::success == ret) ? frame.read(input.data(), input.size(), pos) : ret;
        _test_case.assert(errorcode_t::bad_data == ret && 0 == pos, __FUNCTION__, "reject Pad Length beyond remaining DATA payload");
    }

    // RFC 9113: ignore the reserved high bit in 31-bit stream identifiers
    // carried inside GOAWAY and PUSH_PROMISE payloads.
    {
        http2_frame_goaway goaway;
        binary_t goaway_wire;
        return_t ret = goaway.write(goaway_wire);
        if (errorcode_t::success == ret && goaway_wire.size() >= sizeof(http2_frame_header_t) + 8) {
            goaway_wire[sizeof(http2_frame_header_t)] |= 0x80;
            http2_frame_goaway decoded_goaway;
            size_t pos = 0;
            ret = decoded_goaway.read(goaway_wire.data(), goaway_wire.size(), pos);
            binary_t reencoded;
            return_t write_ret = (errorcode_t::success == ret) ? decoded_goaway.write(reencoded) : ret;
            const bool valid = (errorcode_t::success == ret) && (goaway_wire.size() == pos) && (errorcode_t::success == write_ret) &&
                               (0 == (reencoded[sizeof(http2_frame_header_t)] & 0x80));
            _test_case.assert(valid, __FUNCTION__, "ignore GOAWAY Last-Stream-ID reserved high bit");
        } else {
            _test_case.assert(false, __FUNCTION__, "prepare GOAWAY reserved-bit regression input");
        }

        http2_frame_push_promise push_promise;
        push_promise.set_stream_id(1);
        binary_t push_promise_wire;
        ret = push_promise.write(push_promise_wire);
        if (errorcode_t::success == ret && push_promise_wire.size() >= sizeof(http2_frame_header_t) + sizeof(uint32)) {
            push_promise_wire[sizeof(http2_frame_header_t)] |= 0x80;
            http2_frame_push_promise decoded_push_promise;
            size_t pos = 0;
            ret = decoded_push_promise.read(push_promise_wire.data(), push_promise_wire.size(), pos);
            binary_t reencoded;
            return_t write_ret = (errorcode_t::success == ret) ? decoded_push_promise.write(reencoded) : ret;
            const bool valid = (errorcode_t::success == ret) && (push_promise_wire.size() == pos) && (errorcode_t::success == write_ret) &&
                               (0 == (reencoded[sizeof(http2_frame_header_t)] & 0x80));
            _test_case.assert(valid, __FUNCTION__, "ignore PUSH_PROMISE Promised-Stream-ID reserved high bit");
        } else {
            _test_case.assert(false, __FUNCTION__, "prepare PUSH_PROMISE reserved-bit regression input");
        }
    }

    // GOAWAY

    http2_frame_goaway frame_goaway;
    frame_goaway.set_stream_id(1);
    frame_goaway.set_errorcode(h2_protocol_error);
    frame_goaway.set_debug(to_binary("protocol error cause of .... blah blah ..."));

    // test
    {
        const char* expect_goaway =
            "00 00 32 07 00 00 00 00 00 00 00 00 00 00 00 00"   // ..2.............
            "01 70 72 6F 74 6F 63 6F 6C 20 65 72 72 6F 72 20"   // .protocol error
            "63 61 75 73 65 20 6F 66 20 2E 2E 2E 2E 20 62 6C"   // cause of .... bl
            "61 68 20 62 6C 61 68 20 2E 2E 2E -- -- -- -- --";  // ah blah ...

        http2_frame_headers frame;
        do_test_http2_frame(&frame_goaway, &frame, "GOAWAY Frame", expect_goaway);
    }

    // ALTSVC

    http2_frame_alt_svc frame_alt_svc;
    frame_alt_svc.set_stream_id(1);  // ignore stream id
    frame_alt_svc.set_origin(to_binary("origin"));
    frame_alt_svc.set_altsvc(to_binary("altsvc"));

    // test
    {
        const char* expect_altsvc =
            "00 00 0E 0A 00 00 00 00 01 00 06 6F 72 69 67 69"
            "6E 61 6C 74 73 76 63 -- -- -- -- -- -- -- -- --";

        http2_frame_alt_svc frame;
        do_test_http2_frame(&frame_alt_svc, &frame, "ALTSVC Frame", expect_altsvc);
    }

    // Malformed fixed/conditional frame bodies must fail before protocol state is committed.
    {
        auto expect_decode_failure = [&](http2_frame& reader, const binary_t& wire, const char* scenario) -> void {
            const size_t frame_offset = 3;
            binary_t input(frame_offset, static_cast<byte_t>(0xa5));
            input.insert(input.end(), wire.begin(), wire.end());
            size_t pos = frame_offset;
            return_t ret = reader.read(input.data(), input.size(), pos);
            _test_case.assert((errorcode_t::success != ret) && (frame_offset == pos), __FUNCTION__, "%s", scenario);
        };

        // SETTINGS tuple parsing and WINDOW_UPDATE fixed-size parsing must restore
        // the caller's nonzero cursor when their declared payload is malformed.
        http2_frame_settings settings;
        settings.add(h2_settings_initial_window_size, 65535);
        binary_t settings_wire;
        settings.write(settings_wire);
        settings_wire.resize(sizeof(http2_frame_header_t) + 1);
        settings_wire[0] = 0;
        settings_wire[1] = 0;
        settings_wire[2] = 1;
        http2_frame_settings settings_reader;
        expect_decode_failure(settings_reader, settings_wire, "restore nonzero cursor for incomplete SETTINGS tuple payload");

        http2_frame_window_update window_update;
        window_update.set_increment(1);
        binary_t window_update_wire;
        window_update.write(window_update_wire);
        window_update_wire.resize(sizeof(http2_frame_header_t) + 3);
        window_update_wire[0] = 0;
        window_update_wire[1] = 0;
        window_update_wire[2] = 3;
        http2_frame_window_update window_update_reader;
        expect_decode_failure(window_update_reader, window_update_wire, "restore nonzero cursor for truncated WINDOW_UPDATE payload");

        http2_protocol window_update_protocol;
        http2_session window_update_session;
        http_request* window_update_request = nullptr;
        binary_t window_update_response;
        return_t window_update_ret =
            window_update_protocol.consume(&window_update_session, window_update_wire.data(), window_update_wire.size(), &window_update_request, window_update_response);
        http2_frame_goaway window_update_goaway;
        size_t window_update_pos = 0;
        return_t window_update_decode = window_update_goaway.read(window_update_response.data(), window_update_response.size(), window_update_pos);
        const bool window_update_protocol_error = (errorcode_t::success == window_update_ret) && (nullptr == window_update_request) &&
                                                  (errorcode_t::success == window_update_decode) && (window_update_response.size() == window_update_pos) &&
                                                  (0 == window_update_goaway.get_stream_id()) && (h2_frame_size_error == window_update_goaway.get_errorcode());
        _test_case.assert(window_update_protocol_error, __FUNCTION__, "map malformed WINDOW_UPDATE payload to connection FRAME_SIZE_ERROR");
        if (nullptr != window_update_request) {
            window_update_request->release();
        }

        http2_frame_priority priority;
        priority.set_stream_id(1);
        binary_t priority_wire;
        priority.write(priority_wire);
        priority_wire.pop_back();
        priority_wire[2] = 4;
        http2_frame_priority priority_reader;
        expect_decode_failure(priority_reader, priority_wire, "reject truncated PRIORITY dependency/weight payload");

        http2_frame_rst_stream rst_stream;
        rst_stream.set_stream_id(1);
        rst_stream.set_errorcode(h2_protocol_error);
        binary_t rst_stream_wire;
        rst_stream.write(rst_stream_wire);
        rst_stream_wire.pop_back();
        rst_stream_wire[2] = 3;
        http2_frame_rst_stream rst_stream_reader;
        expect_decode_failure(rst_stream_reader, rst_stream_wire, "reject RST_STREAM payload shorter than four octets");

        http2_frame_goaway goaway;
        goaway.set_errorcode(0);
        binary_t goaway_wire;
        goaway.write(goaway_wire);
        goaway_wire.pop_back();
        goaway_wire[2] = 7;
        http2_frame_goaway goaway_reader;
        expect_decode_failure(goaway_reader, goaway_wire, "reject GOAWAY payload shorter than eight octets");

        http2_frame_headers headers;
        headers.set_stream_id(1);
        binary_t headers_wire;
        headers.write(headers_wire);
        headers_wire[4] |= h2_flag_priority;
        http2_frame_headers priority_headers_reader;
        expect_decode_failure(priority_headers_reader, headers_wire, "reject HEADERS PRIORITY flag without its five-octet fields");

        headers_wire[4] = h2_flag_padded;
        http2_frame_headers padded_headers_reader;
        expect_decode_failure(padded_headers_reader, headers_wire, "reject PADDED HEADERS without a Pad Length octet");

        // The Pad Length octet is present, but the declared padding extends
        // beyond the remaining HEADERS payload.
        http2_frame_headers padded_headers;
        padded_headers.set_stream_id(1);
        padded_headers.set_fragment(to_binary("x"));
        binary_t padded_headers_wire;
        padded_headers.write(padded_headers_wire);
        padded_headers_wire[4] |= h2_flag_padded;
        padded_headers_wire[9] = 2;
        http2_frame_headers excessive_padding_headers_reader;
        expect_decode_failure(excessive_padding_headers_reader, padded_headers_wire, "reject PADDED HEADERS whose Pad Length exceeds the remaining payload");

        http2_frame_push_promise push_promise;
        push_promise.set_stream_id(1);
        binary_t push_promise_wire;
        push_promise.write(push_promise_wire);
        push_promise_wire.pop_back();
        push_promise_wire[2] = 3;
        http2_frame_push_promise push_promise_reader;
        expect_decode_failure(push_promise_reader, push_promise_wire, "reject truncated PUSH_PROMISE promised-stream identifier");

        // A complete promised-stream identifier does not make an overlong
        // padding declaration valid.
        auto set_payload_length = [](binary_t& wire, uint32 length) -> void {
            wire[0] = static_cast<byte_t>((length >> 16) & 0xff);
            wire[1] = static_cast<byte_t>((length >> 8) & 0xff);
            wire[2] = static_cast<byte_t>(length & 0xff);
        };
        push_promise_wire = binary_t();
        push_promise.write(push_promise_wire);
        push_promise_wire.insert(push_promise_wire.begin() + sizeof(http2_frame_header_t), 2);
        push_promise_wire[4] |= h2_flag_padded;
        set_payload_length(push_promise_wire, static_cast<uint32>(4 + 1));
        http2_frame_push_promise excessive_padding_push_promise_reader;
        expect_decode_failure(excessive_padding_push_promise_reader, push_promise_wire, "reject PUSH_PROMISE whose Pad Length exceeds the remaining payload");

        // A failed read on a reused frame must not replace its last committed
        // header metadata or DATA payload.
        {
            http2_frame_data valid_data;
            valid_data.set_stream_id(1);
            valid_data.set_data(to_binary("committed"));
            binary_t valid_wire;
            valid_data.write(valid_wire);

            http2_frame_data reader;
            size_t pos = 0;
            return_t ret = reader.read(valid_wire.data(), valid_wire.size(), pos);
            const bool valid_read =
                (errorcode_t::success == ret) && (pos == valid_wire.size()) && (reader.get_stream_id() == 1) && (reader.get_data() == to_binary("committed"));
            _test_case.assert(valid_read, __FUNCTION__, "commit valid DATA frame state before reuse");

            http2_frame_data malformed_data;
            malformed_data.set_stream_id(3);
            malformed_data.set_padding(1);
            binary_t malformed_wire;
            malformed_data.write(malformed_wire);
            malformed_wire[sizeof(http2_frame_header_t)] = 2;  // Padding exceeds the remaining payload.
            pos = 0;
            ret = reader.read(malformed_wire.data(), malformed_wire.size(), pos);
            const bool state_preserved = (errorcode_t::success != ret) && (0 == pos) && (reader.get_stream_id() == 1) && (reader.get_data() == to_binary("committed"));
            _test_case.assert(state_preserved, __FUNCTION__, "preserve prior frame header and DATA state after malformed reuse");
        }

        // Scalar frame readers must preserve their last committed derived fields
        // when a subsequent frame body is malformed.
        auto verify_reused_scalar_reader = [&](http2_frame& reader, const binary_t& valid_wire, const binary_t& malformed_wire, const char* label) -> void {
            size_t pos = 0;
            return_t valid_ret = reader.read(valid_wire.data(), valid_wire.size(), pos);
            const bool valid_consumed = (valid_wire.size() == pos);
            binary_t committed_wire;
            return_t committed_write_ret = reader.write(committed_wire);

            pos = 0;
            return_t malformed_ret = reader.read(malformed_wire.data(), malformed_wire.size(), pos);
            binary_t after_failure_wire;
            return_t after_failure_write_ret = reader.write(after_failure_wire);

            const bool preserved = (errorcode_t::success == valid_ret) && valid_consumed;
            const bool failure_atomic = (errorcode_t::success != malformed_ret) && (0 == pos) && (errorcode_t::success == committed_write_ret) &&
                                        (errorcode_t::success == after_failure_write_ret) && (committed_wire == valid_wire) && (after_failure_wire == committed_wire);
            _test_case.assert(preserved && failure_atomic, __FUNCTION__, "%s preserves committed scalar frame state after malformed reuse", label);
        };
        auto truncate_frame_payload = [](binary_t& wire, uint32 length) -> void {
            wire.resize(sizeof(http2_frame_header_t) + length);
            wire[0] = static_cast<byte_t>((length >> 16) & 0xff);
            wire[1] = static_cast<byte_t>((length >> 8) & 0xff);
            wire[2] = static_cast<byte_t>(length & 0xff);
        };

        http2_frame_priority valid_priority;
        valid_priority.set_stream_id(1);
        binary_t valid_priority_wire;
        valid_priority.write(valid_priority_wire);
        http2_frame_priority malformed_priority;
        malformed_priority.set_stream_id(3);
        binary_t malformed_priority_wire;
        malformed_priority.write(malformed_priority_wire);
        truncate_frame_payload(malformed_priority_wire, 4);
        http2_frame_priority reused_priority_reader;
        verify_reused_scalar_reader(reused_priority_reader, valid_priority_wire, malformed_priority_wire, "PRIORITY");

        http2_frame_rst_stream valid_rst_stream;
        valid_rst_stream.set_stream_id(1);
        valid_rst_stream.set_errorcode(h2_protocol_error);
        binary_t valid_rst_stream_wire;
        valid_rst_stream.write(valid_rst_stream_wire);
        http2_frame_rst_stream malformed_rst_stream;
        malformed_rst_stream.set_stream_id(3);
        malformed_rst_stream.set_errorcode(h2_protocol_error);
        binary_t malformed_rst_stream_wire;
        malformed_rst_stream.write(malformed_rst_stream_wire);
        truncate_frame_payload(malformed_rst_stream_wire, 3);
        http2_frame_rst_stream reused_rst_stream_reader;
        verify_reused_scalar_reader(reused_rst_stream_reader, valid_rst_stream_wire, malformed_rst_stream_wire, "RST_STREAM");

        http2_frame_window_update valid_window_update;
        valid_window_update.set_stream_id(1);
        valid_window_update.set_increment(1);
        binary_t valid_window_update_wire;
        valid_window_update.write(valid_window_update_wire);
        http2_frame_window_update malformed_window_update;
        malformed_window_update.set_stream_id(3);
        malformed_window_update.set_increment(2);
        binary_t malformed_window_update_wire;
        malformed_window_update.write(malformed_window_update_wire);
        truncate_frame_payload(malformed_window_update_wire, 3);
        http2_frame_window_update reused_window_update_reader;
        verify_reused_scalar_reader(reused_window_update_reader, valid_window_update_wire, malformed_window_update_wire, "WINDOW_UPDATE");

        // The remaining fixed/conditional readers must preserve their last
        // committed derived fields when a later body fails to decode.
        http2_frame_goaway valid_goaway;
        valid_goaway.set_errorcode(h2_protocol_error);
        valid_goaway.set_debug(to_binary("committed-goaway-debug"));
        binary_t valid_goaway_wire;
        valid_goaway.write(valid_goaway_wire);
        binary_t malformed_goaway_wire = valid_goaway_wire;
        truncate_frame_payload(malformed_goaway_wire, 7);
        http2_frame_goaway reused_goaway_reader;
        verify_reused_scalar_reader(reused_goaway_reader, valid_goaway_wire, malformed_goaway_wire, "GOAWAY");

        http2_frame_headers valid_headers;
        valid_headers.set_stream_id(1);
        valid_headers.set_fragment(to_binary("committed-headers-fragment"));
        binary_t valid_headers_wire;
        valid_headers.write(valid_headers_wire);
        http2_frame_headers malformed_headers;
        malformed_headers.set_stream_id(3);
        malformed_headers.set_fragment(to_binary("x"));
        binary_t malformed_headers_wire;
        malformed_headers.write(malformed_headers_wire);
        malformed_headers_wire[4] |= h2_flag_priority;  // Five priority octets are absent.
        http2_frame_headers reused_headers_reader;
        verify_reused_scalar_reader(reused_headers_reader, valid_headers_wire, malformed_headers_wire, "HEADERS");

        http2_frame_push_promise valid_push_promise;
        valid_push_promise.set_stream_id(1);
        valid_push_promise.set_fragment(to_binary("committed-push-fragment"));
        binary_t valid_push_promise_wire;
        valid_push_promise.write(valid_push_promise_wire);
        http2_frame_push_promise malformed_push_promise;
        malformed_push_promise.set_stream_id(3);
        malformed_push_promise.set_fragment(to_binary("x"));
        binary_t malformed_push_promise_wire;
        malformed_push_promise.write(malformed_push_promise_wire);
        truncate_frame_payload(malformed_push_promise_wire, 3);
        http2_frame_push_promise reused_push_promise_reader;
        verify_reused_scalar_reader(reused_push_promise_reader, valid_push_promise_wire, malformed_push_promise_wire, "PUSH_PROMISE");

        http2_frame_alt_svc valid_alt_svc;
        valid_alt_svc.set_origin(to_binary("committed-origin"));
        valid_alt_svc.set_altsvc(to_binary("h3=443"));
        binary_t valid_alt_svc_wire;
        valid_alt_svc.write(valid_alt_svc_wire);
        http2_frame_alt_svc malformed_alt_svc;
        malformed_alt_svc.set_origin(to_binary("x"));
        malformed_alt_svc.set_altsvc(to_binary("y"));
        binary_t malformed_alt_svc_wire;
        malformed_alt_svc.write(malformed_alt_svc_wire);
        malformed_alt_svc_wire[9] = 0;
        malformed_alt_svc_wire[10] = 3;  // Origin length exceeds the remaining payload.
        http2_frame_alt_svc reused_alt_svc_reader;
        verify_reused_scalar_reader(reused_alt_svc_reader, valid_alt_svc_wire, malformed_alt_svc_wire, "ALTSVC");

        // Variable-length frame readers must also propagate payload::read failures.
        http2_frame_ping ping;
        binary_t ping_wire;
        ping.write(ping_wire);
        ping_wire.resize(sizeof(http2_frame_header_t) + 3);
        ping_wire[2] = 3;
        http2_frame_ping ping_reader;
        expect_decode_failure(ping_reader, ping_wire, "reject truncated PING opaque payload");

        http2_frame_alt_svc alt_svc;
        alt_svc.set_origin(to_binary("x"));
        alt_svc.set_altsvc(to_binary("y"));
        binary_t alt_svc_wire;
        alt_svc.write(alt_svc_wire);
        alt_svc_wire[9] = 0;
        alt_svc_wire[10] = 3;  // The declared origin exceeds the remaining payload.
        http2_frame_alt_svc alt_svc_reader;
        expect_decode_failure(alt_svc_reader, alt_svc_wire, "reject ALTSVC origin length beyond the frame payload");

        http2_protocol protocol;
        http2_session session;
        http_request* request = nullptr;
        binary_t response;
        return_t consume_ret = protocol.consume(&session, headers_wire.data(), headers_wire.size(), &request, response);
        const bool failed_before_dispatch = (errorcode_t::success != consume_ret) && (nullptr == request) && response.empty();
        _test_case.assert(failed_before_dispatch, __FUNCTION__, "propagate malformed HEADERS body failure without publishing a request");
        if (nullptr != request) {
            request->release();
        }
    }

    // A malformed frame on an existing stream must not reset the stream or
    // append partial DATA before a later valid END_STREAM frame is consumed.
    {
        auto make_request_headers = [](const std::string& content_length) -> binary_t {
            hpack_dynamic_table table;
            hpack_stream encoder;
            encoder.set_dyntable(&table)
                .set_encode_flags(hpack_indexing | hpack_huffman)
                .encode_header(":method", "POST")
                .encode_header(":scheme", "https")
                .encode_header(":path", "/decode-atomicity")
                .encode_header(":authority", "example.test")
                .encode_header("content-length", content_length);

            http2_frame_headers headers;
            headers.set_stream_id(1);
            headers.set_flags(h2_flag_end_headers);
            headers.set_fragment(encoder.get_binary());
            binary_t wire;
            headers.write(wire);
            return wire;
        };

        // Invalid padded DATA must leave the request body and receive-window
        // accounting untouched; the following valid DATA completes the request.
        {
            http2_protocol protocol;
            http2_session session;
            http_request* request = nullptr;
            binary_t response;
            binary_t headers = make_request_headers("65535");
            return_t ret = protocol.consume(&session, headers.data(), headers.size(), &request, response);
            const bool opened = (errorcode_t::success == ret) && (nullptr == request) && response.empty();

            http2_frame_data malformed_data;
            malformed_data.set_stream_id(1);
            binary_t malformed_payload(255, static_cast<byte_t>('x'));
            malformed_data.set_data(malformed_payload);
            binary_t malformed_wire;
            malformed_data.write(malformed_wire);
            malformed_wire[4] |= h2_flag_padded;
            malformed_wire[9] = 0xff;
            response.clear();
            ret = protocol.consume(&session, malformed_wire.data(), malformed_wire.size(), &request, response);
            const bool rejected = (errorcode_t::success != ret) && (nullptr == request) && response.empty();

            http2_frame_data valid_data;
            valid_data.set_stream_id(1);
            valid_data.set_flags(h2_flag_end_stream);
            binary_t valid_payload(65535, static_cast<byte_t>('a'));
            valid_data.set_data(valid_payload);
            binary_t valid_wire;
            valid_data.write(valid_wire);
            response.clear();
            ret = protocol.consume(&session, valid_wire.data(), valid_wire.size(), &request, response);
            const bool completed = (errorcode_t::success == ret) && request && (65535 == request->get_content().size());
            _test_case.assert(opened && rejected && completed, __FUNCTION__,
                              "malformed padded DATA does not consume flow-control credit or prevent a full-window END_STREAM");
            if (nullptr != request) {
                request->release();
            }
        }

        // A malformed RST_STREAM must not retire an active request stream.
        {
            http2_protocol protocol;
            http2_session session;
            http_request* request = nullptr;
            binary_t response;
            binary_t headers = make_request_headers("3");
            return_t ret = protocol.consume(&session, headers.data(), headers.size(), &request, response);
            const bool opened = (errorcode_t::success == ret) && (nullptr == request) && response.empty();

            http2_frame_rst_stream malformed_reset;
            malformed_reset.set_stream_id(1);
            malformed_reset.set_errorcode(h2_protocol_error);
            binary_t malformed_wire;
            malformed_reset.write(malformed_wire);
            malformed_wire.pop_back();
            malformed_wire[2] = 3;
            response.clear();
            ret = protocol.consume(&session, malformed_wire.data(), malformed_wire.size(), &request, response);
            const bool rejected = (errorcode_t::success != ret) && (nullptr == request) && response.empty();

            http2_frame_data valid_data;
            valid_data.set_stream_id(1);
            valid_data.set_flags(h2_flag_end_stream);
            valid_data.set_data("abc", 3);
            binary_t valid_wire;
            valid_data.write(valid_wire);
            response.clear();
            ret = protocol.consume(&session, valid_wire.data(), valid_wire.size(), &request, response);
            const bool completed = (errorcode_t::success == ret) && request && ("abc" == request->get_content());
            _test_case.assert(opened && rejected && completed, __FUNCTION__, "malformed RST_STREAM does not discard an active request stream");
            if (nullptr != request) {
                request->release();
            }
        }

        // A malformed HEADERS body on an active stream must not replace or retire
        // the request assembled from the preceding valid HEADERS frame.
        {
            http2_protocol protocol;
            http2_session session;
            http_request* request = nullptr;
            binary_t response;
            binary_t headers = make_request_headers("3");
            return_t ret = protocol.consume(&session, headers.data(), headers.size(), &request, response);
            const bool opened = (errorcode_t::success == ret) && (nullptr == request) && response.empty();

            http2_frame_headers malformed_headers;
            malformed_headers.set_stream_id(1);
            binary_t malformed_wire;
            malformed_headers.write(malformed_wire);
            malformed_wire[4] |= h2_flag_priority;  // Requires five priority octets absent from this payload.
            response.clear();
            ret = protocol.consume(&session, malformed_wire.data(), malformed_wire.size(), &request, response);
            const bool rejected = (errorcode_t::success != ret) && (nullptr == request) && response.empty();

            http2_frame_data valid_data;
            valid_data.set_stream_id(1);
            valid_data.set_flags(h2_flag_end_stream);
            valid_data.set_data("abc", 3);
            binary_t valid_wire;
            valid_data.write(valid_wire);
            response.clear();
            ret = protocol.consume(&session, valid_wire.data(), valid_wire.size(), &request, response);
            const bool completed = (errorcode_t::success == ret) && request && ("abc" == request->get_content());
            _test_case.assert(opened && rejected && completed, __FUNCTION__, "malformed HEADERS body leaves an active request stream available for valid DATA");
            if (nullptr != request) {
                request->release();
            }
        }
    }
}

void testcase_http2_frame() { test_http2_frame(); }

void test_http2_response_content_coding_negotiation() {
    _test_case.begin("HTTP/2 response content coding");

    class testcase_http_server_socket_adapter : public server_socket_adapter {
       public:
        testcase_http_server_socket_adapter() = default;
    };

    http_server_builder builder;
    builder.set(new testcase_http_server_socket_adapter).enable_ipv4(true).enable_http(false).allow_content_encoding("deflate, gzip");
    http_server* server = builder.build();
    _test_case.assert(nullptr != server, __FUNCTION__, "server");

    if (server) {
        http_request_function_t handler = [](network_session*, http_request*, http_response* response, http_router*) {
            response->compose(200, "text/plain", "http2-content-negotiation");
        };
        server->get_http_router().add("/", handler);

        auto verify = [&](const std::vector<std::string>& accept_encoding_fields, const char* expected_encoding, const char* label, int expected_status) -> void {
            http_request request;
            request.compose(http_method_t::HTTP_GET, "/");
            request.set_version(2).set_stream_id(1);
            request.get_http_header().add(":method", "GET");
            for (const auto& field : accept_encoding_fields) {
                request.get_http_header().append("accept-encoding", field);
            }

            hpack_dynamic_table encoder_table;
            request.set_hpack_dyntable(&encoder_table);

            http_response response(&request);
            return_t ret = server->get_http_router().route(nullptr, &request, &response);
            _test_case.assert(errorcode_t::success == ret, __FUNCTION__, label);
            response.set_hpack_dyntable(&encoder_table);

            binary_t header_frames;
            binary_t body;
            bool data_frame = false;
            response.get_response_h2(header_frames, body, data_frame);

            http2_frame_headers headers_frame;
            size_t pos = 0;
            ret = headers_frame.read(header_frames.data(), header_frames.size(), pos);
            _test_case.assert(errorcode_t::success == ret && pos == header_frames.size(), __FUNCTION__, label);
            _test_case.assert(1 == headers_frame.get_stream_id(), __FUNCTION__, label);

            hpack_dynamic_table decoder_table;
            headers_frame.set_hpack_dyntable(&decoder_table);
            http_header decoded_headers;
            ret = headers_frame.read_compressed_header(headers_frame.get_fragment(),
                                                       [&](const std::string& name, const std::string& value) -> void { decoded_headers.append(name, value); });
            _test_case.assert(errorcode_t::success == ret, __FUNCTION__, label);

            std::string status;
            decoded_headers.get(":status", status);
            _test_case.assert(format("%i", expected_status) == status, __FUNCTION__, label);

            std::string content_encoding;
            decoded_headers.get("content-encoding", content_encoding);
            _test_case.assert(expected_encoding == content_encoding, __FUNCTION__, label);

            const bool expected_data_frame = (406 != expected_status);
            _test_case.assert(expected_data_frame == data_frame, __FUNCTION__, label);
            if (expected_data_frame) {
                std::string decoded_body;
                if ("gzip" == content_encoding || "deflate" == content_encoding) {
                    binary_t inflated;
                    const zlib_windowbits_t windowbits = ("gzip" == content_encoding) ? zlib_windowbits_t::windowbits_gzip : zlib_windowbits_t::windowbits_deflate;
                    ret = zlib_inflate(windowbits, body, inflated);
                    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, label);
                    if (false == inflated.empty()) {
                        decoded_body.assign(reinterpret_cast<const char*>(inflated.data()), inflated.size());
                    }
                } else if (false == body.empty()) {
                    decoded_body.assign(reinterpret_cast<const char*>(body.data()), body.size());
                }
                _test_case.assert("http2-content-negotiation" == decoded_body, __FUNCTION__, label);
            } else {
                _test_case.assert(body.empty(), __FUNCTION__, label);
                _test_case.assert(0 != (headers_frame.get_flags() & h2_flag_end_stream), __FUNCTION__, label);
            }
        };

        verify({"gzip;q=0, deflate;q=1"}, "deflate", "qvalue excludes gzip", 200);
        verify({"gzip;q=1, deflate;q=0.2"}, "gzip", "highest qvalue", 200);
        verify({"gzip, deflate"}, "deflate", "default qvalue and tie order", 200);
        verify({"gzip;q=0.8, deflate;q=0.8, identity;q=0.8"}, "deflate", "equal qvalue tie order", 200);
        verify({"gzip;q=0, deflate;q=0"}, "", "qvalue zero selects identity", 200);
        verify({"gzip;q=0.5"}, "", "implicit identity preference", 200);
        verify({"gzip;q=0.8, identity;q=0.7"}, "gzip", "explicit identity qvalue", 200);
        verify({"*;q=1, gzip;q=0"}, "deflate", "wildcard excludes explicit coding override", 200);
        verify({"*;q=0, identity;q=1"}, "", "explicit identity overrides wildcard", 200);
        verify({"identity;q=0, gzip;q=0.5"}, "gzip", "identity refusal", 200);
        verify({"GZIP;Q=1"}, "gzip", "case-insensitive coding and q parameter", 200);
        verify({"br;q=1"}, "", "unsupported coding leaves identity available", 200);
        verify({""}, "", "empty field allows identity only", 200);
        verify({}, "", "absent field prefers identity", 200);
        verify({"gzip;q=1.001"}, "", "invalid qvalue fails closed", 200);
        verify({"gzip;q=0", "deflate;q=1"}, "deflate", "repeated field lines combine", 200);
        verify({"gzip;q=0.123, deflate;q=0.124, identity;q=0.1"}, "deflate", "three-digit qvalue precision", 200);
        verify({"*;q=0"}, "", "wildcard refuses all codings", 406);
        verify({"identity;q=0, gzip;q=0, deflate;q=0"}, "", "no acceptable representation", 406);

        delete server;
    }
}
