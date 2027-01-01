/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http_header_fields.cpp
 * @author GPT
 * @desc   Repeated HTTP field occurrence and field-specific consumption scenarios.
 *
 * Scenario progression:
 *   1. Preserve repeated field occurrences and their wire order.
 *   2. Distinguish replacement (`add`) from occurrence-preserving (`append`).
 *   3. Exercise field-specific list combination and singleton consumption.
 *   4. Verify authentication and protocol consumers use the intended field
 *      occurrence policy rather than silently collapsing every repeated field.
 *
 * The fixtures cover the shared HTTP header abstraction used by HTTP/1.1 and
 * HTTP/2; protocol-specific framing and pseudo-header rules are tested elsewhere.
 */

#include <hotplace/test/testcase/net/sample.hpp>

namespace {
class gpt_http_header_auth_provider : public http_authentication_provider {
   public:
    gpt_http_header_auth_provider() : http_authentication_provider("gpt") {}
    bool try_auth(http_authentication_resolver*, network_session*, http_request*, http_response*) override { return false; }
    return_t request_auth(network_session*, http_request*, http_response*) override { return errorcode_t::success; }
};
}  // namespace

void testcase_gpt_http_header_fields() {
    _test_case.begin("HTTP field occurrence preservation and consumption");

    {
        http_header header;
        header.add("X-Trace", "first");
        header.append("X-Trace", "second");
        header.append("Set-Cookie", "a=1; Path=/");
        header.append("Set-Cookie", "b=2; Path=/");
        header.append("Accept-Encoding", "gzip");
        header.append("Accept-Encoding", "deflate");

        const auto trace = header.get_all("X-Trace");
        const auto cookies = header.get_all("Set-Cookie");
        const std::string list = header.get_list_value("Accept-Encoding");
        std::string wire;
        header.get_headers(wire);

        const size_t trace_first = wire.find("X-Trace: first\r\n");
        const size_t trace_second = wire.find("X-Trace: second\r\n");
        const size_t cookie_first = wire.find("Set-Cookie: a=1; Path=/\r\n");
        const size_t cookie_second = wire.find("Set-Cookie: b=2; Path=/\r\n");
        const bool valid = (2 == trace.size()) && ("first" == trace[0]) && ("second" == trace[1]) && (2 == cookies.size()) && ("a=1; Path=/" == cookies[0]) &&
                           ("b=2; Path=/" == cookies[1]) && ("gzip, deflate" == list) && (std::string::npos != trace_first) && (trace_first < trace_second) &&
                           (std::string::npos != cookie_first) && (cookie_first < cookie_second);
        _test_case.assert(valid, __FUNCTION__, "append preserves repeated occurrences and serialization order; list fields expose comma-combined values");
    }

    {
        http_header header;
        header.add("X-Replace", "first");
        header.append("X-Replace", "second");
        header.add("X-Replace", "replacement");

        const auto values = header.get_all("X-Replace");
        std::string wire;
        header.get_headers(wire);
        const bool valid = (1 == values.size()) && ("replacement" == values.front()) && (std::string::npos != wire.find("X-Replace: replacement\r\n")) &&
                           (std::string::npos == wire.find("X-Replace: first")) && (std::string::npos == wire.find("X-Replace: second"));
        _test_case.assert(valid, __FUNCTION__, "add replaces prior occurrences while append retains occurrences until replacement");
    }

    {
        const std::string wire =
            "GET /fields HTTP/1.1\r\n"
            "X-Trace: first\r\n"
            "X-Trace: second\r\n"
            "Accept-Encoding: gzip\r\n"
            "Accept-Encoding: deflate\r\n"
            "\r\n";
        http_request request;
        const return_t ret = request.open(wire);
        const auto trace = request.get_http_header().get_all("X-Trace");
        const std::string accept_encoding = request.get_http_header().get_list_value("Accept-Encoding");
        const bool valid =
            (errorcode_t::success == ret) && (2 == trace.size()) && ("first" == trace[0]) && ("second" == trace[1]) && ("gzip, deflate" == accept_encoding);
        _test_case.assert(valid, __FUNCTION__, "HTTP/1.1 request parsing preserves repeated field lines and list-field order");
    }

    {
        const std::string wire =
            "HTTP/1.1 200 OK\r\n"
            "Set-Cookie: a=1; Path=/\r\n"
            "Set-Cookie: b=2; Path=/\r\n"
            "Content-Type: text/plain\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: 2\r\n"
            "\r\nok";
        http_response response;
        const return_t ret = response.open(wire);
        const auto cookies = response.get_http_header().get_all("Set-Cookie");
        const bool valid = (errorcode_t::success == ret) && (200 == response.status_code()) && (2 == cookies.size()) && ("a=1; Path=/" == cookies[0]) &&
                           ("b=2; Path=/" == cookies[1]) && std::string(response.content_type()).empty();
        _test_case.assert(valid, __FUNCTION__, "HTTP/1.1 response parsing retains Set-Cookie as separate field occurrences");
    }

    {
        const std::string wire =
            "POST /submit?source=uri HTTP/1.1\r\n"
            "Content-Type: application/x-www-form-urlencoded\r\n"
            "Content-Type: text/plain\r\n"
            "Content-Length: 3\r\n"
            "\r\na=1";
        http_request request;
        const return_t ret = request.open(wire);
        const auto content_types = request.get_http_header().get_all("Content-Type");
        const std::string query = request.get_http_uri().get_query();
        const bool valid = (errorcode_t::success == ret) && (2 == content_types.size()) && ("source=uri" == query);
        _test_case.assert(valid, __FUNCTION__, "repeated singleton Content-Type does not trigger form-body query interpretation");
    }

    {
        const std::string wire =
            "GET /protected HTTP/1.1\r\n"
            "Authorization: Basic dXNlcjpwYXNz\r\n"
            "Authorization: Bearer duplicate\r\n"
            "\r\n";
        http_request request;
        const return_t ret = request.open(wire);
        gpt_http_header_auth_provider provider;
        const std::string challenge = provider.get_challenge(&request);
        const bool valid = (errorcode_t::success == ret) && request.get_http_header().get_all("Authorization").size() == 2 && challenge.empty();
        _test_case.assert(valid, __FUNCTION__, "repeated singleton Authorization fields are not silently accepted as one credential");
    }

    {
        const char* name = "HTTP/2 preserves repeated Authorization fields and all supported schemes reject them";
        _test_case.begin(name);

        http2_session session;
        http2_protocol protocol;
        hpack_dynamic_table client_request_encoder;
        hpack_stream request_encoder;
        request_encoder.set_dyntable(&client_request_encoder)
            .set_encode_flags(hpack_indexing | hpack_huffman)
            .encode_header(":method", "GET")
            .encode_header(":scheme", "https")
            .encode_header(":path", "/protected")
            .encode_header(":authority", "example.test")
            .encode_header("authorization", "Basic dXNlcjpwYXNz")
            .encode_header("authorization", "Bearer duplicate");

        http2_frame_headers request_headers;
        request_headers.set_flags(h2_flag_end_headers | h2_flag_end_stream).set_stream_id(1);
        request_headers.set_fragment(request_encoder.get_binary());
        request_headers.set_hpack_dyntable(&client_request_encoder);
        binary_t request_wire;
        request_headers.write(request_wire);

        http_request* request = nullptr;
        binary_t control_frames;
        const return_t ret = protocol.consume(&session, request_wire.data(), request_wire.size(), &request, control_frames);
        const auto authorization_fields = request ? request->get_http_header().get_all("authorization") : std::vector<std::string>();

        naive_tcp_server_socket socket;
        network_session auth_session(&socket);
        http_authentication_resolver resolver;
        bool resolver_invoked = false;
        bool digest_resolver_invoked = false;
        bool bearer_resolver_invoked = false;
        resolver.basic_resolver([&](http_authentication_provider*, network_session*, http_request*, http_response*) -> bool {
            resolver_invoked = true;
            return true;
        });
        resolver.digest_resolver([&](http_authentication_provider*, network_session*, http_request*, http_response*) -> bool {
            digest_resolver_invoked = true;
            return true;
        });
        resolver.bearer_resolver([&](http_authentication_provider*, network_session*, http_request*, http_response*) -> bool {
            bearer_resolver_invoked = true;
            return true;
        });
        basic_authentication_provider basic_provider("gpt-basic");
        digest_access_authentication_provider digest_provider("gpt-digest");
        bearer_authentication_provider bearer_provider("gpt-bearer");
        http_response response;
        const bool basic_authenticated = request && resolver.resolve(&basic_provider, &auth_session, request, &response);
        const bool digest_authenticated = request && resolver.resolve(&digest_provider, &auth_session, request, &response);
        const bool bearer_authenticated = request && resolver.resolve(&bearer_provider, &auth_session, request, &response);
        const bool rejected = (errorcode_t::success == ret) && (nullptr != request) && (2 == authorization_fields.size()) && (false == basic_authenticated) &&
                              (false == digest_authenticated) && (false == bearer_authenticated) && (false == resolver_invoked) && (false == digest_resolver_invoked) &&
                              (false == bearer_resolver_invoked);
        if (request) {
            request->release();
        }

        _test_case.assert(rejected, name, "HTTP/2 retains both field occurrences and rejects the ambiguous credential before resolver dispatch");
    }

    {
        const std::string original = "HTTP repeated content coding";
        binary_t gzip_encoded;
        binary_t deflate_encoded;
        const return_t gzip_result = zlib_deflate(zlib_windowbits_t::windowbits_gzip, reinterpret_cast<const byte_t*>(original.data()), original.size(), gzip_encoded);
        const return_t deflate_result = zlib_deflate(zlib_windowbits_t::windowbits_deflate, gzip_encoded, deflate_encoded);
        std::string body(reinterpret_cast<const char*>(deflate_encoded.data()), deflate_encoded.size());
        std::string wire =
            "HTTP/1.1 200 OK\r\n"
            "Content-Encoding: gzip\r\n"
            "Content-Encoding: deflate\r\n"
            "Content-Length: " +
            std::to_string(body.size()) + "\r\n\r\n" + body;
        http_response response;
        const return_t response_result = response.open(wire);
        const std::string decoded(response.content(), response.content_size());
        const bool valid =
            (errorcode_t::success == gzip_result) && (errorcode_t::success == deflate_result) && (errorcode_t::success == response_result) && (original == decoded);
        _test_case.assert(valid, __FUNCTION__, "Content-Encoding occurrences are decoded in reverse application order");
    }

    {
        hpack_dynamic_table decoder_table;
        hpack_encoder decoder;
        const byte_t truncated_literal[] = {0x10, 0x7f};
        size_t pos = 0;
        std::string name;
        std::string value;
        const return_t result = decoder.decode(&decoder_table, truncated_literal, RTL_NUMBER_OF(truncated_literal), pos, name, value);
        const bool valid = (errorcode_t::bad_request == result) && (0 == pos) && name.empty() && value.empty();
        _test_case.assert(valid, __FUNCTION__, "HPACK rejects a truncated never-indexed literal and rolls back the decode cursor");
    }

    {
        http2_session session;
        http2_protocol protocol;
        http2_frame_headers headers;
        binary_t fragment = {0x10, 0x7f};
        headers.set_flags(h2_flag_end_stream | h2_flag_end_headers).set_stream_id(3);
        headers.set_fragment(fragment);
        headers.set_hpack_dyntable(&session.get_hpack_dyntable());
        binary_t wire;
        headers.write(wire);
        http_request* request = nullptr;
        binary_t response_frames;
        const return_t result = protocol.consume(&session, wire.data(), wire.size(), &request, response_frames);
        const bool valid = (errorcode_t::bad_request == result) && (nullptr == request);
        _test_case.assert(valid, __FUNCTION__, "HTTP/2 rejects a malformed HPACK header block and propagates the decode error");
    }

    {
        http2_session session;
        http2_protocol protocol;
        hpack_dynamic_table encoder_table;
        hpack_stream hp;
        // The sender and receiver maintain independent HPACK dynamic tables.
        // Set-Cookie is encoded without indexing, while retaining Huffman coding.
        hp.set_dyntable(&encoder_table)
            .set_encode_flags(hpack_never_indexed | hpack_huffman)
            .encode_header(":method", "GET")
            .encode_header(":scheme", "https")
            .encode_header(":path", "/fields")
            .encode_header(":authority", "localhost")
            .encode_header("cookie", "a=1")
            .encode_header("set-cookie", "a=1; Path=/");
        const binary_t first_fragment = hp.get_binary();
        hp.get_binary().clear();
        hp.encode_header("cookie", "b=2").encode_header("set-cookie", "b=2; Path=/");
        const binary_t second_fragment = hp.get_binary();

        http2_frame_headers headers;
        headers.set_flags(h2_flag_end_stream).set_stream_id(1);
        headers.set_fragment(first_fragment);
        headers.set_hpack_dyntable(&encoder_table);
        binary_t headers_wire;
        headers.write(headers_wire);

        http2_frame_continuation continuation;
        continuation.set_flags(h2_flag_end_headers).set_stream_id(1);
        continuation.set_fragment(second_fragment);
        continuation.set_hpack_dyntable(&encoder_table);
        binary_t continuation_wire;
        continuation.write(continuation_wire);

        http_request* request = nullptr;
        binary_t response_frames;
        return_t headers_result = protocol.consume(&session, headers_wire.data(), headers_wire.size(), &request, response_frames);
        const bool pending = (errorcode_t::success == headers_result) && (nullptr == request);
        return_t continuation_result = protocol.consume(&session, continuation_wire.data(), continuation_wire.size(), &request, response_frames);
        bool valid = pending && (errorcode_t::success == continuation_result) && (nullptr != request);
        if (request) {
            const auto cookies = request->get_http_header().get_all("set-cookie");
            const auto cookie_fields = request->get_http_header().get_all("cookie");
            const std::string combined_cookie = request->get_http_header().get("cookie");
            valid = valid && (2 == cookies.size()) && ("a=1; Path=/" == cookies[0]) && ("b=2; Path=/" == cookies[1]) && (2 == cookie_fields.size()) &&
                    ("a=1" == cookie_fields[0]) && ("b=2" == cookie_fields[1]) && ("a=1; b=2" == combined_cookie);
            request->release();
        }
        _test_case.assert(valid, __FUNCTION__, "HTTP/2 HEADERS and CONTINUATION preserve repeated Set-Cookie occurrences across fragments");
    }

    {
        http_header source_header;
        source_header.set_version(2).append("set-cookie", "a=1; Path=/").append("set-cookie", "b=2; Path=/");
        hpack_dynamic_table encoder_table;
        hpack_dynamic_table decoder_table;
        http2_frame_push_promise encoder_frame;
        encoder_frame.set_hpack_dyntable(&encoder_table);
        binary_t encoded_fragment;
        const return_t encode_result = encoder_frame.write_compressed_header(&source_header, encoded_fragment);

        http2_frame_push_promise decoder_frame;
        decoder_frame.set_hpack_dyntable(&decoder_table);
        http_header decoded_header;
        decoded_header.set_version(2);
        const return_t decode_result =
            decoder_frame.read_compressed_header(encoded_fragment, [&](const std::string& name, const std::string& value) { decoded_header.append(name, value); });
        const auto cookies = decoded_header.get_all("set-cookie");
        const bool valid = (errorcode_t::success == encode_result) && (errorcode_t::success == decode_result) && (2 == cookies.size()) && ("a=1; Path=/" == cookies[0]) &&
                           ("b=2; Path=/" == cookies[1]);
        _test_case.assert(valid, __FUNCTION__, "HTTP/2 PUSH_PROMISE field-block encoding and decoding preserve repeated Set-Cookie occurrences");
    }

    {
        hpack_dynamic_table encoder_table;
        hpack_dynamic_table decoder_table;
        http_response response;
        response.set_version(2).set_stream_id(1).set_hpack_dyntable(&encoder_table).compose(200, "text/plain", binary_t());
        response.get_http_header().append("set-cookie", "a=1; Path=/").append("set-cookie", "b=2; Path=/");
        binary_t response_wire;
        response.get_response_h2(response_wire);

        http2_frame_headers decoded_frame;
        decoded_frame.set_hpack_dyntable(&decoder_table);
        size_t frame_pos = 0;
        size_t first_frame_size = 0;
        if (response_wire.size() >= 9) {
            first_frame_size = 9 + (static_cast<size_t>(response_wire[0]) << 16) + (static_cast<size_t>(response_wire[1]) << 8) + static_cast<size_t>(response_wire[2]);
        }
        const return_t frame_result = decoded_frame.read(response_wire.data(), first_frame_size, frame_pos);
        http_header decoded_header;
        decoded_header.set_version(2);
        const return_t decode_result = decoded_frame.read_compressed_header(
            decoded_frame.get_fragment(), [&](const std::string& name, const std::string& value) { decoded_header.append(name, value); });
        const auto cookies = decoded_header.get_all("set-cookie");
        const bool valid = (errorcode_t::success == frame_result) && (errorcode_t::success == decode_result) && (2 == cookies.size()) && ("a=1; Path=/" == cookies[0]) &&
                           ("b=2; Path=/" == cookies[1]);
        _test_case.assert(valid, __FUNCTION__, "HTTP/2 response serialization preserves separate Set-Cookie field occurrences");
    }

    {
        http_header header;
        header.set_version(2);
        header.append("cookie", "a=1");
        header.append("cookie", "b=2");
        const auto fields = header.get_all("cookie");
        const std::string cookie = header.get("cookie");
        const bool valid = (2 == fields.size()) && ("a=1" == fields[0]) && ("b=2" == fields[1]) && ("a=1; b=2" == cookie);
        _test_case.assert(valid, __FUNCTION__, "HTTP/2 Cookie occurrences remain inspectable and combine with semicolon-space for application access");
    }
    {
        http2_session session;
        http2_protocol protocol;
        hpack_dynamic_table client_request_encoder;
        hpack_stream request_encoder;
        request_encoder.set_dyntable(&client_request_encoder)
            .set_encode_flags(hpack_indexing | hpack_huffman)
            .encode_header(":method", "GET")
            .encode_header(":scheme", "https")
            .encode_header(":path", "/direction")
            .encode_header(":authority", "example.test")
            .encode_header("x-direction", "client-only");

        http2_frame_headers request_headers;
        request_headers.set_flags(h2_flag_end_headers | h2_flag_end_stream).set_stream_id(1);
        request_headers.set_fragment(request_encoder.get_binary());
        request_headers.set_hpack_dyntable(&client_request_encoder);
        binary_t request_wire;
        request_headers.write(request_wire);

        http_request* request = nullptr;
        binary_t control_frames;
        const return_t request_result = protocol.consume(&session, request_wire.data(), request_wire.size(), &request, control_frames);
        const bool request_ready = (errorcode_t::success == request_result) && (nullptr != request);
        const bool inbound_table_synced = (session.get_hpack_dyntable() == client_request_encoder);
        const bool outbound_table_independent = (0 == session.get_hpack_encoder_dyntable().get_entries());

        binary_t response_wire;
        bool response_decoded = false;
        if (request_ready) {
            http_response response(request);
            response.compose(200, "text/plain", binary_t());
            response.get_http_header().append("x-direction", "client-only");
            response.get_response_h2(response_wire);

            size_t first_frame_size = 0;
            if (response_wire.size() >= 9) {
                first_frame_size =
                    9 + (static_cast<size_t>(response_wire[0]) << 16) + (static_cast<size_t>(response_wire[1]) << 8) + static_cast<size_t>(response_wire[2]);
            }
            hpack_dynamic_table client_response_decoder;
            http2_frame_headers response_headers;
            response_headers.set_hpack_dyntable(&client_response_decoder);
            size_t frame_pos = 0;
            const return_t frame_result = response_headers.read(response_wire.data(), first_frame_size, frame_pos);
            http_header decoded_response;
            decoded_response.set_version(2);
            const return_t decode_result = response_headers.read_compressed_header(
                response_headers.get_fragment(), [&](const std::string& name, const std::string& value) { decoded_response.append(name, value); });
            response_decoded = (errorcode_t::success == frame_result) && (errorcode_t::success == decode_result) &&
                               ("client-only" == decoded_response.get("x-direction")) && (0 == session.get_hpack_encoder_dyntable().get_entries());
            request->release();
        }

        _test_case.assert(request_ready && inbound_table_synced && outbound_table_independent && response_decoded, __FUNCTION__,
                          "HTTP/2 request and response use independent directional HPACK dynamic tables");
    }
}
