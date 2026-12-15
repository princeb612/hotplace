/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http_framing.cpp
 * @author GPT
 * @desc   HTTP/1.1 message-framing regression tests.
 */

#include <hotplace/test/testcase/net/sample.hpp>

namespace {

class gpt_http_control_output_clear_failure_stream : public basic_stream {
   public:
    using basic_stream::operator=;
    return_t clear() override { return errorcode_t::out_of_memory; }
};

class gpt_http_control_output_write_failure_stream : public basic_stream {
   public:
    using basic_stream::operator=;
    return_t write(const void*, size_t) override { return errorcode_t::out_of_memory; }
};

bool gpt_http_stream_control_output(network_stream& stream, const char* expected, bool expected_close = false) {
    basic_stream output;
    bool close_after_write = false;
    return_t ret = stream.take_protocol_output(&output, &close_after_write);
    std::string actual;
    if (output.size()) {
        actual.assign(reinterpret_cast<const char*>(output.data()), output.size());
    }
    return (errorcode_t::success == ret) && (std::string(expected) == actual) && (expected_close == close_after_write);
}

void test_gpt_http_framing_stream(const char* name, const std::string& request, protocol_state_t expected_state, size_t expected_size,
                                  http_message_type_t message_type = http_message_type_t::request, const std::string& request_method = std::string()) {
    _test_case.begin(name);

    http_protocol protocol(message_type, request_method);
    basic_stream stream;
    stream << request;

    size_t request_size = 0;
    protocol_state_t state = protocol_state_t::invalid;
    return_t ret = protocol.read_stream(&stream, &request_size, &state);

    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "read_stream");
    _test_case.assert(expected_state == state, __FUNCTION__, "protocol state");
    _test_case.assert(expected_size == request_size, __FUNCTION__, "request size");
}

}  // namespace

void testcase_gpt_http_framing() {
    {
        const std::string request = "POST / HTTP/1.1\r\ncontent-length: 4\r\n\r\nDATA";
        test_gpt_http_framing_stream("HTTP/1.1 Content-Length field name is case-insensitive", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWi";
        test_gpt_http_framing_stream("HTTP/1.1 incomplete chunked body is not complete", request, protocol_state_t::data, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 empty chunked body completes at the terminal chunk", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWikiXX0\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 chunk data requires its CRLF terminator", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 overflowing chunk size is rejected", request, protocol_state_t::forged, 0);
    }

    {
        std::string request = "POST / HTTP/1.1\r\nX-Header: invalid";
        request.push_back('\x01');
        request += "value\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 header field value rejects control octets", request, protocol_state_t::forged, 0);
    }

    {
        std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Trailer: invalid";
        request.push_back('\x7f');
        request += "value\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 trailer field value rejects control octets", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 complete chunked body consumes the full message", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWi";
        test_gpt_http_framing_stream("HTTP/1.1 Transfer-Encoding framing is not truncated by Content-Length", request, protocol_state_t::data, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip, Chunked\r\n\r\n4;name=value\r\nWiki\r\n0\r\nX-Trailer: value\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 chunk extensions and trailers are included in framing", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Trailer: value\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 incomplete chunk trailers are not complete", request, protocol_state_t::data, 0);
    }

    {
        const std::string request = "GET / HTTP/1.1\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 request without framing headers completes at header boundary", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nDA";
        test_gpt_http_framing_stream("HTTP/1.1 incomplete Content-Length body is not complete", request, protocol_state_t::data, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nDATA";
        test_gpt_http_framing_stream("HTTP/1.1 conflicting Content-Length fields are rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked, gzip\r\n\r\n0\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 chunked transfer coding must be final", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\nContent-Length: 4\r\n\r\nDATA";
        test_gpt_http_framing_stream("HTTP/1.1 unsupported final transfer coding is rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nContent-Length : 4\r\n\r\nDATA";
        test_gpt_http_framing_stream("HTTP/1.1 whitespace before field colon is rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 chunked transfer coding cannot be applied twice", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked;level=1\r\n\r\n0\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 chunked transfer coding parameters are rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4;=invalid\r\nWiki\r\n0\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 malformed chunk extension is rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nBad Field: value\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 malformed trailer field name is rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n 4\r\nWiki\r\n0\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 leading whitespace in chunk size is rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string first = "POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nDATA";
        const std::string second = "GET /next HTTP/1.1\r\n\r\n";
        const std::string request = first + second;
        test_gpt_http_framing_stream("HTTP/1.1 pipelined input reports only the first message size", request, protocol_state_t::complete, first.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4 ; note = \"quoted value\";flag\r\nWiki\r\n0\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 valid quoted chunk extension is accepted", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4;note=\"unterminated\r\nWiki\r\n0\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 unterminated quoted chunk extension is rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip;level=1, chunked\r\n\r\n0\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 transfer coding token parameters are accepted", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip;note=\"a,b\", chunked\r\n\r\n0\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 quoted comma in transfer coding parameter is preserved", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip;level, chunked\r\n\r\n0\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 transfer coding parameter requires a value", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip;=1, chunked\r\n\r\n0\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 transfer coding parameter requires a name", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip,,chunked\r\n\r\n0\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 empty transfer coding list member is rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip;note=\"unterminated, chunked\r\n\r\n0\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 unterminated transfer coding parameter quote is rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 repeated Transfer-Encoding fields preserve coding order", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n\r\n0\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 repeated Transfer-Encoding fields reject non-final chunked", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\nDATA";
        test_gpt_http_framing_stream("HTTP/1.1 identical repeated Content-Length fields are accepted", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nContent-Length: 4, 4\r\n\r\nDATA";
        test_gpt_http_framing_stream("HTTP/1.1 identical comma-list Content-Length values are accepted", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nContent-Length: 4, 5\r\n\r\nDATA";
        test_gpt_http_framing_stream("HTTP/1.1 conflicting comma-list Content-Length values are rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string first = "POST / HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n0\r\n\r\n";
        const std::string second = "GET /next HTTP/1.1\r\n\r\n";
        const std::string request = first + second;
        test_gpt_http_framing_stream("HTTP/1.1 request TE+CL uses Transfer-Encoding and marks the connection for closure", request, protocol_state_t::complete_close,
                                     first.size());
    }

    {
        const std::string response = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n0\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 response TE+CL does not request server-side connection closure", response, protocol_state_t::complete, response.size(),
                                     http_message_type_t::response);
    }

    {
        const std::string response = "HTTP/1.1 204 No Content\r\nContent-Length: 4\r\n\r\nDATA";
        const size_t header_size = response.find("\r\n\r\n") + 4;
        test_gpt_http_framing_stream("HTTP/1.1 204 response ends at the header regardless of Content-Length", response, protocol_state_t::complete, header_size,
                                     http_message_type_t::response);
    }

    {
        const std::string response = "HTTP/1.1 304 Not Modified\r\nContent-Length: 12\r\n\r\n";
        const size_t header_size = response.size();
        test_gpt_http_framing_stream("HTTP/1.1 304 response ends at the header despite representation length metadata", response, protocol_state_t::complete, header_size,
                                     http_message_type_t::response);
    }

    {
        const std::string response = "HTTP/1.1 100 Continue\r\nTransfer-Encoding: chunked\r\n\r\n";
        const size_t header_size = response.size();
        test_gpt_http_framing_stream("HTTP/1.1 informational response ends at the header without a chunk body", response, protocol_state_t::complete, header_size,
                                     http_message_type_t::response);
    }

    {
        const std::string response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 ordinary response still waits for its declared body", response, protocol_state_t::data, 0, http_message_type_t::response);
    }

    {
        const std::string response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 response to HEAD ends at the header while retaining representation length metadata", response, protocol_state_t::complete,
                                     response.size(), http_message_type_t::response, "HEAD");
    }

    {
        const std::string response = "HTTP/1.1 200 Connection Established\r\n\r\nTUNNEL";
        const size_t header_size = response.find("\r\n\r\n") + 4;
        test_gpt_http_framing_stream("HTTP/1.1 successful CONNECT response ends at the header before tunnel bytes", response, protocol_state_t::complete, header_size,
                                     http_message_type_t::response, "CONNECT");
    }

    {
        const std::string response = "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 4\r\n\r\nAUTH";
        test_gpt_http_framing_stream("HTTP/1.1 unsuccessful CONNECT response retains ordinary response framing", response, protocol_state_t::complete, response.size(),
                                     http_message_type_t::response, "CONNECT");
    }

    {
        const std::string request = "POST /expect HTTP/1.1\r\nExpect: 100-continue\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 Expect without a framed request body completes at the header", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST /expect HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 0\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 Expect 100-continue with Content-Length zero completes without an interim response", request, protocol_state_t::complete,
                                     request.size());
    }

    {
        const std::string request = "POST /expect HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 8\r\n\r\ncontinue";
        test_gpt_http_framing_stream("HTTP/1.1 Expect 100-continue does not request an interim response when the full body is present", request,
                                     protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST /expect HTTP/1.1\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n0\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 Expect 100-continue with a complete chunked body does not request an interim response", request,
                                     protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST /expect HTTP/1.1\r\nExpect: 100-Continue\r\nContent-Length: 8\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 Expect 100-continue exposes a header-complete state before a fixed-length body", request, protocol_state_t::header, 0);
    }

    {
        const std::string request = "POST /expect HTTP/1.1\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 Expect 100-continue exposes a header-complete state before a chunked body", request, protocol_state_t::header, 0);
    }

    {
        const std::string request = "POST /expect HTTP/1.1\r\nExpect: extension-token\r\nContent-Length: 8\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.1 unsupported expectation is rejected before body reception", request, protocol_state_t::expectation_failed, 0);
    }

    {
        const std::string request = "POST /expect HTTP/1.0\r\nExpect: 100-continue\r\nContent-Length: 8\r\n\r\n";
        test_gpt_http_framing_stream("HTTP/1.0 request does not receive the HTTP/1.1 100-continue treatment", request, protocol_state_t::expectation_failed, 0);
    }

    {
        const std::string header =
            "POST /buffered HTTP/1.1\r\n"
            "Expect: 100-continue\r\n"
            "Content-Length: 8\r\n"
            "\r\n";
        const std::string body = "continue";
        const std::string request = header + body;

        _test_case.begin("HTTP/1.1 network stream suppresses 100 Continue when body bytes are already queued");

        http_protocol protocol;
        network_protocol_group group;
        group.add(&protocol);

        network_stream raw_stream;
        network_stream interpreted_stream;
        raw_stream.produce(reinterpret_cast<byte_t*>(const_cast<char*>(header.data())), header.size());
        raw_stream.produce(reinterpret_cast<byte_t*>(const_cast<char*>(body.data())), body.size());
        return_t ret = raw_stream.write(&group, &interpreted_stream);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "queued header and body framing pass");
        _test_case.assert(gpt_http_stream_control_output(raw_stream, ""), __FUNCTION__, "no interim response is requested after the full body is already queued");

        network_stream_data* data = nullptr;
        interpreted_stream.consume(&data);
        _test_case.assert(nullptr != data, __FUNCTION__, "complete request is available");
        if (data) {
            _test_case.assert(request.size() == data->size(), __FUNCTION__, "complete request boundary includes the body");
            _test_case.assert(request == std::string(reinterpret_cast<const char*>(data->content()), data->size()), __FUNCTION__, "queued request bytes are preserved");
            data->release();
        }
    }

    {
        const std::string header = "POST /expect HTTP/1.1\r\nHost: 127.0.0.1\r\nExpect: 100-continue\r\nContent-Length: 8\r\n\r\n";
        const std::string body_prefix = "con";
        const std::string body_suffix = "tinue";
        const std::string request = header + body_prefix + body_suffix;

        _test_case.begin("HTTP/1.1 network stream sends one 100 Continue across multiple body reads");

        http_protocol protocol;
        network_protocol_group group;
        group.add(&protocol);

        network_stream raw_stream;
        network_stream interpreted_stream;
        raw_stream.produce(reinterpret_cast<byte_t*>(const_cast<char*>(header.data())), header.size());
        return_t ret = raw_stream.write(&group, &interpreted_stream);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "header framing pass");
        _test_case.assert(gpt_http_stream_control_output(raw_stream, "HTTP/1.1 100 Continue\r\n\r\n"), __FUNCTION__, "one HTTP control response is emitted");
        _test_case.assert(false == interpreted_stream.ready(), __FUNCTION__, "incomplete request is not dispatched");

        raw_stream.produce(reinterpret_cast<byte_t*>(const_cast<char*>(body_prefix.data())), body_prefix.size());
        ret = raw_stream.write(&group, &interpreted_stream);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "first body fragment framing pass");
        _test_case.assert(gpt_http_stream_control_output(raw_stream, ""), __FUNCTION__, "partial body does not emit a duplicate interim response");
        _test_case.assert(false == interpreted_stream.ready(), __FUNCTION__, "partial body remains undispatched");

        raw_stream.produce(reinterpret_cast<byte_t*>(const_cast<char*>(body_suffix.data())), body_suffix.size());
        ret = raw_stream.write(&group, &interpreted_stream);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "final body fragment framing pass");
        _test_case.assert(gpt_http_stream_control_output(raw_stream, ""), __FUNCTION__, "completed body does not emit another interim response");

        network_stream_data* data = nullptr;
        interpreted_stream.consume(&data);
        _test_case.assert(nullptr != data, __FUNCTION__, "complete request becomes available after the body arrives");
        if (data) {
            _test_case.assert(request.size() == data->size(), __FUNCTION__, "complete request boundary includes all body fragments");
            _test_case.assert(request == std::string(reinterpret_cast<const char*>(data->content()), data->size()), __FUNCTION__,
                              "request bytes remain unchanged across the interim boundary");
            data->release();
        }
    }

    {
        const std::string first_header =
            "POST /first HTTP/1.1\r\n"
            "Expect: 100-continue\r\n"
            "Content-Length: 8\r\n"
            "\r\n";
        const std::string first_body = "continue";
        const std::string second_header =
            "POST /second HTTP/1.1\r\n"
            "Expect: 100-continue\r\n"
            "Content-Length: 8\r\n"
            "\r\n";
        const std::string second_body = "continue";
        const std::string first_request = first_header + first_body;
        const std::string second_request = second_header + second_body;

        _test_case.begin("HTTP/1.1 network stream resets the continue gate for a pipelined request");

        http_protocol protocol;
        network_protocol_group group;
        group.add(&protocol);

        network_stream raw_stream;
        network_stream interpreted_stream;
        raw_stream.produce(reinterpret_cast<byte_t*>(const_cast<char*>(first_header.data())), first_header.size());
        return_t ret = raw_stream.write(&group, &interpreted_stream);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "first request header framing pass");
        _test_case.assert(gpt_http_stream_control_output(raw_stream, "HTTP/1.1 100 Continue\r\n\r\n"), __FUNCTION__, "first request emits its own 100 Continue response");

        const std::string next_input = first_body + second_header;
        raw_stream.produce(reinterpret_cast<byte_t*>(const_cast<char*>(next_input.data())), next_input.size());
        ret = raw_stream.write(&group, &interpreted_stream);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "first body and second header framing pass");
        _test_case.assert(gpt_http_stream_control_output(raw_stream, "HTTP/1.1 100 Continue\r\n\r\n"), __FUNCTION__,
                          "second pipelined request emits its own 100 Continue response");

        network_stream_data* data = nullptr;
        interpreted_stream.consume(&data);
        _test_case.assert(nullptr != data, __FUNCTION__, "first complete request is available before second body");
        if (data) {
            _test_case.assert(first_request.size() == data->size(), __FUNCTION__, "first request boundary is complete");
            _test_case.assert(first_request == std::string(reinterpret_cast<const char*>(data->content()), data->size()), __FUNCTION__,
                              "first request bytes are preserved");
            data->release();
        }

        raw_stream.produce(reinterpret_cast<byte_t*>(const_cast<char*>(second_body.data())), second_body.size());
        ret = raw_stream.write(&group, &interpreted_stream);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "second body framing pass");
        _test_case.assert(gpt_http_stream_control_output(raw_stream, ""), __FUNCTION__, "second request does not emit a duplicate interim response");

        data = nullptr;
        interpreted_stream.consume(&data);
        _test_case.assert(nullptr != data, __FUNCTION__, "second complete request is available after its body");
        if (data) {
            _test_case.assert(second_request.size() == data->size(), __FUNCTION__, "second request boundary is complete");
            _test_case.assert(second_request == std::string(reinterpret_cast<const char*>(data->content()), data->size()), __FUNCTION__,
                              "second request bytes are preserved");
            data->release();
        }
    }

    {
        _test_case.begin("HTTP protocol control output propagates buffer failures without losing pending output");

        const std::string continue_request =
            "POST /expect HTTP/1.1\r\n"
            "Expect: 100-continue\r\n"
            "Content-Length: 8\r\n"
            "\r\n";

        http_protocol continue_protocol;
        network_protocol_group continue_group;
        continue_group.add(&continue_protocol);
        network_stream continue_raw;
        network_stream continue_request_stream;
        continue_raw.produce(reinterpret_cast<byte_t*>(const_cast<char*>(continue_request.data())), continue_request.size());
        return_t ret = continue_raw.write(&continue_group, &continue_request_stream);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "prepare pending 100 Continue output");

        gpt_http_control_output_clear_failure_stream clear_failure;
        bool close_after_write = false;
        ret = continue_raw.take_protocol_output(&clear_failure, &close_after_write);
        _test_case.assert(errorcode_t::out_of_memory == ret, __FUNCTION__, "propagate failure while clearing the output buffer");

        basic_stream continue_output;
        ret = continue_raw.take_protocol_output(&continue_output, &close_after_write);
        const std::string expected_continue = "HTTP/1.1 100 Continue\r\n\r\n";
        std::string actual_continue;
        if (continue_output.size()) {
            actual_continue.assign(reinterpret_cast<const char*>(continue_output.data()), continue_output.size());
        }
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "retry control output after buffer-clear failure");
        _test_case.assert(expected_continue == actual_continue, __FUNCTION__, "pending 100 Continue output is retained after clear failure");
        _test_case.assert(false == close_after_write, __FUNCTION__, "100 Continue does not request connection closure");

        const std::string rejected_request =
            "POST /expect HTTP/1.1\r\n"
            "Expect: extension-token\r\n"
            "Content-Length: 8\r\n"
            "\r\n";

        http_protocol rejected_protocol;
        network_protocol_group rejected_group;
        rejected_group.add(&rejected_protocol);
        network_stream rejected_raw;
        network_stream rejected_request_stream;
        rejected_raw.produce(reinterpret_cast<byte_t*>(const_cast<char*>(rejected_request.data())), rejected_request.size());
        ret = rejected_raw.write(&rejected_group, &rejected_request_stream);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "prepare pending 417 rejection output");

        gpt_http_control_output_write_failure_stream write_failure;
        close_after_write = false;
        ret = rejected_raw.take_protocol_output(&write_failure, &close_after_write);
        _test_case.assert(errorcode_t::out_of_memory == ret, __FUNCTION__, "propagate failure while writing protocol control bytes");

        basic_stream rejected_output;
        ret = rejected_raw.take_protocol_output(&rejected_output, &close_after_write);
        const std::string expected_rejection =
            "HTTP/1.1 417 Expectation Failed\r\n"
            "Connection: close\r\n"
            "Content-Length: 0\r\n"
            "\r\n";
        std::string actual_rejection;
        if (rejected_output.size()) {
            actual_rejection.assign(reinterpret_cast<const char*>(rejected_output.data()), rejected_output.size());
        }
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "retry control output after buffer-write failure");
        _test_case.assert(expected_rejection == actual_rejection, __FUNCTION__, "pending 417 output is retained after write failure");
        _test_case.assert(true == close_after_write, __FUNCTION__, "pending close action is retained after write failure");
    }

    {
        const std::string first =
            "POST / HTTP/1.1\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
            "4\r\n"
            "Wiki\r\n"
            "0\r\n"
            "\r\n";
        const std::string second = "GET /next HTTP/1.1\r\nHost: example.test\r\n\r\n";
        const std::string request = first + second;

        _test_case.begin("HTTP/1.1 chunked request preserves the pipelined next request");

        http_protocol protocol;
        network_protocol_group group;
        group.add(&protocol);

        network_stream raw_stream;
        network_stream interpreted_stream;
        raw_stream.produce(reinterpret_cast<byte_t*>(const_cast<char*>(request.c_str())), request.size());
        return_t ret = raw_stream.write(&group, &interpreted_stream);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "network stream write");

        network_stream_data* data = nullptr;
        interpreted_stream.consume(&data);
        _test_case.assert(nullptr != data, __FUNCTION__, "first completed request is available");
        if (data) {
            _test_case.assert(first.size() == data->size(), __FUNCTION__, "first message size ends after the chunk trailers");
            _test_case.assert(first == std::string(reinterpret_cast<const char*>(data->content()), data->size()), __FUNCTION__,
                              "first message retains its complete wire representation");
            network_stream_data* next = data->next();
            _test_case.assert(nullptr != next, __FUNCTION__, "pipelined second request is preserved");
            if (next) {
                _test_case.assert(second.size() == next->size(), __FUNCTION__, "second message has its own exact boundary");
                _test_case.assert(second == std::string(reinterpret_cast<const char*>(next->content()), next->size()), __FUNCTION__,
                                  "second request bytes are unchanged");
                _test_case.assert(nullptr == next->next(), __FUNCTION__, "no extra request is fabricated");
            }
            data->release();
        }
    }

    {
        const std::string first = "POST / HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n0\r\n\r\n";
        const std::string second = "GET /next HTTP/1.1\r\n\r\n";
        const std::string request = first + second;

        _test_case.begin("HTTP/1.1 TE+CL closes after dispatch and drops pipelined input");

        http_protocol protocol;
        network_protocol_group group;
        group.add(&protocol);

        network_stream raw_stream;
        network_stream interpreted_stream;
        raw_stream.produce(reinterpret_cast<byte_t*>(const_cast<char*>(request.c_str())), request.size());
        return_t ret = raw_stream.write(&group, &interpreted_stream);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "network stream write");
        _test_case.assert(true == raw_stream.close_after_write(), __FUNCTION__, "connection close marker");
        _test_case.assert(false == raw_stream.ready(), __FUNCTION__, "pipelined bytes discarded");

        network_stream_data* data = nullptr;
        interpreted_stream.consume(&data);
        _test_case.assert(nullptr != data, __FUNCTION__, "completed request available");
        if (data) {
            _test_case.assert(first.size() == data->size(), __FUNCTION__, "only first request dispatched");
            _test_case.assert(nullptr == data->next(), __FUNCTION__, "no pipelined request dispatched");
            data->release();
        }
    }
}
