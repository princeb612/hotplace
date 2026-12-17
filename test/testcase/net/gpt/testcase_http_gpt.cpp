/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_http_gpt.cpp
 * @author GPT
 * @desc   RFC 9112 HTTP/1.1 message-framing regression tests.
 */

#include <hotplace/test/testcase/net/sample.hpp>

namespace {

void test_http_gpt_stream(const char* name, const std::string& request, protocol_state_t expected_state, size_t expected_size) {
    _test_case.begin(name);

    http_protocol protocol;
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

void testcase_http1_message_framing() {
    {
        const std::string request = "POST / HTTP/1.1\r\ncontent-length: 4\r\n\r\nDATA";
        test_http_gpt_stream("RFC 9110 §5.1 Content-Length field name is case-insensitive", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWi";
        test_http_gpt_stream("RFC 9112 §7.1 incomplete chunked body is not complete", request, protocol_state_t::data, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §7.1 complete chunked body consumes the full message", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWi";
        test_http_gpt_stream("RFC 9112 §6.3 Transfer-Encoding framing takes precedence over Content-Length", request, protocol_state_t::data, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip, Chunked\r\n\r\n4;name=value\r\nWiki\r\n0\r\nX-Trailer: value\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §7.1.1/§7.1.2 chunk extensions and trailers are included in framing", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Trailer: value\r\n";
        test_http_gpt_stream("RFC 9112 §7.1.2 incomplete chunk trailers are not complete", request, protocol_state_t::data, 0);
    }

    {
        const std::string request = "GET / HTTP/1.1\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §6.3 request without framing headers completes at header boundary", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nDA";
        test_http_gpt_stream("RFC 9112 §6.3 incomplete Content-Length body is not complete", request, protocol_state_t::data, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nDATA";
        test_http_gpt_stream("RFC 9112 §6.2 conflicting Content-Length fields are rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked, gzip\r\n\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §6.1 chunked transfer coding must be final", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\nContent-Length: 4\r\n\r\nDATA";
        test_http_gpt_stream("RFC 9112 §6.1 unsupported final transfer coding is rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nContent-Length : 4\r\n\r\nDATA";
        test_http_gpt_stream("RFC 9112 §2.2 whitespace before field colon is rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §6.1 chunked transfer coding cannot be applied twice", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked;level=1\r\n\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §7.1 chunked transfer coding parameters are rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4;=invalid\r\nWiki\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §7.1.1 malformed chunk extension is rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nBad Field: value\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §7.1.2 malformed trailer field name is rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n 4\r\nWiki\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §7.1 leading whitespace in chunk size is rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string first = "POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nDATA";
        const std::string second = "GET /next HTTP/1.1\r\n\r\n";
        const std::string request = first + second;
        test_http_gpt_stream("HTTP/1.1 pipelining reports only the first message boundary", request, protocol_state_t::complete, first.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4 ; note = \"quoted value\";flag\r\nWiki\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §7.1.1 valid quoted chunk extension is accepted", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4;note=\"unterminated\r\nWiki\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §7.1.1 unterminated quoted chunk extension is rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip;level=1, chunked\r\n\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §6.1 transfer coding token parameters are accepted", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip;note=\"a,b\", chunked\r\n\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §6.1 quoted comma in transfer coding parameter is preserved", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip;level, chunked\r\n\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §6.1 transfer coding parameter requires a value", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip;=1, chunked\r\n\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §6.1 transfer coding parameter requires a name", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip,,chunked\r\n\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §6.1 empty transfer coding list member is rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip;note=\"unterminated, chunked\r\n\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §6.1 unterminated transfer coding parameter quote is rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §6.1 repeated Transfer-Encoding fields preserve coding order", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §6.1 repeated Transfer-Encoding fields reject non-final chunked", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\nDATA";
        test_http_gpt_stream("RFC 9112 §6.2 identical repeated Content-Length fields are accepted", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nContent-Length: 4, 4\r\n\r\nDATA";
        test_http_gpt_stream("RFC 9112 §6.2 identical comma-list Content-Length values are accepted", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nContent-Length: 4, 5\r\n\r\nDATA";
        test_http_gpt_stream("RFC 9112 §6.2 conflicting comma-list Content-Length values are rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string first = "POST / HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n0\r\n\r\n";
        const std::string second = "GET /next HTTP/1.1\r\n\r\n";
        const std::string request = first + second;
        test_http_gpt_stream("RFC 9112 §6.3 chunked framing overrides Content-Length at a pipelined boundary", request, protocol_state_t::complete, first.size());
    }
}
