/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_http1_message_semantics.cpp
 * @desc   HTTP/1.1 semantic request/response body decoding scenarios.
 *
 * Scenario order:
 *   1. Decode request chunk data after message framing.
 *   2. Decode response chunk data after message framing.
 *   3. Reject transfer-coding chains that this semantic layer cannot decode.
 *   4. Preserve the no-body rule for responses to HEAD.
 *
 * Every scenario owns fresh request/response objects and independent wire bytes.
 */
#include <hotplace/test/testcase/net/sample.hpp>

void testcase_http1_message_semantics() {
    _test_case.begin("HTTP/1.1 semantic body decoding");

    {
        const std::string wire =
            "POST /upload HTTP/1.1\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
            "4;name=value\r\nWiki\r\n"
            "5\r\npedia\r\n"
            "0\r\nX-Trailer: done\r\n\r\n";
        http_request request;
        const return_t ret = request.open(wire);
        const bool valid = (errorcode_t::success == ret) && ("Wikipedia" == request.get_content());
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "request parser exposes decoded chunk data without chunk syntax or trailer bytes");
    }

    {
        const std::string wire =
            "HTTP/1.1 200 OK\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Content-Type: text/plain\r\n"
            "\r\n"
            "4\r\nWiki\r\n"
            "5\r\npedia\r\n"
            "0\r\n\r\n";
        http_response response;
        const return_t ret = response.open(wire);
        const bool valid = (errorcode_t::success == ret) && (200 == response.status_code()) && ("Wikipedia" == std::string(response.content(), response.content_size()));
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "response parser exposes decoded chunk data as the semantic response body");
    }

    {
        const std::string wire =
            "POST /upload HTTP/1.1\r\n"
            "Content-Length: 1\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
            "4\r\nWiki\r\n"
            "5\r\npedia\r\n"
            "0\r\n\r\n";
        http_request request;
        const return_t ret = request.open(wire);
        const bool valid = (errorcode_t::success == ret) && ("Wikipedia" == request.get_content());
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "request semantic body follows chunked framing instead of a conflicting Content-Length");
    }

    {
        const std::string wire =
            "HTTP/1.1 200 OK\r\n"
            "Content-Length: 1\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
            "4\r\nWiki\r\n"
            "5\r\npedia\r\n"
            "0\r\n\r\n";
        http_response response;
        const return_t ret = response.open(wire);
        const bool valid = (errorcode_t::success == ret) && ("Wikipedia" == std::string(response.content(), response.content_size()));
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "response semantic body follows chunked framing instead of a conflicting Content-Length");
    }

    {
        const std::string wire =
            "POST /upload HTTP/1.1\r\n"
            "Transfer-Encoding: gzip, chunked\r\n"
            "\r\n"
            "0\r\n\r\n";
        http_request request;
        const return_t ret = request.open(wire);
        const bool valid = (errorcode_t::not_supported == ret) && request.get_content().empty();
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "unsupported preceding transfer coding is not exposed as decoded application content");
    }

    {
        const std::string wire =
            "POST /upload HTTP/1.1\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
            "4\r\nWikiXX0\r\n\r\n";
        http_request request;
        const return_t ret = request.open(wire);
        const bool valid = (errorcode_t::bad_data == ret) && request.get_content().empty();
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "malformed chunk delimiter rejects the semantic body without partial content");
    }

    {
        const std::string wire =
            "HTTP/1.1 200 OK\r\n"
            "Transfer-Encoding: gzip, chunked\r\n"
            "\r\n"
            "0\r\n\r\n";
        http_response response;
        const return_t ret = response.open(wire);
        const bool valid = (errorcode_t::not_supported == ret) && (0 == response.content_size());
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "response parser rejects a preceding transfer coding that is not decoded");
    }

    {
        const std::string wire =
            "POST /upload HTTP/1.1\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
            "4\r\nWi";
        http_request request;
        const return_t ret = request.open(wire);
        const bool valid = (errorcode_t::more_data == ret) && request.get_content().empty();
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "incomplete chunked body does not expose partially decoded content");
    }

    {
        const std::string wire =
            "HTTP/1.1 204 No Content\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
            "4\r\nWiki\r\n"
            "0\r\n\r\n";
        http_response response;
        const return_t ret = response.open(wire);
        const bool valid = (errorcode_t::success == ret) && (0 == response.content_size());
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "204 response remains bodyless when Transfer-Encoding metadata is present");
    }

    {
        const std::string wire =
            "HTTP/1.1 304 Not Modified\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
            "4\r\nWiki\r\n"
            "0\r\n\r\n";
        http_response response;
        const return_t ret = response.open(wire);
        const bool valid = (errorcode_t::success == ret) && (0 == response.content_size());
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "304 response remains bodyless when Transfer-Encoding metadata is present");
    }

    {
        const std::string wire =
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
            "4\r\nWiki\r\n"
            "0\r\n\r\n";
        http_response response;
        const return_t ret = response.open(wire);
        const bool valid = (errorcode_t::success == ret) && (0 == response.content_size());
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "informational response remains bodyless while protocol handoff stays outside this parser");
    }

    {
        http_request request;
        const return_t request_ret = request.open("CONNECT example.com:443 HTTP/1.1\r\n\r\n");
        const std::string wire =
            "HTTP/1.1 200 Connection Established\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
            "4\r\nWiki\r\n"
            "0\r\n\r\n";
        http_response response(&request);
        const return_t response_ret = response.open(wire);
        const bool valid = (errorcode_t::success == request_ret) && (errorcode_t::success == response_ret) && (0 == response.content_size());
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "successful CONNECT response exposes no HTTP message body");
    }

    {
        http_request request;
        const return_t request_ret = request.open("HEAD /resource HTTP/1.1\r\n\r\n");
        const std::string wire =
            "HTTP/1.1 200 OK\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
            "4\r\nWiki\r\n"
            "0\r\n\r\n";
        http_response response(&request);
        const return_t response_ret = response.open(wire);
        const bool valid = (errorcode_t::success == request_ret) && (errorcode_t::success == response_ret) && (0 == response.content_size());
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                        "response to HEAD remains bodyless even when response metadata carries Transfer-Encoding");
    }
}
