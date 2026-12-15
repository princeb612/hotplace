/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http_response.cpp
 * @author GPT
 * @desc   HTTP/1.1 response semantic body-decoding regression tests.
 */

#include <hotplace/test/testcase/net/sample.hpp>

namespace {

void test_gpt_http_response_body(const char* name, const std::string& serialized, return_t expected_result, const std::string& expected_body) {
    _test_case.begin(name);

    http_response response;
    return_t ret = response.open(serialized);
    _test_case.assert(expected_result == ret, __FUNCTION__, "response open result");
    if (errorcode_t::success == ret) {
        const std::string actual(response.content(), response.content_size());
        _test_case.assert(expected_body == actual, __FUNCTION__, "decoded response body");
    }
}

}  // namespace

void testcase_gpt_http_response() {
    {
        const std::string response =
            "HTTP/1.1 200 OK\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Content-Type: text/plain\r\n"
            "\r\n"
            "4\r\n"
            "Wiki\r\n"
            "5\r\n"
            "pedia\r\n"
            "0\r\n"
            "X-Trailer: done\r\n"
            "\r\n";
        test_gpt_http_response_body("HTTP/1.1 response chunked body is de-framed before exposure", response, errorcode_t::success, "Wikipedia");
    }

    {
        const std::string response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        test_gpt_http_response_body("HTTP/1.1 empty chunked response body remains empty", response, errorcode_t::success, "");
    }

    {
        const std::string response =
            "HTTP/1.1 200 OK\r\n"
            "Transfer-Encoding: gzip, chunked\r\n"
            "\r\n"
            "0\r\n"
            "\r\n";
        test_gpt_http_response_body("HTTP/1.1 unsupported response transfer coding is rejected", response, errorcode_t::not_supported, "");
    }

    {
        const std::string response =
            "HTTP/1.1 200 OK\r\n"
            "Transfer-Encoding: gzip\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
            "0\r\n"
            "\r\n";
        _test_case.begin("HTTP/1.1 repeated Transfer-Encoding response fields are combined in order");
        http_response parsed;
        return_t ret = parsed.open(response);
        const auto transfer_codings = parsed.get_http_header().get_all("Transfer-Encoding");
        _test_case.assert(errorcode_t::not_supported == ret, __FUNCTION__, "response.unsupported_combined_transfer_coding");
        _test_case.assert(2 == transfer_codings.size(), __FUNCTION__, "response.transfer_encoding_lines_preserved");
        _test_case.assert("gzip, chunked" == parsed.get_http_header().get_list_value("Transfer-Encoding"), __FUNCTION__,
                          "response.transfer_encoding_combined_in_wire_order");
    }

    {
        const std::string response =
            "HTTP/1.1 200 OK\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
            "4\r\n"
            "WikiXX0\r\n"
            "\r\n";
        test_gpt_http_response_body("HTTP/1.1 malformed response chunk terminator is rejected", response, errorcode_t::bad_data, "");
    }

    {
        const std::string response =
            "HTTP/1.1 200 OK\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
            "4\r\n"
            "Wi";
        test_gpt_http_response_body("HTTP/1.1 incomplete response chunk body remains incomplete", response, errorcode_t::more_data, "");
    }

    {
        const std::string response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nHello";
        _test_case.begin("HTTP/1.1 response to HEAD exposes no content and preserves representation metadata");
        http_response parsed("HEAD");
        return_t ret = parsed.open(response);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "HEAD response open");
        _test_case.assert(0 == parsed.content_size(), __FUNCTION__, "HEAD response has no content");
        _test_case.assert("5" == parsed.get_http_header().get("Content-Length"), __FUNCTION__, "HEAD Content-Length metadata retained");
    }

    {
        const std::string response = "HTTP/1.1 100 Continue\r\nTransfer-Encoding: gzip\r\n\r\n";
        test_gpt_http_response_body("HTTP/1.1 informational response does not decode a message body", response, errorcode_t::success, "");
    }

    {
        const std::string response = "HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\nHello";
        test_gpt_http_response_body("HTTP/1.1 204 response does not expose a message body", response, errorcode_t::success, "");
    }

    {
        const std::string response = "HTTP/1.1 304 Not Modified\r\nContent-Length: 12\r\n\r\nrepresentation";
        test_gpt_http_response_body("HTTP/1.1 304 response does not expose representation bytes", response, errorcode_t::success, "");
    }

    {
        const std::string response = "HTTP/1.1 200 Connection Established\r\n\r\nTUNNEL";
        _test_case.begin("HTTP/1.1 successful CONNECT response exposes no HTTP message body");
        http_response parsed("CONNECT");
        return_t ret = parsed.open(response);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "CONNECT response open");
        _test_case.assert(0 == parsed.content_size(), __FUNCTION__, "CONNECT tunnel bytes are not exposed as an HTTP response body");
    }

    {
        const std::string response = "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 4\r\n\r\nAUTH";
        _test_case.begin("HTTP/1.1 unsuccessful CONNECT response retains its HTTP message body");
        http_response parsed("CONNECT");
        return_t ret = parsed.open(response);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "unsuccessful CONNECT response open");
        _test_case.assert(std::string("AUTH") == std::string(parsed.content(), parsed.content_size()), __FUNCTION__, "non-2xx CONNECT response body remains visible");
    }

    {
        _test_case.begin("HTTP/1.1 malformed Content-Encoding list preserves the original response body");
        const std::string body = "opaque-encoded-body";
        const std::string response =
            "HTTP/1.1 200 OK\r\n"
            "Content-Encoding: , gzip\r\n"
            "Content-Length: " +
            std::to_string(body.size()) +
            "\r\n"
            "\r\n" +
            body;
        http_response parsed;
        return_t ret = parsed.open(response);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "malformed_content_coding.response_open");
        _test_case.assert(body == std::string(parsed.content(), parsed.content_size()), __FUNCTION__, "malformed_content_coding.does_not_partially_decode");
    }

    {
        _test_case.begin("HTTP/1.1 case-insensitive Content-Encoding decodes gzip response");
        const std::string original = "case-insensitive-content-encoding";
        binary_stream gzip_encoded;
        return_t ret = zlib_deflate(zlib_windowbits_t::windowbits_gzip, reinterpret_cast<const byte_t*>(original.data()), original.size(), gzip_encoded.get());
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "case_insensitive_content_encoding.gzip_encode");
        if (errorcode_t::success == ret) {
            basic_stream response_wire;
            response_wire << "HTTP/1.1 200 OK\r\n"
                          << "content-encoding: gzip\r\n"
                          << "Content-Length: " << gzip_encoded.size() << "\r\n"
                          << "\r\n";
            response_wire.write(gzip_encoded.get().data(), gzip_encoded.size());

            http_response parsed;
            ret = parsed.open(response_wire);
            _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "case_insensitive_content_encoding.response_open");
            _test_case.assert(original == std::string(parsed.content(), parsed.content_size()), __FUNCTION__, "case_insensitive_content_encoding.decoded_body");
        }
    }

    {
        _test_case.begin("HTTP/1.1 truncated gzip response preserves original representation");
        const std::string original = "truncated-gzip-content";
        binary_stream gzip_encoded;
        return_t ret = zlib_deflate(zlib_windowbits_t::windowbits_gzip, reinterpret_cast<const byte_t*>(original.data()), original.size(), gzip_encoded.get());
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "truncated_content_encoding.gzip_encode");
        if (errorcode_t::success == ret && false == gzip_encoded.empty()) {
            gzip_encoded.erase(gzip_encoded.size() - 1, 1);
            basic_stream response_wire;
            response_wire << "HTTP/1.1 200 OK\r\n"
                          << "Content-Encoding: gzip\r\n"
                          << "Content-Length: " << gzip_encoded.size() << "\r\n"
                          << "\r\n";
            response_wire.write(gzip_encoded.get().data(), gzip_encoded.size());

            http_response parsed;
            ret = parsed.open(response_wire);
            _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "truncated_content_encoding.response_open");
            _test_case.assert(
                std::string(reinterpret_cast<const char*>(gzip_encoded.get().data()), gzip_encoded.size()) == std::string(parsed.content(), parsed.content_size()),
                __FUNCTION__, "truncated_content_encoding.original_representation_preserved");
        }
    }

    {
        _test_case.begin("HTTP/1.1 response object reuse clears prior response state");
        const std::string original = "reusable-response-first-body";
        binary_stream gzip_encoded;
        return_t ret = zlib_deflate(zlib_windowbits_t::windowbits_gzip, reinterpret_cast<const byte_t*>(original.data()), original.size(), gzip_encoded.get());
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "response_reuse.gzip_encode");
        if (errorcode_t::success == ret) {
            basic_stream first_wire;
            first_wire << "HTTP/1.1 200 OK\r\n"
                       << "Content-Encoding: gzip\r\n"
                       << "Content-Length: " << gzip_encoded.size() << "\r\n"
                       << "\r\n";
            first_wire.write(gzip_encoded.get().data(), gzip_encoded.size());

            http_response parsed;
            ret = parsed.open(first_wire);
            _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "response_reuse.first_response_open");

            const std::string second_wire = "HTTP/1.1 201 Created\r\nContent-Length: 5\r\n\r\nplain";
            ret = parsed.open(second_wire);
            _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "response_reuse.second_response_open");
            _test_case.assert(201 == parsed.status_code(), __FUNCTION__, "response_reuse.status_replaced");
            _test_case.assert(parsed.get_http_header().get_all("Content-Encoding").empty(), __FUNCTION__, "response_reuse.old_headers_cleared");
            _test_case.assert("plain" == std::string(parsed.content(), parsed.content_size()), __FUNCTION__, "response_reuse.old_body_cleared");
        }
    }

    {
        _test_case.begin("HTTP/1.1 stacked Content-Encoding fields decode in reverse order");
        const std::string original = "stacked-content-coding";
        binary_stream gzip_encoded;
        binary_stream wire_encoded;
        return_t ret = zlib_deflate(zlib_windowbits_t::windowbits_gzip, reinterpret_cast<const byte_t*>(original.data()), original.size(), gzip_encoded.get());
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "stacked_content_coding.gzip_encode");
        if (errorcode_t::success == ret) {
            ret = zlib_deflate(zlib_windowbits_t::windowbits_deflate, gzip_encoded.get(), wire_encoded.get());
        }
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "stacked_content_coding.deflate_encode");

        if (errorcode_t::success == ret) {
            basic_stream response_wire;
            response_wire << "HTTP/1.1 200 OK\r\n"
                          << "Content-Encoding: gzip\r\n"
                          << "Content-Encoding: deflate\r\n"
                          << "Content-Length: " << wire_encoded.size() << "\r\n"
                          << "\r\n";
            response_wire.write(wire_encoded.get().data(), wire_encoded.size());

            http_response parsed;
            ret = parsed.open(response_wire);
            const auto codings = parsed.get_http_header().get_all("Content-Encoding");
            _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "stacked_content_coding.response_open");
            _test_case.assert(2 == codings.size(), __FUNCTION__, "stacked_content_coding.field_lines_preserved");
            _test_case.assert("gzip, deflate" == parsed.get_http_header().get_list_value("Content-Encoding"), __FUNCTION__,
                              "stacked_content_coding.list_order_preserved");
            _test_case.assert(original == std::string(parsed.content(), parsed.content_size()), __FUNCTION__,
                              "stacked_content_coding.decoded_in_reverse_application_order");
        }
    }
}
