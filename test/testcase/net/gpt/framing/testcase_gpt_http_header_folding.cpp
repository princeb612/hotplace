/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http_header_folding.cpp
 * @author GPT
 * @desc   HTTP/1.x request/response header continuation-line regression tests.
 */

#include <hotplace/test/testcase/net/sample.hpp>

namespace {

void test_gpt_http_header_folding(const char* name, const std::string& wire, return_t expected_result, const std::vector<std::string>& expected_values,
                                  const std::string& expected_body = std::string(), const std::string& expected_field = "X-Study") {
    _test_case.begin(name);

    http_request request;
    const return_t ret = request.open(wire);
    _test_case.assert(expected_result == ret, __FUNCTION__, "request.open result");

    if (errorcode_t::success == ret) {
        const std::vector<std::string> values = request.get_http_header().get_all(expected_field);
        _test_case.assert(expected_values.size() == values.size(), __FUNCTION__, "field occurrence count");
        const size_t count = (expected_values.size() < values.size()) ? expected_values.size() : values.size();
        for (size_t i = 0; i < count; ++i) {
            _test_case.assert(expected_values[i] == values[i], __FUNCTION__, "field value and occurrence order");
        }
        _test_case.assert(expected_body == request.get_content(), __FUNCTION__, "message body remains outside field value");
    }
}

void test_gpt_http_response_header_folding(const char* name, const std::string& wire, return_t expected_result, const std::vector<std::string>& expected_values,
                                           const std::string& expected_body = std::string(), const std::string& expected_field = "X-Study") {
    _test_case.begin(name);

    http_response response;
    const return_t ret = response.open(wire);
    _test_case.assert(expected_result == ret, __FUNCTION__, "response.open result");

    if (errorcode_t::success == ret) {
        const std::vector<std::string> values = response.get_http_header().get_all(expected_field);
        _test_case.assert(expected_values.size() == values.size(), __FUNCTION__, "field occurrence count");
        const size_t count = (expected_values.size() < values.size()) ? expected_values.size() : values.size();
        for (size_t i = 0; i < count; ++i) {
            _test_case.assert(expected_values[i] == values[i], __FUNCTION__, "field value and occurrence order");
        }
        std::string actual_body;
        if (response.content_size()) {
            actual_body.assign(reinterpret_cast<const char*>(response.content()), response.content_size());
        }
        _test_case.assert(expected_body == actual_body, __FUNCTION__, "response body remains outside field value");
    }
}

void test_gpt_http_header_folding_framing(const char* name, const std::string& wire, http_message_type_t message_type, protocol_state_t expected_state,
                                          size_t expected_size) {
    _test_case.begin(name);

    http_protocol protocol(message_type);
    basic_stream stream;
    stream << wire;

    size_t message_size = 0;
    protocol_state_t state = protocol_state_t::invalid;
    const return_t ret = protocol.read_stream(&stream, &message_size, &state);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "read_stream result");
    _test_case.assert(expected_state == state, __FUNCTION__, "framing state");
    _test_case.assert(expected_size == message_size, __FUNCTION__, "framed message size");
}

}  // namespace

void testcase_gpt_http_header_folding() {
    {
        const std::string request = "GET / HTTP/1.1\r\nX-Study: alpha beta\r\n\r\n";
        test_gpt_http_header_folding("HTTP/1.x ordinary field value remains unchanged", request, errorcode_t::success, {"alpha beta"});
    }

    {
        const std::string request = "GET / HTTP/1.1\r\nX-Study: alpha\r\n beta\r\n\r\n";
        test_gpt_http_header_folding("HTTP/1.x SP continuation line unfolds into the preceding field", request, errorcode_t::success, {"alpha beta"});
    }

    {
        const std::string request = "GET / HTTP/1.1\r\nX-Study: alpha\r\n\tbeta\r\n\r\n";
        test_gpt_http_header_folding("HTTP/1.x HT continuation line unfolds into the preceding field", request, errorcode_t::success, {"alpha beta"});
    }

    {
        const std::string request = "GET / HTTP/1.1\r\nX-Study: alpha\r\n \t beta\r\n\tgamma\r\n\r\n";
        test_gpt_http_header_folding("HTTP/1.x multiple continuation lines each become one SP", request, errorcode_t::success, {"alpha beta gamma"});
    }

    {
        const std::string request =
            "GET / HTTP/1.1\r\n"
            "X-Study: first\r\n"
            "X-Study: second\r\n"
            " folded\r\n"
            "\r\n";
        test_gpt_http_header_folding("HTTP/1.x continuation attaches only to the immediately preceding repeated field", request, errorcode_t::success,
                                     {"first", "second folded"});
    }

    {
        const std::string request = "GET / HTTP/1.1\r\n continuation without a field\r\nX-Study: value\r\n\r\n";
        test_gpt_http_header_folding("HTTP/1.x orphan SP continuation line is rejected", request, errorcode_t::bad_data, {});
    }

    {
        const std::string request = "GET / HTTP/1.1\r\n\tcontinuation without a field\r\nX-Study: value\r\n\r\n";
        test_gpt_http_header_folding("HTTP/1.x orphan HT continuation line is rejected", request, errorcode_t::bad_data, {});
    }

    {
        const std::string request = "GET / HTTP/1.1\r\nX-Study: value\r\nmalformed field line\r\n folded\r\n\r\n";
        test_gpt_http_header_folding("HTTP/1.x malformed field line cannot become a folding predecessor", request, errorcode_t::bad_data, {});
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nX-Study: alpha\r\n beta\r\nContent-Length: 4\r\n\r\nDATA";
        test_gpt_http_header_folding("HTTP/1.x unfolded field ends at the header boundary before the body", request, errorcode_t::success, {"alpha beta"}, "DATA");
    }

    {
        const std::string response = "HTTP/1.1 200 OK\r\nX-Study: alpha beta\r\n\r\n";
        test_gpt_http_response_header_folding("HTTP/1.x response ordinary field value remains unchanged", response, errorcode_t::success, {"alpha beta"});
    }

    {
        const std::string response = "HTTP/1.1 200 OK\r\nX-Study: alpha\r\n beta\r\n\r\n";
        test_gpt_http_response_header_folding("HTTP/1.x response SP continuation line unfolds into the preceding field", response, errorcode_t::success, {"alpha beta"});
    }

    {
        const std::string response = "HTTP/1.1 200 OK\r\nX-Study: alpha\r\n\tbeta\r\n\r\n";
        test_gpt_http_response_header_folding("HTTP/1.x response HT continuation line unfolds into the preceding field", response, errorcode_t::success, {"alpha beta"});
    }

    {
        const std::string response = "HTTP/1.1 200 OK\r\nX-Study: alpha\r\n \t beta\r\n\tgamma\r\n\r\n";
        test_gpt_http_response_header_folding("HTTP/1.x response multiple continuation lines each become one SP", response, errorcode_t::success, {"alpha beta gamma"});
    }

    {
        const std::string response =
            "HTTP/1.1 200 OK\r\n"
            "X-Study: first\r\n"
            "X-Study: second\r\n"
            " folded\r\n"
            "\r\n";
        test_gpt_http_response_header_folding("HTTP/1.x response continuation attaches only to the immediately preceding repeated field", response, errorcode_t::success,
                                              {"first", "second folded"});
    }

    {
        const std::string response = "HTTP/1.1 200 OK\r\n continuation without a field\r\nX-Study: value\r\n\r\n";
        test_gpt_http_response_header_folding("HTTP/1.x response orphan SP continuation line is rejected", response, errorcode_t::bad_data, {});
    }

    {
        const std::string response = "HTTP/1.1 200 OK\r\n\tcontinuation without a field\r\nX-Study: value\r\n\r\n";
        test_gpt_http_response_header_folding("HTTP/1.x response orphan HT continuation line is rejected", response, errorcode_t::bad_data, {});
    }

    {
        const std::string response = "HTTP/1.1 200 OK\r\nX-Study: value\r\nmalformed field line\r\n folded\r\n\r\n";
        test_gpt_http_response_header_folding("HTTP/1.x response malformed field line cannot become a folding predecessor", response, errorcode_t::bad_data, {});
    }

    {
        const std::string response = "HTTP/1.1 200 OK\r\nX-Study: alpha\r\n beta\r\nContent-Length: 4\r\n\r\nDATA";
        test_gpt_http_response_header_folding("HTTP/1.x response unfolded field ends at the header boundary before the body", response, errorcode_t::success,
                                              {"alpha beta"}, "DATA");
    }

    {
        const std::string request =
            "POST / HTTP/1.1\r\n"
            "X-Study: alpha \t\r\n"
            " beta\r\n"
            "Content-Length: 4\r\n"
            "\r\n"
            "DATA";
        test_gpt_http_header_folding_framing("HTTP/1.x request framing accepts a folded ordinary field", request, http_message_type_t::request,
                                             protocol_state_t::complete, request.size());
    }

    {
        const std::string response =
            "HTTP/1.1 200 OK\r\n"
            "X-Study: alpha \t\r\n"
            " beta\r\n"
            "Content-Length: 4\r\n"
            "\r\n"
            "DATA";
        test_gpt_http_header_folding_framing("HTTP/1.x response framing accepts a folded ordinary field", response, http_message_type_t::response,
                                             protocol_state_t::complete, response.size());
    }

    {
        const std::string request =
            "POST / HTTP/1.1\r\n"
            "Content-Length: 4\r\n"
            " 5\r\n"
            "\r\n"
            "DATA";
        test_gpt_http_header_folding_framing("HTTP/1.x request framing rejects an invalid unfolded Content-Length", request, http_message_type_t::request,
                                             protocol_state_t::forged, 0);
    }

    {
        const std::string response =
            "HTTP/1.1 200 OK\r\n"
            "Content-Length: 4\r\n"
            " 5\r\n"
            "\r\n"
            "DATA";
        test_gpt_http_header_folding_framing("HTTP/1.x response framing rejects an invalid unfolded Content-Length", response, http_message_type_t::response,
                                             protocol_state_t::forged, 0);
    }

    {
        const std::string request =
            "POST / HTTP/1.1\r\n"
            "Transfer-Encoding:\r\n"
            " chunked\r\n"
            "\r\n"
            "0\r\n"
            "\r\n";
        test_gpt_http_header_folding_framing("HTTP/1.x request framing unfolds Transfer-Encoding before chunk parsing", request, http_message_type_t::request,
                                             protocol_state_t::complete, request.size());
    }

    {
        const std::string response =
            "HTTP/1.1 200 OK\r\n"
            "Transfer-Encoding:\r\n"
            " chunked\r\n"
            "\r\n"
            "0\r\n"
            "\r\n";
        test_gpt_http_header_folding_framing("HTTP/1.x response framing unfolds Transfer-Encoding before chunk parsing", response, http_message_type_t::response,
                                             protocol_state_t::complete, response.size());
    }

    {
        const std::string request =
            "POST / HTTP/1.1\r\n"
            "Transfer-Encoding:\r\n"
            " chunked\r\n"
            "\r\n"
            "4\r\nDATA\r\n"
            "0\r\n"
            "\r\n";
        test_gpt_http_header_folding("HTTP/1.x request semantic parser unfolds Transfer-Encoding before body decoding", request, errorcode_t::success, {"chunked"},
                                     "DATA", "Transfer-Encoding");
    }

    {
        const std::string response =
            "HTTP/1.1 200 OK\r\n"
            "Transfer-Encoding:\r\n"
            " chunked\r\n"
            "\r\n"
            "4\r\nDATA\r\n"
            "0\r\n"
            "\r\n";
        test_gpt_http_response_header_folding("HTTP/1.x response semantic parser unfolds Transfer-Encoding before body decoding", response, errorcode_t::success,
                                              {"chunked"}, "DATA", "Transfer-Encoding");
    }

    {
        const std::string request = "GET / HTTP/1.1\r\nX-Study: alpha \t\r\n  beta\r\n\r\n";
        test_gpt_http_header_folding("HTTP/1.x request collapses trailing OWS and continuation RWS to one SP", request, errorcode_t::success, {"alpha beta"});
    }

    {
        const std::string response = "HTTP/1.1 200 OK\r\nX-Study: alpha \t\r\n  beta\r\n\r\n";
        test_gpt_http_response_header_folding("HTTP/1.x response collapses trailing OWS and continuation RWS to one SP", response, errorcode_t::success, {"alpha beta"});
    }

    {
        const std::string request = "GET / HTTP/1.1\r\n orphan continuation\r\n\r\n";
        test_gpt_http_header_folding_framing("HTTP/1.x request framing rejects an orphan continuation", request, http_message_type_t::request, protocol_state_t::forged,
                                             0);
    }

    {
        const std::string response = "HTTP/1.1 200 OK\r\n orphan continuation\r\n\r\n";
        test_gpt_http_header_folding_framing("HTTP/1.x response framing rejects an orphan continuation", response, http_message_type_t::response,
                                             protocol_state_t::forged, 0);
    }

    {
        const std::string request =
            "POST / HTTP/1.1\r\n"
            "Content-Length:\r\n"
            " 4\r\n"
            "\r\n"
            "DATA";
        test_gpt_http_header_folding_framing("HTTP/1.x request framing parses Content-Length after unfolding", request, http_message_type_t::request,
                                             protocol_state_t::complete, request.size());
    }

    {
        const std::string response =
            "HTTP/1.1 200 OK\r\n"
            "Content-Length:\r\n"
            " 4\r\n"
            "\r\n"
            "DATA";
        test_gpt_http_header_folding_framing("HTTP/1.x response framing parses Content-Length after unfolding", response, http_message_type_t::response,
                                             protocol_state_t::complete, response.size());
    }

    {
        const std::string request = "GET / HTTP/1.0\r\nX-Study: alpha\r\n beta\r\n\r\n";
        test_gpt_http_header_folding("HTTP/1.0 request parser unfolds a continuation line", request, errorcode_t::success, {"alpha beta"});
    }

    {
        const std::string response = "HTTP/1.0 200 OK\r\nX-Study: alpha\r\n beta\r\n\r\n";
        test_gpt_http_response_header_folding("HTTP/1.0 response parser unfolds a continuation line", response, errorcode_t::success, {"alpha beta"});
    }
}
