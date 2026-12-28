/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_base64.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   RFC 4648 Base64 known-answer vectors and destination-output contracts.
 */

#include <hotplace/test/testcase/encode/sample.hpp>

void test_base64_output_contract() {
    _test_case.begin("base64 destination output contract");
    const byte_t input[] = {'f'};
    const std::string expected = "Zg==";
    const std::string expected_url = "Zg";

    {
        std::string output = "prefix";
        auto ret = base64_encode(input, sizeof(input), output, encoding_t::encoding_base64, encoding_notrunc);
        _test_case.assert(errorcode_t::success == ret && "prefixZg==" == output, __FUNCTION__, "std::string append");
        ret = base64_encode(input, sizeof(input), output);
        _test_case.assert(errorcode_t::success == ret && expected == output, __FUNCTION__, "std::string replacement");
        output = "keep";
        ret = base64_encode(input, 0, output);
        _test_case.assert(errorcode_t::no_data == ret && output.empty(), __FUNCTION__, "std::string preflight failure after truncation");
        output = "keep";
        ret = base64_encode(input, 0, output, encoding_t::encoding_base64, encoding_notrunc);
        _test_case.assert(errorcode_t::no_data == ret && "keep" == output, __FUNCTION__, "std::string preflight failure with append");
        output = "prefix";
        ret = base64_encode(input, sizeof(input), output, encoding_t::encoding_base64url, encoding_notrunc);
        _test_case.assert(errorcode_t::success == ret && "prefix" + expected_url == output, __FUNCTION__, "std::string Base64URL commit shrinks reservation");
    }
    {
        binary_t output = to_binary("prefix");
        auto ret = base64_encode(input, sizeof(input), output, encoding_t::encoding_base64, encoding_notrunc);
        _test_case.assert(errorcode_t::success == ret && to_binary("prefixZg==") == output, __FUNCTION__, "binary_t append");
        ret = base64_encode(input, sizeof(input), output);
        _test_case.assert(errorcode_t::success == ret && to_binary(expected) == output, __FUNCTION__, "binary_t replacement");
        output = to_binary("keep");
        ret = base64_encode(input, 0, output);
        _test_case.assert(errorcode_t::no_data == ret && output.empty(), __FUNCTION__, "binary_t preflight failure after truncation");
        output = to_binary("keep");
        ret = base64_encode(input, 0, output, encoding_t::encoding_base64, encoding_notrunc);
        _test_case.assert(errorcode_t::no_data == ret && to_binary("keep") == output, __FUNCTION__, "binary_t preflight failure with append");
        output = to_binary("prefix");
        ret = base64_encode(input, sizeof(input), output, encoding_t::encoding_base64url, encoding_notrunc);
        _test_case.assert(errorcode_t::success == ret && to_binary("prefixZg") == output, __FUNCTION__, "binary_t Base64URL commit shrinks reservation");
    }
    {
        basic_stream output;
        output.write("prefix", 6);
        auto ret = base64_encode(input, sizeof(input), output, encoding_t::encoding_base64, encoding_notrunc);
        _test_case.assert(errorcode_t::success == ret && std::string(output.c_str(), output.size()) == "prefixZg==", __FUNCTION__, "basic_stream append");
        ret = base64_encode(input, sizeof(input), output);
        _test_case.assert(errorcode_t::success == ret && std::string(output.c_str(), output.size()) == expected, __FUNCTION__, "basic_stream replacement");
        output.clear();
        output.write("keep", 4);
        ret = base64_encode(input, 0, output);
        _test_case.assert(errorcode_t::no_data == ret && output.empty(), __FUNCTION__, "basic_stream preflight failure after truncation");
        output.write("keep", 4);
        ret = base64_encode(input, 0, output, encoding_t::encoding_base64, encoding_notrunc);
        _test_case.assert(errorcode_t::no_data == ret && std::string(output.c_str(), output.size()) == "keep", __FUNCTION__,
                          "basic_stream preflight failure with append");
        output.clear();
        output.write("prefix", 6);
        ret = base64_encode(input, sizeof(input), output, encoding_t::encoding_base64url, encoding_notrunc);
        _test_case.assert(errorcode_t::success == ret && std::string(output.c_str(), output.size()) == "prefixZg", __FUNCTION__,
                          "basic_stream Base64URL commit shrinks reservation");
    }
    {
        basic_stream storage;
        storage.write("prefix", 6);
        stream_t* output = &storage;
        auto ret = base64_encode(input, sizeof(input), output, encoding_t::encoding_base64, encoding_notrunc);
        _test_case.assert(errorcode_t::success == ret && std::string(storage.c_str(), storage.size()) == "prefixZg==", __FUNCTION__, "stream_t pointer append");
        ret = base64_encode(input, sizeof(input), output);
        _test_case.assert(errorcode_t::success == ret && std::string(storage.c_str(), storage.size()) == expected, __FUNCTION__, "stream_t pointer replacement");
        storage.clear();
        storage.write("keep", 4);
        ret = base64_encode(input, 0, output);
        _test_case.assert(errorcode_t::no_data == ret && storage.empty(), __FUNCTION__, "stream_t pointer preflight failure after truncation");
        storage.write("keep", 4);
        ret = base64_encode(input, 0, output, encoding_t::encoding_base64, encoding_notrunc);
        _test_case.assert(errorcode_t::no_data == ret && std::string(storage.c_str(), storage.size()) == "keep", __FUNCTION__,
                          "stream_t pointer preflight failure with append");
        storage.clear();
        storage.write("prefix", 6);
        ret = base64_encode(input, sizeof(input), output, encoding_t::encoding_base64url, encoding_notrunc);
        _test_case.assert(errorcode_t::success == ret && std::string(storage.c_str(), storage.size()) == "prefixZg", __FUNCTION__,
                          "stream_t pointer Base64URL commit shrinks reservation");
    }
}

void test_gpt_base64_rfc4648_vectors() {
    _test_case.begin("GPT RFC 4648 Base64 known-answer vectors");
    struct testvector {
        const char* plain;
        const char* encoded;
    } table[] = {
        {"f", "Zg=="}, {"fo", "Zm8="}, {"foo", "Zm9v"}, {"foob", "Zm9vYg=="}, {"fooba", "Zm9vYmE="}, {"foobar", "Zm9vYmFy"},
    };
    for (const auto& item : table) {
        const size_t size = strlen(item.plain);
        const binary_t expected(item.plain, item.plain + size);
        const std::string encoded = base64_encode((const byte_t*)item.plain, size, encoding_t::encoding_base64);
        _test_case.assert(encoded == item.encoded, __FUNCTION__, "Base64 vector for %s", item.plain);
        _test_case.assert(base64_decode(encoded, encoding_t::encoding_base64) == expected, __FUNCTION__, "Base64 decode for %s", item.plain);
        const std::string encoded_url = base64_encode((const byte_t*)item.plain, size, encoding_t::encoding_base64url);
        const std::string expected_url(item.encoded, strcspn(item.encoded, "="));
        _test_case.assert(encoded_url == expected_url, __FUNCTION__, "Base64URL unpadded vector for %s", item.plain);
        _test_case.assert(base64_decode(encoded_url, encoding_t::encoding_base64url) == expected, __FUNCTION__, "Base64URL decode for %s", item.plain);
    }
    const byte_t url_alphabet_input[] = {0xfb, 0xff};
    _test_case.assert("+/8=" == base64_encode(url_alphabet_input, sizeof(url_alphabet_input), encoding_t::encoding_base64), __FUNCTION__,
                      "standard alphabet and padding");
    const std::string url = base64_encode(url_alphabet_input, sizeof(url_alphabet_input), encoding_t::encoding_base64url);
    _test_case.assert("-_8" == url, __FUNCTION__, "URL-safe alphabet and omitted padding");
    _test_case.assert((binary_t{0xfb, 0xff} == base64_decode(url, encoding_t::encoding_base64url)), __FUNCTION__, "decode URL-safe alphabet");
}

void testcase_gpt_base64() {
    test_base64_output_contract();
    test_gpt_base64_rfc4648_vectors();
}
