/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_base128.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Supplemental Base128 boundary and malformed-input checks.
 */

#include <hotplace/test/testcase/encode/sample.hpp>

void test_gpt_base128_decode_validation() {
    _test_case.begin("GPT Base128 decoder malformed input");
    {
        const byte_t leading_zero[] = {0x80, 0x00};
        size_t pos = 0;
        uint64 value = 0;
        auto ret = base128_decode(leading_zero, sizeof(leading_zero), pos, value);
        _test_case.assert((errorcode_t::bad_format == ret) && (1 == pos), __FUNCTION__, "reject leading zero continuation group");
    }
    {
        const byte_t truncated[] = {0x81, 0x80};
        size_t pos = 0;
        uint64 value = 0;
        auto ret = base128_decode(truncated, sizeof(truncated), pos, value);
        _test_case.assert((errorcode_t::bad_data == ret) && (sizeof(truncated) == pos), __FUNCTION__, "report incomplete continuation sequence");
    }
    {
        const byte_t overflow[] = {0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00};
        size_t pos = 0;
        uint64 value = 0;
        auto ret = base128_decode(overflow, sizeof(overflow), pos, value);
        _test_case.assert((errorcode_t::bad_format == ret) && ((sizeof(overflow) - 1) == pos), __FUNCTION__,
                          "reject value exceeding uint64 before consuming the final byte");
    }
}

void test_gpt_base128_uint64_maximum() {
    _test_case.begin("GPT Base128 uint64 maximum");
    const uint64 value = 0xffffffffffffffffULL;
    const byte_t expected[] = {0x81, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f};
    binary_t encoded;
    auto ret = base128_encode(value, encoded);
    _test_case.assert((errorcode_t::success == ret) && (binary_t(expected, expected + sizeof(expected)) == encoded), __FUNCTION__,
                      "uint64 maximum known-answer encoding");
    size_t pos = 0;
    uint64 decoded = 0;
    ret = base128_decode(encoded.data(), encoded.size(), pos, decoded);
    _test_case.assert((errorcode_t::success == ret) && (value == decoded) && (encoded.size() == pos), __FUNCTION__, "uint64 maximum round trip and consumed length");
}

void testcase_gpt_base128() {
    test_gpt_base128_decode_validation();
    test_gpt_base128_uint64_maximum();
}
