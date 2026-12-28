/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_base16.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Base16 destination-output and incremental decoder stream-access contracts.
 */

#include <hotplace/test/testcase/encode/sample.hpp>

void test_base16_output_contract() {
    _test_case.begin("base16 destination output contract");
    const byte_t input[] = {'A'};
    const std::string expected = "41";

    {
        std::string output = "prefix";
        auto ret = base16_encode(input, sizeof(input), output, encoding_notrunc);
        _test_case.assert(errorcode_t::success == ret && "prefix41" == output, __FUNCTION__, "std::string append");
        ret = base16_encode(input, sizeof(input), output);
        _test_case.assert(errorcode_t::success == ret && expected == output, __FUNCTION__, "std::string replacement");
        output = "keep";
        ret = base16_encode(input, 0, output);
        _test_case.assert(errorcode_t::invalid_parameter == ret && output.empty(), __FUNCTION__, "std::string preflight failure after truncation");
        output = "keep";
        ret = base16_encode(input, 0, output, encoding_notrunc);
        _test_case.assert(errorcode_t::invalid_parameter == ret && "keep" == output, __FUNCTION__, "std::string preflight failure with append");
    }
    {
        binary_t output = to_binary("prefix");
        auto ret = base16_encode(input, sizeof(input), output, encoding_notrunc);
        _test_case.assert(errorcode_t::success == ret && to_binary("prefix41") == output, __FUNCTION__, "binary_t append");
        ret = base16_encode(input, sizeof(input), output);
        _test_case.assert(errorcode_t::success == ret && to_binary("41") == output, __FUNCTION__, "binary_t replacement");
        output = to_binary("keep");
        ret = base16_encode(input, 0, output);
        _test_case.assert(errorcode_t::invalid_parameter == ret && output.empty(), __FUNCTION__, "binary_t preflight failure after truncation");
        output = to_binary("keep");
        ret = base16_encode(input, 0, output, encoding_notrunc);
        _test_case.assert(errorcode_t::invalid_parameter == ret && to_binary("keep") == output, __FUNCTION__, "binary_t preflight failure with append");
    }
    {
        basic_stream output;
        output.write("prefix", 6);
        auto ret = base16_encode(input, sizeof(input), output, encoding_notrunc);
        _test_case.assert(errorcode_t::success == ret && std::string(output.c_str(), output.size()) == "prefix41", __FUNCTION__, "basic_stream append");
        ret = base16_encode(input, sizeof(input), output);
        _test_case.assert(errorcode_t::success == ret && std::string(output.c_str(), output.size()) == expected, __FUNCTION__, "basic_stream replacement");
        output.clear();
        output.write("keep", 4);
        ret = base16_encode(input, 0, output);
        _test_case.assert(errorcode_t::invalid_parameter == ret && output.empty(), __FUNCTION__, "basic_stream preflight failure after truncation");
        output.write("keep", 4);
        ret = base16_encode(input, 0, output, encoding_notrunc);
        _test_case.assert(errorcode_t::invalid_parameter == ret && std::string(output.c_str(), output.size()) == "keep", __FUNCTION__,
                          "basic_stream preflight failure with append");
    }
    {
        basic_stream storage;
        storage.write("prefix", 6);
        stream_t* output = &storage;
        auto ret = base16_encode(input, sizeof(input), output, encoding_notrunc);
        _test_case.assert(errorcode_t::success == ret && std::string(storage.c_str(), storage.size()) == "prefix41", __FUNCTION__, "stream_t pointer append");
        ret = base16_encode(input, sizeof(input), output);
        _test_case.assert(errorcode_t::success == ret && std::string(storage.c_str(), storage.size()) == expected, __FUNCTION__, "stream_t pointer replacement");
        storage.clear();
        storage.write("keep", 4);
        ret = base16_encode(input, 0, output);
        _test_case.assert(errorcode_t::invalid_parameter == ret && storage.empty(), __FUNCTION__, "stream_t pointer preflight failure after truncation");
        storage.write("keep", 4);
        ret = base16_encode(input, 0, output, encoding_notrunc);
        _test_case.assert(errorcode_t::invalid_parameter == ret && std::string(storage.c_str(), storage.size()) == "keep", __FUNCTION__,
                          "stream_t pointer preflight failure with append");
    }
}

void test_decoder_stream_data_compatibility() {
    _test_case.begin("decoder stream legacy data access");

    decoder_stream decoder(encoding_t::encoding_base16);
    const char first[] = "41";
    auto ret = decoder.write(first, sizeof(first) - 1);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "first write succeeds");

    binary_t decoded = decoder.data();
    const binary_t expected_first = {0x41};
    _test_case.assert(expected_first == decoded, __FUNCTION__, "data returns the current decoded bytes");

    const char second[] = "42";
    ret = decoder.write(second, sizeof(second) - 1);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "write remains available after data");

    decoded = decoder.data();
    const binary_t expected_all = {0x41, 0x42};
    _test_case.assert(expected_all == decoded, __FUNCTION__, "legacy data access does not finalize the decoder");
}

void testcase_gpt_base16() {
    test_base16_output_contract();
    test_decoder_stream_data_compatibility();
}
