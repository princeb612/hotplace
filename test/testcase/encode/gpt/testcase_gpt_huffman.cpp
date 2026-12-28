/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_huffman.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Huffman table import validation, HTTP/2 padding, streaming finalization and output lifecycle.
 */

#include <hotplace/test/testcase/encode/sample.hpp>

void test_huffman_import_contract() {
    _test_case.begin("Huffman import validation and HTTP/2 padding");
    return_t ret = errorcode_t::success;
    huffman_coding rfc_table;
    rfc_table.imports(_h2hcodes);
    _test_case.assert(errorcode_t::success == rfc_table.import_status(), __FUNCTION__, "RFC 7541 table imports successfully");

    // Imported tables must be prefix-free and contain non-empty binary codes.
    huffman_coding huff_import;
    std::map<uint8, std::string> short_codes;
    short_codes.emplace('A', "1");
    return_t import_result = huff_import.imports(short_codes).import_status();
    _test_case.assert(errorcode_t::success == import_result, __FUNCTION__, "imports accepts a valid table with short codes");
    _test_case.assert(false == huff_import.decodable(), __FUNCTION__, "imports does not reject a table based on minimum code length");

    std::map<uint8, std::string> invalid_prefix;
    invalid_prefix.emplace('A', "0");
    invalid_prefix.emplace('B', "01");
    import_result = huff_import.imports(invalid_prefix).import_status();
    _test_case.assert(errorcode_t::bad_data == import_result, __FUNCTION__, "imports rejects prefix collisions");
    _test_case.assert(short_codes.size() == huff_import.sizeof_codetable(), __FUNCTION__, "failed imports preserve the previous table");

    std::map<uint8, std::string> invalid_duplicate;
    invalid_duplicate.emplace('A', "0");
    invalid_duplicate.emplace('B', "0");
    huff_import.imports(invalid_duplicate);
    _test_case.assert(errorcode_t::bad_data == huff_import.import_status(), __FUNCTION__, "imports rejects duplicate codewords");
    _test_case.assert(short_codes.size() == huff_import.sizeof_codetable(), __FUNCTION__, "duplicate codeword rejection preserves the previous table");

    std::map<uint8, std::string> invalid_character;
    invalid_character.emplace('A', "02");
    huff_import.imports(invalid_character);
    _test_case.assert(errorcode_t::bad_data == huff_import.import_status(), __FUNCTION__, "imports rejects non-binary code characters");

    std::map<uint8, std::string> invalid_empty;
    invalid_empty.emplace('A', "");
    huff_import.imports(invalid_empty);
    _test_case.assert(errorcode_t::bad_data == huff_import.import_status(), __FUNCTION__, "imports rejects empty codewords");

    const huffman_coding::hc_code_t duplicate_symbol[] = {
        {'A', "0"},
        {'A', "1"},
        {0, nullptr},
    };
    huff_import.imports(duplicate_symbol);
    _test_case.assert(errorcode_t::bad_data == huff_import.import_status(), __FUNCTION__, "imports rejects duplicate symbols in array tables");
    _test_case.assert(short_codes.size() == huff_import.sizeof_codetable(), __FUNCTION__, "failed array imports preserve the previous table");

    std::map<uint8, std::string> preserved_after_failure;
    huff_import.exports([&](uint8 sym, const char* code) { preserved_after_failure.emplace(sym, code); });
    _test_case.assert(short_codes == preserved_after_failure, __FUNCTION__, "rejected imports preserve the exact code table");

    binary_t preserved_encoded;
    binary_t expected_preserved_encoded;
    expected_preserved_encoded.push_back(0x80);
    ret = huff_import.encode(preserved_encoded, "A", 1);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "the previous encoder remains usable after rejected imports");
    _test_case.assert(expected_preserved_encoded == preserved_encoded, __FUNCTION__, "the previous encoder cache remains intact after rejected imports");

    basic_stream preserved_decoded;
    ret = huff_import.decode(preserved_decoded, preserved_encoded.data(), preserved_encoded.size(), manual_decode);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "the previous decoder remains usable after rejected imports");
    _test_case.assert(preserved_decoded == "A", __FUNCTION__, "the previous decoder trie remains intact after rejected imports");

    import_result = huff_import.imports(short_codes).import_status();
    std::map<uint8, std::string> preserved_table;
    huff_import.exports([&](uint8 sym, const char* code) { preserved_table.emplace(sym, code); });
    _test_case.assert(errorcode_t::success == import_result, __FUNCTION__, "a valid import clears the previous failure status");
    _test_case.assert(short_codes == preserved_table, __FUNCTION__, "the valid imported table is retained exactly");

    // The generic decoder keeps its table-independent legacy tail policy.
    {
        huffman_coding generic;
        std::map<uint8, std::string> generic_codes;
        generic_codes.emplace('A', "111111111");
        generic.imports(generic_codes);
        const byte_t generic_tail[] = {0xff};
        basic_stream decoded;
        ret = generic.decode(decoded, generic_tail, sizeof(generic_tail));
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "generic decoder does not inherit the HTTP/2 padding limit");
    }

    // RFC 7541 5.2: padding is at most seven bits and EOS is not input data.
    auto http_huff = http_huffman_coding::get_instance();
    {
        const byte_t valid_padding[] = {0x1f};  // 'a' (00011) + three EOS-prefix bits
        basic_stream decoded;
        ret = http_huff->decode(decoded, valid_padding, sizeof(valid_padding));
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "one-shot decoder accepts three padding bits");
        _test_case.assert(decoded == "a", __FUNCTION__, "one-shot decoder emits the symbol before padding");
    }
    {
        const byte_t excessive_padding[] = {0xff};
        basic_stream decoded;
        ret = http_huff->decode(decoded, excessive_padding, sizeof(excessive_padding));
        _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "one-shot decoder rejects eight padding bits");
    }
    {
        const byte_t eos_code[] = {0xff, 0xff, 0xff, 0xff};
        basic_stream decoded;
        ret = http_huff->decode(decoded, eos_code, sizeof(eos_code));
        _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "one-shot decoder rejects an EOS-length all-ones suffix");
    }
}

void test_encoder_stream_contract() {
    _test_case.begin("encoder stream lifecycle and output limit");

    const byte_t input[] = {0x00, 0x01, 0x02};

    // _maxsize limits final encoded output, including expansion and pending tail.
    {
        encoder_stream encoder(encoding_t::encoding_base16);
        encoder.set_maxsize(5);
        auto ret = encoder.write(input, sizeof(input));
        _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "base16 output limit");
        _test_case.assert(encoder.str().empty(), __FUNCTION__, "base16 overflow is transactional");

        encoder.clear().set_maxsize(6);
        ret = encoder.write(input, sizeof(input));
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "base16 exact output limit");
        _test_case.assert("000102" == encoder.str(), __FUNCTION__, "base16 exact output");
    }

    {
        encoder_stream encoder(encoding_t::encoding_base64);
        encoder.set_maxsize(3);
        auto ret = encoder.write(input, 1);  // one byte finalizes to four Base64 characters
        _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "base64 pending-tail output limit");
        encoder.set_maxsize(4);
        ret = encoder.write(input, 1);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "base64 exact pending-tail limit");
        auto encoded = encoder.str();
        _test_case.assert("AA==" == encoded, __FUNCTION__, "base64 one-byte tail");
        _test_case.assert(encoded == encoder.str(), __FUNCTION__, "repeated str is idempotent");
        ret = encoder.write(input + 1, 1);
        _test_case.assert(errorcode_t::premature_state == ret, __FUNCTION__, "write after str is rejected");

        encoder.clear().set_maxsize(4);
        ret = encoder.write(input, sizeof(input));
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "clear permits a new stream");
        _test_case.assert("AAEC" == encoder.str(), __FUNCTION__, "clear removed previous Base64 output");
    }

    {
        const byte_t symbol[] = {'a'};
        binary_t expected;
        auto ret = http_huffman_coding::get_instance()->encode(expected, symbol, sizeof(symbol));
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "Huffman reference encode");

        encoder_stream encoder(encoding_t::encoding_h2hcodes);
        encoder.set_maxsize(0);
        ret = encoder.write(symbol, sizeof(symbol));
        _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "Huffman padded output limit");
        encoder.set_maxsize(1);
        ret = encoder.write(symbol, sizeof(symbol));
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "Huffman overflow leaves no pending bits");
        ret = encoder.write(input, sizeof(input));
        _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "Huffman multi-byte output limit");
        auto encoded = encoder.bin();
        _test_case.assert(expected == encoded, __FUNCTION__, "Huffman final padding");
        _test_case.assert(encoded == encoder.bin(), __FUNCTION__, "repeated bin is idempotent");
        ret = encoder.write(symbol, sizeof(symbol));
        _test_case.assert(errorcode_t::premature_state == ret, __FUNCTION__, "write after bin is rejected");

        encoder.clear();
        ret = encoder.write(symbol, sizeof(symbol));
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "clear resets Huffman finalization");
        _test_case.assert(expected == encoder.bin(), __FUNCTION__, "clear removes old Huffman output and bit state");
    }
}

void test_huffman_destination_contract() {
    _test_case.begin("Huffman destination preempt/push contract");
    const byte_t input[] = {'a'};
    huffman_coding huff;
    huff.imports(_h2hcodes);
    binary_t encoded;
    auto ret = huff.encode(encoded, input, sizeof(input));
    _test_case.assert(errorcode_t::success == ret && false == encoded.empty(), __FUNCTION__, "reference encoding");
    binary_t expected;
    expected.push_back('p');
    expected.insert(expected.end(), encoded.begin(), encoded.end());

    {
        std::string output("p");
        ret = huff.encode(output, input, sizeof(input));
        _test_case.assert(errorcode_t::success == ret && std::string(expected.begin(), expected.end()) == output, __FUNCTION__, "std::string preempt/push appends");
    }
    {
        binary_t output = to_binary("p");
        ret = huff.encode(output, input, sizeof(input));
        _test_case.assert(errorcode_t::success == ret && expected == output, __FUNCTION__, "binary_t preempt/push appends");
    }
    {
        basic_stream output;
        output.write("p", 1);
        ret = huff.encode(output, input, sizeof(input));
        binary_t actual(output.data(), output.data() + output.size());
        _test_case.assert(errorcode_t::success == ret && expected == actual, __FUNCTION__, "basic_stream preempt/push appends");
    }
    {
        basic_stream storage;
        storage.write("p", 1);
        stream_t* output = &storage;
        ret = huff.encode(output, input, sizeof(input));
        binary_t actual(storage.data(), storage.data() + storage.size());
        _test_case.assert(errorcode_t::success == ret && expected == actual, __FUNCTION__, "stream_t pointer preempt/push appends");
    }
}

void test_huffman_decoder_stream_contract() {
    _test_case.begin("HTTP/2 Huffman decoder stream lifecycle");
    auto http_huff = http_huffman_coding::get_instance();
    const byte_t symbol[] = {'a'};
    binary_t encoded;
    auto ret = http_huff->encode(encoded, symbol, sizeof(symbol));
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "reference Huffman encode");
    {
        decoder_stream decoder(encoding_t::encoding_h2hcodes);
        ret = decoder.write(encoded.data(), encoded.size());
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "valid encoded input is accepted");
        binary_t decoded;
        ret = decoder.finalize(decoded);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "valid stream finalizes successfully");
        _test_case.assert((binary_t{'a'} == decoded), __FUNCTION__, "finalize publishes decoded symbols");
        ret = decoder.finalize(decoded);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "repeated successful finalize is stable");
        ret = decoder.write(encoded.data(), encoded.size());
        _test_case.assert(errorcode_t::premature_state == ret, __FUNCTION__, "write after finalize is rejected");
    }
    {
        decoder_stream decoder(encoding_t::encoding_h2hcodes);
        const byte_t viable_prefix[] = {0xff};
        const byte_t impossible_suffix[] = {0xc0};
        ret = decoder.write(viable_prefix, sizeof(viable_prefix));
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "an incomplete but viable Huffman prefix is retained");
        ret = decoder.write(impossible_suffix, sizeof(impossible_suffix));
        _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "an impossible Huffman prefix is rejected during write");
    }
    {
        decoder_stream decoder(encoding_t::encoding_h2hcodes);
        const byte_t excessive_padding[] = {0xff};
        ret = decoder.write(excessive_padding, sizeof(excessive_padding));
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "stream accepts input before terminal validation");
        binary_t decoded;
        ret = decoder.finalize(decoded);
        _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "stream finalization exposes invalid padding");
        _test_case.assert(true == decoded.empty(), __FUNCTION__, "failed finalization does not publish partial output");
        ret = decoder.finalize(decoded);
        _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "stream finalization retains its failure status");
        ret = decoder.write(excessive_padding, sizeof(excessive_padding));
        _test_case.assert(errorcode_t::premature_state == ret, __FUNCTION__, "write after failed finalization is rejected");
    }
}

void testcase_gpt_huffman() {
    test_huffman_import_contract();
    test_huffman_decoder_stream_contract();
    test_encoder_stream_contract();
    test_huffman_destination_contract();
}
