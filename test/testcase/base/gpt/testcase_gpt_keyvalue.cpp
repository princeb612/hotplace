/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_keyvalue.cpp
 * @author GPT
 * @desc   Regression checks for string-key value container contracts.
 *
 * Revision History
 * Date         Name                Description
 * 2026-12-26   GPT                 Add revision history.
 */

#include <hotplace/test/testcase/base/sample.hpp>

void gpt_test_stringkey_value_case_insensitive() {
    _test_case.begin("GPT string-key value case-insensitive indexes");
    t_stringkey_value<std::string> values(0);
    values.set("Content-Type", "application/json");

    _test_case.assert(values.exist("content-type"), __FUNCTION__, "lookup uses normalized key");
    _test_case.assert(values["CONTENT-TYPE"] == "application/json", __FUNCTION__, "mapped value lookup ignores case");

    std::vector<std::string> keys;
    values.foreach ([&](const std::string& key, const std::string&, void*) { keys.push_back(key); });
    _test_case.assert((keys.size() == 1) && (keys[0] == "content-type"), __FUNCTION__, "ordered iteration uses canonical key");

    _test_case.assert(values.remove("CONTENT-TYPE") == errorcode_t::success, __FUNCTION__, "mixed-case removal succeeds");
    size_t remaining = 0;
    values.foreach ([&](const std::string&, const std::string&, void*) { ++remaining; });
    _test_case.assert(values.empty() && (remaining == 0), __FUNCTION__, "removal clears value and ordering metadata");
}

void gpt_test_stringkey_value_remove_missing() {
    _test_case.begin("GPT string-key value absent removal");
    t_stringkey_value<std::string> values;
    values.set("present", "value");

    const auto first = values.remove("missing");
    const auto second = values.remove("missing");
    _test_case.assert((first == errorcode_t::success) && (second == errorcode_t::success), __FUNCTION__, "absent and repeated removal are successful no-ops");
    _test_case.assert((values.size() == 1) && (values["present"] == "value"), __FUNCTION__, "absent removal preserves existing entry");

    _test_case.assert(values.remove("present") == errorcode_t::success, __FUNCTION__, "existing key removal succeeds");
    _test_case.assert(values.remove("present") == errorcode_t::success, __FUNCTION__, "repeated removal remains successful");
}

void gpt_test_stringkey_value_mapped_type() {
    _test_case.begin("GPT string-key value generic mapped type");
    t_stringkey_value<uint32> values;
    values.set("count", 42);
    _test_case.assert(values["count"] == 42, __FUNCTION__, "operator[] returns a non-string mapped value");

    t_stringkey_value<std::string> case_sensitive;
    case_sensitive.set("Content-Type", "text/plain");
    _test_case.assert(case_sensitive.exist("Content-Type") && !case_sensitive.exist("content-type"), __FUNCTION__, "default key mode remains case-sensitive");
}

void gpt_test_stringkey_value_high_bit_bytes() {
    _test_case.begin("GPT string-key value high-bit byte normalization");
    t_stringkey_value<std::string> values(0);

    const std::string input_key(
        "\xC3\xA9"
        "A",
        3);
    const std::string canonical_key(
        "\xC3\xA9"
        "a",
        3);
    values.set(input_key, "utf8-bytes");

    std::vector<std::string> keys;
    values.foreach ([&](const std::string& key, const std::string&, void*) { keys.push_back(key); });
    _test_case.assert((keys.size() == 1) && (keys[0] == canonical_key), __FUNCTION__, "high-bit UTF-8 bytes remain intact while ASCII letters are folded");
    _test_case.assert(values.exist(input_key) && (values[input_key] == "utf8-bytes"), __FUNCTION__, "lookup accepts high-bit bytes without signed-char tolower input");
    _test_case.assert(values.remove(input_key) == errorcode_t::success && values.empty(), __FUNCTION__, "removal normalizes the same high-bit key safely");
}

void testcase_gpt_keyvalue() {
    gpt_test_stringkey_value_case_insensitive();
    gpt_test_stringkey_value_remove_missing();
    gpt_test_stringkey_value_mapped_type();
    gpt_test_stringkey_value_high_bit_bytes();
}
