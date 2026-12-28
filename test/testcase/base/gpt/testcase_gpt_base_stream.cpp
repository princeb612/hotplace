/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_base_stream.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Stream input ownership, batch consumption and variant formatting contracts.
 */

#include <hotplace/test/testcase/base/sample.hpp>

// Scenario: format different variant values into one basic_stream.
// Action: append an integer and then a string through vtprintf().
// Expected: each formatted value is appended without replacing earlier output.
void gpt_test_stream_vtprintf() {
    _test_case.begin("GPT vtprintf output");
    basic_stream stream;
    variant value;
    value.set((int32)10);
    vtprintf(&stream, value);
    _test_case.assert(stream == "10", __FUNCTION__, "integer variant formatting");
    value.set_str_new("sample");
    vtprintf(&stream, value);
    _test_case.assert(stream == "10sample", __FUNCTION__, "string variant appends to output");
}
void testcase_gpt_base_stream() {
    gpt_test_stream_vtprintf();
    // Scenario: compare copied, borrowed and moved splitter input ownership, then consume successive batches.
    // Expected: source lifetime rules are respected and a consumed batch is never replayed.
    _test_case.begin("splitter input ownership and batch lifecycle");
    // The ordinary pointer overload snapshots input at registration time.
    byte_t copy_source[] = {0x10, 0x20, 0x30};
    splitter<std::string> copy_splitter;
    copy_splitter.add(copy_source, sizeof(copy_source), std::string("copy"));
    copy_source[0] = 0xff;
    binary_t copy_result;
    copy_splitter.run([&](uint32, const byte_t* stream, size_t, size_t offset, size_t length, const std::string& desc) -> void {
        _test_case.assert("copy" == desc, __FUNCTION__, "copied input descriptor");
        for (size_t i = 0; i < length; ++i) {
            copy_result.push_back(stream[offset + i]);
        }
    });
    _test_case.assert((binary_t{0x10, 0x20, 0x30} == copy_result), __FUNCTION__, "pointer overload copies input bytes");

    // splitter_noalloc borrows the pointer. The caller keeps the source
    // alive and unchanged until run() completes.
    byte_t borrowed_source[] = {0x40, 0x50, 0x60};
    splitter<std::string> borrowed_splitter;
    borrowed_splitter.add(borrowed_source, sizeof(borrowed_source), std::string("borrowed"), splitter_noalloc);
    binary_t borrowed_result;
    borrowed_splitter.run([&](uint32, const byte_t* stream, size_t, size_t offset, size_t length, const std::string& desc) -> void {
        _test_case.assert("borrowed" == desc, __FUNCTION__, "borrowed input descriptor");
        _test_case.assert(stream == borrowed_source, __FUNCTION__, "noalloc uses caller storage directly");
        for (size_t i = 0; i < length; ++i) {
            borrowed_result.push_back(stream[offset + i]);
        }
    });
    _test_case.assert((binary_t{0x40, 0x50, 0x60} == borrowed_result), __FUNCTION__, "noalloc processes unchanged caller buffer");

    // The binary_t&& overload always owns its moved buffer, even if the
    // pointer-only splitter_noalloc flag is also supplied.
    binary_t moved_source = {0x70, 0x80, 0x90};
    splitter<std::string> moved_splitter;
    moved_splitter.add(std::move(moved_source), std::string("moved"), splitter_noalloc);
    binary_t moved_result;
    moved_splitter.run([&](uint32, const byte_t* stream, size_t, size_t offset, size_t length, const std::string& desc) -> void {
        _test_case.assert("moved" == desc, __FUNCTION__, "moved input descriptor");
        for (size_t i = 0; i < length; ++i) {
            moved_result.push_back(stream[offset + i]);
        }
    });
    _test_case.assert((binary_t{0x70, 0x80, 0x90} == moved_result), __FUNCTION__, "owning overload ignores pointer-only noalloc flag");

    // run() consumes the current batch; a later add() starts a new batch.
    binary_t next_batch = {0xa0};
    moved_splitter.add(std::move(next_batch), std::string("next"));
    size_t next_batch_calls = 0;
    moved_splitter.run([&](uint32, const byte_t*, size_t, size_t, size_t, const std::string& desc) -> void {
        ++next_batch_calls;
        _test_case.assert("next" == desc, __FUNCTION__, "next batch descriptor");
    });
    _test_case.assert(1 == next_batch_calls, __FUNCTION__, "run consumes batch and accepts subsequent add");
    size_t empty_batch_calls = 0;
    moved_splitter.run([&](uint32, const byte_t*, size_t, size_t, size_t, const std::string&) -> void { ++empty_batch_calls; });
    _test_case.assert(0 == empty_batch_calls, __FUNCTION__, "run does not replay a consumed batch");
}
