/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_binaries.cpp
 * @author GPT
 * @desc   Regression checks for t_binaries produce and completion behavior.
 *
 * Revision History
 * Date         Name                Description
 * 2026-12-26   GPT                 Add revision history.
 */

#include <hotplace/test/testcase/base/sample.hpp>

void gpt_test_binaries_produce_sequential() {
    _test_case.begin("GPT binaries sequential produce");

    t_binaries<uint32> bins;
    const byte_t first[] = {0x11, 0x22};
    const byte_t second[] = {0x33, 0x44};

    auto ret = bins.produce(1, first, sizeof(first));
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "first sequential produce succeeds");
    ret = bins.produce(1, second, sizeof(second));
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "second sequential produce succeeds");

    binary_t actual;
    ret = bins.peek(1, actual);
    const byte_t expected[] = {0x11, 0x22, 0x33, 0x44};
    _test_case.assert((errorcode_t::success == ret) && (actual == binary_t(expected, expected + sizeof(expected))), __FUNCTION__, "sequential produce appends fragments");

    const byte_t replacement[] = {0xaa, 0xbb};
    ret = bins.produce(1, replacement, sizeof(replacement), bin_trunc);
    const byte_t expected_replacement[] = {0xaa, 0xbb};
    bins.peek(1, actual);
    _test_case.assert((errorcode_t::success == ret) && (actual == binary_t(expected_replacement, expected_replacement + sizeof(expected_replacement))), __FUNCTION__,
                      "bin_trunc replaces previous bytes");

    binary_t empty;
    ret = bins.produce(1, empty, bin_trunc);
    bins.peek(1, actual);
    _test_case.assert((errorcode_t::success == ret) && actual.empty(), __FUNCTION__, "empty truncating produce clears previous bytes");
}

void gpt_test_binaries_append_status() {
    _test_case.begin("GPT binaries append status propagation");

    t_binaries<uint32> bins;
    const uint32 id = 20;
    const byte_t first[] = {0x81, 0x82};
    const byte_t second[] = {0x83};

    auto ret = bins.append(id, first, sizeof(first));
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "pointer append reports success");

    binary_t fragment(second, second + sizeof(second));
    ret = bins.append(id, fragment);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "binary append propagates successful pointer append");

    ret = bins.append(id, nullptr, 1);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "pointer append rejects null non-empty input");

    ret = bins.append(id, nullptr, 0);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "empty append is a successful no-op");

    binary_t actual;
    ret = bins.peek(id, actual);
    const byte_t expected[] = {0x81, 0x82, 0x83};
    _test_case.assert((errorcode_t::success == ret) && (actual == binary_t(expected, expected + sizeof(expected))), __FUNCTION__,
                      "rejected and empty appends leave accumulated bytes unchanged");

    const uint32 fin_id = 21;
    ret = bins.write(fin_id, 0, first, sizeof(first), bin_set_fin);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "offset write establishes final size");

    ret = bins.append(fin_id, second, sizeof(second));
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "pointer append rejects bytes beyond final size");

    ret = bins.produce(fin_id, second, sizeof(second));
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "sequential produce propagates pointer append failure");

    binary_t tail(second, second + sizeof(second));
    ret = bins.append(fin_id, tail);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "binary append propagates final-size rejection");

    ret = bins.produce(fin_id, tail);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "binary produce propagates append failure");

    ret = bins.peek(fin_id, actual);
    _test_case.assert((errorcode_t::success == ret) && (actual == binary_t(first, first + sizeof(first))), __FUNCTION__,
                      "failed appends and produces preserve the established entry");
}

void gpt_test_binaries_produce_offset_and_fin() {
    _test_case.begin("GPT binaries offset produce and final size");

    t_binaries<uint32> bins;
    const byte_t tail[] = {0x44};
    const byte_t head[] = {0x11, 0x22, 0x33};

    auto ret = bins.produce(2, 3, tail, sizeof(tail), bin_set_fin);
    _test_case.assert((errorcode_t::success == ret) && bins.is_fragmented(2), __FUNCTION__, "final-size write remains incomplete while prefix is missing");

    ret = bins.produce(2, 0, head, sizeof(head));
    _test_case.assert((errorcode_t::success == ret) && !bins.is_fragmented(2), __FUNCTION__, "complete contiguous bytes satisfy recorded final size");

    ret = bins.produce(2, 4, nullptr, 0);
    _test_case.assert(errorcode_t::do_nothing == ret, __FUNCTION__, "empty offset write propagates do_nothing");
}

void gpt_test_binaries_fin_wait_and_shuffled_ranges() {
    _test_case.begin("GPT binaries FIN-gated shuffled ranges");

    t_binaries<uint32> bins;
    const uint32 id = 10;
    bins.reserve(id, 0, bin_wait_fin);

    const byte_t block0[] = {0x10, 0x11};
    const byte_t block1[] = {0x12, 0x13, 0x14, 0x15, 0x16};
    const byte_t block2[] = {0x17, 0x18, 0x19};
    const byte_t block3[] = {0x1a, 0x1b, 0x1c, 0x1d, 0x1e};
    const byte_t block4[] = {0x1f, 0x20, 0x21, 0x22};
    const byte_t block5[] = {0x23, 0x24, 0x25, 0x26};
    const byte_t block6[] = {0x27, 0x28, 0x29, 0x2a, 0x2b};
    const byte_t block7[] = {0x2c, 0x2d, 0x2e};
    const byte_t block8[] = {0x2f, 0x30, 0x31, 0x32};
    const byte_t block9[] = {0x33, 0x34, 0x35, 0x36, 0x37};

    auto ret = bins.produce(id, 35, block9, sizeof(block9), bin_set_fin);
    _test_case.assert((errorcode_t::success == ret) && bins.is_fragmented(id), __FUNCTION__, "FIN on an out-of-order tail does not complete missing ranges");

    binary_t output;
    ret = bins.consume(id, output);
    _test_case.assert(errorcode_t::more_data == ret, __FUNCTION__, "binary consume waits for FIN-gated range coverage");

    ret = bins.produce(id, 28, block7, sizeof(block7));
    ret = bins.produce(id, 7, block2, sizeof(block2));
    ret = bins.produce(id, 15, block4, sizeof(block4));
    ret = bins.produce(id, 0, block0, sizeof(block0));
    ret = bins.produce(id, 23, block6, sizeof(block6));
    ret = bins.produce(id, 10, block3, sizeof(block3));
    ret = bins.produce(id, 31, block8, sizeof(block8));
    ret = bins.produce(id, 2, block1, sizeof(block1));
    ret = bins.produce(id, 19, block5, sizeof(block5));
    _test_case.assert(false == bins.is_fragmented(id), __FUNCTION__, "ten shuffled blocks with varied lengths cover the final range");

    ret = bins.consume(id, output);
    _test_case.assert((errorcode_t::success == ret) && (40 == output.size()), __FUNCTION__, "consume succeeds after FIN and complete shuffled coverage");
}

void gpt_test_binaries_blocks_before_fin() {
    _test_case.begin("GPT binaries blocks before FIN");

    t_binaries<uint32> bins;
    const uint32 id = 16;
    bins.reserve(id, 0, bin_wait_fin);
    const byte_t first[] = {0x71, 0x72};
    const byte_t second[] = {0x73, 0x74};
    const byte_t third[] = {0x75, 0x76};

    auto ret = bins.produce(id, 4, third, sizeof(third));
    ret = bins.produce(id, 0, first, sizeof(first));
    ret = bins.produce(id, 2, second, sizeof(second));
    _test_case.assert((errorcode_t::success == ret) && (false == bins.is_fragmented(id)), __FUNCTION__, "all data ranges can arrive before FIN");

    binary_t output;
    ret = bins.consume(id, output);
    _test_case.assert(errorcode_t::more_data == ret, __FUNCTION__, "complete byte coverage is still not consumable before FIN");

    ret = bins.produce(id, 6, nullptr, 0, bin_set_fin);
    _test_case.assert((errorcode_t::success == ret) && bins.is_ready_to_consume(id), __FUNCTION__, "zero-length FIN records the final size after all blocks");

    ret = bins.consume(id, output);
    _test_case.assert((errorcode_t::success == ret) && (6 == output.size()), __FUNCTION__, "consume succeeds when FIN follows complete coverage");
}

void gpt_test_binaries_fin_wait_one_byte_gap() {
    _test_case.begin("GPT binaries FIN-gated one-byte gap");

    t_binaries<uint32> bins;
    const uint32 id = 11;
    bins.reserve(id, 0, bin_wait_fin);
    const byte_t head[] = {0x31, 0x32, 0x33};
    const byte_t tail[] = {0x35};

    auto ret = bins.produce(id, 4, tail, sizeof(tail), bin_set_fin);
    ret = bins.produce(id, 0, head, sizeof(head));
    _test_case.assert((errorcode_t::success == ret) && bins.is_fragmented(id), __FUNCTION__, "one-byte hole is not merged into complete coverage");

    binary_t output;
    ret = bins.consume(id, output);
    _test_case.assert(errorcode_t::more_data == ret, __FUNCTION__, "consume rejects a final range with a one-byte gap");

    size_t callback_count = 0;
    auto callback = [&callback_count](const binary_t& bin, size_t& cursor) -> return_t {
        ++callback_count;
        cursor = bin.size();
        return errorcode_t::success;
    };
    ret = bins.consume(id, callback);
    _test_case.assert((errorcode_t::more_data == ret) && (0 == callback_count), __FUNCTION__, "callback consume is not invoked before FIN-gated coverage");

    const byte_t missing[] = {0x34};
    ret = bins.produce(id, 3, missing, sizeof(missing));
    _test_case.assert((errorcode_t::success == ret) && (false == bins.is_fragmented(id)), __FUNCTION__, "arrival of the missing byte completes coverage");
    ret = bins.consume(id, callback);
    _test_case.assert((errorcode_t::success == ret) && (1 == callback_count), __FUNCTION__, "callback consume runs only after FIN-gated coverage");
}

void gpt_test_binaries_fin_validation() {
    _test_case.begin("GPT binaries FIN validation");

    t_binaries<uint32> bins;
    const uint32 id = 12;
    bins.reserve(id, 0, bin_wait_fin);
    const byte_t data[] = {0x41, 0x42};

    auto ret = bins.produce(id, 0, data, sizeof(data), bin_set_fin);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "first FIN records final size");
    ret = bins.produce(id, 0, data, sizeof(data), bin_set_fin);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "repeated FIN with same final size is accepted");

    ret = bins.produce(id, 0, data, 1, bin_set_fin);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "conflicting final size is rejected");
    ret = bins.produce(id, 2, data, 1);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "data beyond final size is rejected");

    const byte_t mismatch[] = {0xff};
    ret = bins.produce(id, 0, mismatch, sizeof(mismatch));
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "conflicting overlapping data is rejected");

    t_binaries<uint32> overlap_bins;
    overlap_bins.reserve(17, 0, bin_wait_fin);
    ret = overlap_bins.produce(17, 0, data, sizeof(data));
    ret = overlap_bins.produce(17, 1, data + 1, 1);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "identical overlapping retransmitted bytes are accepted");
    ret = overlap_bins.produce(17, 2, nullptr, 0, bin_set_fin);
    _test_case.assert((errorcode_t::success == ret) && overlap_bins.is_ready_to_consume(17), __FUNCTION__, "identical overlap preserves complete byte coverage");

    binary_t output;
    t_binaries<uint32> empty_bins;
    empty_bins.reserve(13, 0, bin_wait_fin);
    ret = empty_bins.produce(13, 0, nullptr, 0, bin_set_fin);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "zero-length FIN records final size zero");
    ret = empty_bins.consume(13, output);
    _test_case.assert((errorcode_t::success == ret) && output.empty(), __FUNCTION__, "empty FIN-gated stream can be consumed");
}

void gpt_test_binaries_fin_wait_consume_size() {
    _test_case.begin("GPT binaries FIN-gated size consume");

    t_binaries<uint32> bins;
    const uint32 id = 14;
    bins.reserve(id, 0, bin_wait_fin);
    const byte_t data[] = {0x51, 0x52, 0x53, 0x54};

    auto ret = bins.produce(id, 0, data, sizeof(data));
    ret = bins.consume(id, static_cast<size_t>(1));
    _test_case.assert(errorcode_t::more_data == ret, __FUNCTION__, "size consume waits for FIN");

    ret = bins.produce(id, 4, nullptr, 0, bin_set_fin);
    _test_case.assert((errorcode_t::success == ret) && bins.is_ready_to_consume(id), __FUNCTION__, "zero-length FIN completes an already received prefix");

    ret = bins.consume(id, static_cast<size_t>(1));
    _test_case.assert((errorcode_t::success == ret) && bins.is_ready_to_consume(id), __FUNCTION__, "partial consume rebases remaining final range");

    binary_t output;
    ret = bins.consume(id, output);
    _test_case.assert((errorcode_t::success == ret) && (3 == output.size()), __FUNCTION__, "remaining final range is consumable");
}

void gpt_test_binaries_peek_contiguous_prefix() {
    _test_case.begin("GPT binaries non-destructive contiguous prefix");

    t_binaries<uint32> bins;
    const uint32 id = 15;
    bins.reserve(id, 0, bin_wait_fin);
    const byte_t tail[] = {0x63};
    const byte_t head[] = {0x60, 0x61};

    auto ret = bins.produce(id, 3, tail, sizeof(tail));
    ret = bins.produce(id, 0, head, sizeof(head));
    _test_case.assert((errorcode_t::success == ret) && (2 == bins.contiguous_size(id)), __FUNCTION__, "peek exposes only the contiguous prefix before a gap");

    size_t observed = 0;
    auto inspect = [&observed](const binary_t& bin, size_t& cursor) -> return_t {
        observed = bin.size();
        cursor = bin.size();
        return errorcode_t::success;
    };
    ret = bins.peek(id, inspect);
    _test_case.assert((errorcode_t::success == ret) && (2 == observed), __FUNCTION__, "non-destructive peek receives only contiguous bytes");

    const byte_t middle[] = {0x62};
    ret = bins.produce(id, 2, middle, sizeof(middle));
    observed = 0;
    auto resume = [&observed](const binary_t& bin, size_t& cursor) -> return_t {
        observed = bin.size();
        return (2 == cursor && 4 == bin.size()) ? errorcode_t::success : errorcode_t::invalid_parameter;
    };
    ret = bins.peek(id, resume);
    _test_case.assert((errorcode_t::success == ret) && (4 == observed), __FUNCTION__, "peek resumes at its persistent parse cursor after the gap is filled");

    ret = bins.produce(id, 4, nullptr, 0, bin_set_fin);
    _test_case.assert((errorcode_t::success == ret) && bins.is_ready_to_consume(id), __FUNCTION__, "FIN enables consume after the full contiguous range is present");
}

void testcase_gpt_binaries() {
    gpt_test_binaries_produce_sequential();
    gpt_test_binaries_append_status();
    gpt_test_binaries_produce_offset_and_fin();
    gpt_test_binaries_fin_wait_and_shuffled_ranges();
    gpt_test_binaries_blocks_before_fin();
    gpt_test_binaries_fin_wait_one_byte_gap();
    gpt_test_binaries_fin_validation();
    gpt_test_binaries_fin_wait_consume_size();
    gpt_test_binaries_peek_contiguous_prefix();
}
