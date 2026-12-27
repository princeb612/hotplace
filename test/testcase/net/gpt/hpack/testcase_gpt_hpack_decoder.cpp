/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_hpack_decoder.cpp
 * @author GPT
 * @desc   Independent HPACK decoder and dynamic-table regression scenarios.
 */

#include <hotplace/test/testcase/net/sample.hpp>

// Scenario: malformed Huffman literals are rejected without publishing partial output.
// Action: decode invalid padding and an EOS-length all-ones suffix into a fresh table.
// Expected: failure, cursor rollback, cleared fields, and no dynamic-table insertion.
void test_hpack_huffman_malformed() {
    _test_case.begin("HPACK rejects malformed Huffman literals transactionally");

    hpack_encoder decoder;
    const byte_t malformed_padding[] = {0x40, 0x01, 'x', 0x81, 0xff};
    const byte_t eos_code[] = {0x40, 0x01, 'x', 0x84, 0xff, 0xff, 0xff, 0xff};
    const byte_t* vectors[] = {malformed_padding, eos_code};
    const size_t sizes[] = {sizeof(malformed_padding), sizeof(eos_code)};
    const char* labels[] = {"eight padding bits", "EOS-length all-ones code"};

    for (size_t i = 0; i < RTL_NUMBER_OF(vectors); ++i) {
        hpack_dynamic_table dyntable;
        size_t pos = 0;
        std::string name = "stale-name";
        std::string value = "stale-value";
        return_t ret = decoder.decode(&dyntable, vectors[i], sizes[i], pos, name, value);

        _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "%s is rejected", labels[i]);
        _test_case.assert(0 == pos, __FUNCTION__, "%s restores the input cursor", labels[i]);
        _test_case.assert(true == name.empty(), __FUNCTION__, "%s clears the decoded name", labels[i]);
        _test_case.assert(true == value.empty(), __FUNCTION__, "%s clears the decoded value", labels[i]);
        _test_case.assert(0 == dyntable.get_entries(), __FUNCTION__, "%s does not commit a dynamic-table entry", labels[i]);
    }
}

// Scenario: malformed integer and string lengths must fail transactionally.
// Action: decode truncated, overflowing, and input-overrunning representations.
// Expected: failure with cursor/output rollback and preservation of pre-existing table state.
void test_hpack_malformed_integer_and_string() {
    _test_case.begin("HPACK rejects truncated and overflowing integer/string lengths");

    hpack_encoder decoder;
    binary_t truncated_integer = {0xff, 0x80};
    binary_t overflowing_integer = {0xff};
    for (size_t i = 0; i < sizeof(size_t) + 2; ++i) {
        overflowing_integer.push_back(0xff);
    }
    binary_t truncated_name_length = {0x00, 0x7f, 0x80};
    binary_t oversized_name_length = {0x00, 0x05, 'x'};
    binary_t truncated_value_length = {0x00, 0x01, 'x', 0x02, 'y'};

    const binary_t* vectors[] = {
        &truncated_integer, &overflowing_integer, &truncated_name_length, &oversized_name_length, &truncated_value_length,
    };
    const char* labels[] = {
        "truncated continuation integer",      "overflowing continuation integer",     "truncated name length integer",
        "name length exceeds remaining input", "value length exceeds remaining input",
    };

    for (size_t i = 0; i < RTL_NUMBER_OF(vectors); ++i) {
        hpack_dynamic_table dyntable;
        dyntable.insert("seed-name", "seed-value");
        dyntable.commit();
        const size_t entries_before = dyntable.get_entries();
        const size_t size_before = dyntable.get_tablesize();
        size_t pos = 0;
        std::string name = "stale-name";
        std::string value = "stale-value";
        return_t ret = decoder.decode(&dyntable, vectors[i]->data(), vectors[i]->size(), pos, name, value);

        _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "%s is rejected", labels[i]);
        _test_case.assert(0 == pos, __FUNCTION__, "%s restores the input cursor", labels[i]);
        _test_case.assert(name.empty(), __FUNCTION__, "%s clears the decoded name", labels[i]);
        _test_case.assert(value.empty(), __FUNCTION__, "%s clears the decoded value", labels[i]);
        _test_case.assert(entries_before == dyntable.get_entries(), __FUNCTION__, "%s preserves dynamic-table entries", labels[i]);
        _test_case.assert(size_before == dyntable.get_tablesize(), __FUNCTION__, "%s preserves dynamic-table size", labels[i]);
    }
}

// Scenario: verify the exact dynamic-table capacity boundary.
// Action: insert entries of 4096 and 4097 octets into an independent table.
// Expected: the exact-capacity entry is retained; the oversized entry empties entries but preserves configured capacity.
void test_hpack_dynamic_table_capacity_boundary() {
    _test_case.begin("HPACK dynamic table capacity boundary and oversized-entry eviction");

    hpack_dynamic_table dyntable;
    const std::string name = "x";
    const std::string exact_capacity_value(4063, 'v');  // 1 + 4063 + 32 == 4096

    dyntable.insert(name, exact_capacity_value);
    return_t ret = dyntable.commit();
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "entry exactly equal to capacity is accepted");
    _test_case.assert(1 == dyntable.get_entries(), __FUNCTION__, "exact-capacity entry is retained");
    _test_case.assert(4096 == dyntable.get_tablesize(), __FUNCTION__, "exact-capacity entry consumes the full table");

    size_t old_index = 0;
    match_result_t match = dyntable.match(hpack_indexing, name, exact_capacity_value, old_index);
    _test_case.assert(match_result_t::all_matched_dynamic == match, __FUNCTION__, "exact-capacity entry has a dynamic index");

    dyntable.insert("y", std::string(4064, 'w'));  // 1 + 4064 + 32 == 4097
    ret = dyntable.commit();
    _test_case.assert(errorcode_t::insufficient == ret, __FUNCTION__, "oversized entry is not inserted");
    _test_case.assert(0 == dyntable.get_entries(), __FUNCTION__, "oversized entry evicts all prior entries");
    _test_case.assert(0 == dyntable.get_tablesize(), __FUNCTION__, "table size is zero after oversized insertion");
    _test_case.assert(4096 == dyntable.get_capacity(), __FUNCTION__, "oversized insertion preserves configured table capacity");

    size_t stale_index = 0;
    match = dyntable.match(hpack_indexing, name, exact_capacity_value, stale_index);
    _test_case.assert(match_result_t::not_matched == match, __FUNCTION__, "evicted entry cannot be matched by value");
    std::string selected_name;
    std::string selected_value;
    ret = dyntable.select(0, old_index, selected_name, selected_value);
    _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "previous dynamic index cannot resolve after eviction");
}

// Scenario: enforce dynamic-table size-update placement and maximum capacity.
// Action: reduce/restore capacity, issue multiple leading updates, then attempt a late, oversized, and truncated update.
// Expected: legal updates apply; invalid updates do not change capacity or cursor state.
void test_hpack_dynamic_table_size_update() {
    _test_case.begin("HPACK dynamic table size updates and header-block placement");

    hpack_encoder decoder;
    hpack_dynamic_table dyntable;
    dyntable.insert("seed-name", std::string(1100, 's'));
    dyntable.commit();

    const byte_t reduce_to_1024[] = {0x3f, 0xe1, 0x07};
    size_t pos = 0;
    bool size_update = false;
    std::string name;
    std::string value;
    return_t ret = decoder.decode(&dyntable, reduce_to_1024, sizeof(reduce_to_1024), pos, name, value, 0, &size_update);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "size update to 1024 is decoded");
    _test_case.assert(true == size_update, __FUNCTION__, "size update is identified as a control representation");
    _test_case.assert(sizeof(reduce_to_1024) == pos, __FUNCTION__, "size update advances the input cursor");
    _test_case.assert(1024 == dyntable.get_capacity(), __FUNCTION__, "size update changes the current capacity");
    _test_case.assert(0 == dyntable.get_entries(), __FUNCTION__, "capacity reduction evicts entries that no longer fit");

    // Multiple updates are permitted before the first header field.
    const byte_t updates_before_field[] = {0x3f, 0xe1, 0x07, 0x3f, 0xe1, 0x0f};
    http2_frame frame;
    frame.set_hpack_dyntable(&dyntable);
    bool field_seen = false;
    auto ignore_field = [](const std::string&, const std::string&) -> void {};
    ret = frame.read_compressed_header(updates_before_field, sizeof(updates_before_field), ignore_field, &field_seen);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "multiple size updates before fields are accepted");
    _test_case.assert(2048 == dyntable.get_capacity(), __FUNCTION__, "last size update determines the capacity");
    _test_case.assert(false == field_seen, __FUNCTION__, "size updates do not mark the first field as seen");

    const byte_t indexed_method[] = {0x82};
    ret = frame.read_compressed_header(indexed_method, sizeof(indexed_method), ignore_field, &field_seen);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "header field is decoded after size updates");
    _test_case.assert(true == field_seen, __FUNCTION__, "header field state is retained");

    // This fragment represents a later CONTINUATION frame in the same block.
    const byte_t late_update[] = {0x3f, 0xe1, 0x07};
    ret = frame.read_compressed_header(late_update, sizeof(late_update), ignore_field, &field_seen);
    _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "size update after a field is rejected across fragments");
    _test_case.assert(2048 == dyntable.get_capacity(), __FUNCTION__, "rejected late update does not change capacity");

    const byte_t restore_to_4096[] = {0x3f, 0xe1, 0x1f};  // 4096
    pos = 0;
    size_update = false;
    ret = decoder.decode(&dyntable, restore_to_4096, sizeof(restore_to_4096), pos, name, value, 0, &size_update);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "size update to the 4096-octet maximum is accepted");
    _test_case.assert(true == size_update, __FUNCTION__, "maximum-size update is identified");
    _test_case.assert(4096 == dyntable.get_capacity(), __FUNCTION__, "capacity can be restored above its current value");

    const byte_t above_maximum[] = {0x3f, 0xe2, 0x1f};  // 4097
    pos = 0;
    size_update = false;
    ret = decoder.decode(&dyntable, above_maximum, sizeof(above_maximum), pos, name, value, 0, &size_update);
    _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "size update above the advertised 4096-octet maximum is rejected");
    _test_case.assert(0 == pos, __FUNCTION__, "rejected oversized update restores the input cursor");
    _test_case.assert(4096 == dyntable.get_capacity(), __FUNCTION__, "rejected oversized update preserves capacity");

    const byte_t truncated_update[] = {0x3f, 0x80};
    pos = 0;
    ret = decoder.decode(&dyntable, truncated_update, sizeof(truncated_update), pos, name, value, 0, &size_update);
    _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "truncated size update is rejected");
    _test_case.assert(0 == pos, __FUNCTION__, "truncated update restores the input cursor");
    _test_case.assert(4096 == dyntable.get_capacity(), __FUNCTION__, "truncated update preserves capacity");
}

// Scenario: expose the most recent result through the fluent HPACK stream.
// Action: decode a malformed integer through the stream interface.
// Expected: decode status is available and reports failure with cursor rollback.
void test_hpack_stream_decode_status() {
    _test_case.begin("HPACK fluent stream exposes decode status");

    hpack_dynamic_table dyntable;
    hpack_stream stream;
    binary_t malformed = {0xff, 0x80};
    size_t pos = 0;
    std::string name;
    std::string value;

    stream.set_dyntable(&dyntable).decode_header(malformed.data(), malformed.size(), pos, name, value);
    _test_case.assert(stream.has_decode_status(), __FUNCTION__, "decode status becomes available");
    _test_case.assert(errorcode_t::bad_request == stream.get_decode_status(), __FUNCTION__, "decode status reports malformed integer");
    _test_case.assert(0 == pos, __FUNCTION__, "failed decode restores cursor");
}

void testcase_gpt_hpack() {
    test_hpack_huffman_malformed();
    test_hpack_malformed_integer_and_string();
    test_hpack_dynamic_table_capacity_boundary();
    test_hpack_dynamic_table_size_update();
    test_hpack_stream_decode_status();
}
