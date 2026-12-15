/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_http2_push_promise.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/2 PUSH_PROMISE frame-level HPACK field preservation tests.
 */

#include <hotplace/test/testcase/net/sample.hpp>
#include <vector>

void test_http2_push_promise_repeated_fields() {
    _test_case.begin("HTTP/2 PUSH_PROMISE repeated field lines");

    http_header promised_request;
    promised_request.set_version(2)
        .add(":method", "GET")
        .add(":scheme", "https")
        .add(":path", "/promised")
        .add(":authority", "example.com")
        .append("x-repeat", "one")
        .append("x-repeat", "two");

    hpack_dynamic_table encode_table;
    http2_frame_push_promise outgoing;
    outgoing.set_hpack_dyntable(&encode_table).set_flags(h2_flag_end_headers).set_stream_id(5);
    binary_t fragment;
    return_t ret = outgoing.write_compressed_header(&promised_request, fragment);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "encode promised-request field block");
    _test_case.assert(false == fragment.empty(), __FUNCTION__, "encode non-empty promised-request field block");
    outgoing.set_fragment(fragment);

    binary_t wire;
    ret = outgoing.write(wire);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "serialize PUSH_PROMISE frame");
    _test_case.assert(13 <= wire.size(), __FUNCTION__, "frame contains promised stream identifier");

    if (13 <= wire.size()) {
        // The frame API currently exposes the compressed fragment but not a promised-ID setter.
        // Set an even server-initiated promised stream ID in the wire payload for this decode test.
        wire[9] = 0;
        wire[10] = 0;
        wire[11] = 0;
        wire[12] = 7;

        hpack_dynamic_table decode_table;
        http2_frame_push_promise incoming;
        incoming.set_hpack_dyntable(&decode_table);

        size_t pos = 0;
        ret = incoming.read(wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "parse PUSH_PROMISE frame");
        _test_case.assert(wire.size() == pos, __FUNCTION__, "consume complete PUSH_PROMISE frame");
        _test_case.assert(h2_frame_t::h2_frame_push_promise == incoming.get_type(), __FUNCTION__, "preserve frame type");
        _test_case.assert(5 == incoming.get_stream_id(), __FUNCTION__, "preserve parent stream identifier");
        _test_case.assert(false == incoming.get_fragment().empty(), __FUNCTION__, "retain compressed promised-request field block");

        std::vector<std::string> repeated;
        incoming.read_compressed_header(incoming.get_fragment(), [&](const std::string& name, const std::string& value) {
            if ("x-repeat" == name) {
                repeated.push_back(value);
            }
        });
        _test_case.assert(2 == repeated.size(), __FUNCTION__, "PUSH_PROMISE field block preserves repeated occurrences");
        if (2 == repeated.size()) {
            _test_case.assert(("one" == repeated[0]) && ("two" == repeated[1]), __FUNCTION__, "PUSH_PROMISE field block preserves occurrence order");
        }
    }
}

void testcase_http2_push_promise() { test_http2_push_promise_repeated_fields(); }
