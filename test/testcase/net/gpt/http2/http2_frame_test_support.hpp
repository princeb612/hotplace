/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_frame_test_support.hpp
 * @desc   Shared test adapter for iterating coalesced HTTP/2 frames through
 *         the production frame builder and concrete frame decoders.
 */

#ifndef __HOTPLACE_TESTCASE_NET_GPT_HTTP2_FRAME_TEST_SUPPORT__
#define __HOTPLACE_TESTCASE_NET_GPT_HTTP2_FRAME_TEST_SUPPORT__

#include <hotplace/test/testcase/net/sample.hpp>

namespace hotplace {
namespace test {
namespace net {
namespace http2 {

template <typename callback_t>
static inline bool for_each_frame(const binary_t& wire, callback_t callback) {
    size_t offset = 0;
    bool valid = true;
    while (offset < wire.size()) {
        const size_t remaining = wire.size() - offset;
        if (remaining < sizeof(http2_frame_header_t)) {
            valid = false;
            break;
        }

        // The production frame reader accepts one frame per call. Extract only
        // the frame boundary here; the production builder/decoder validates and
        // decodes the complete frame header and payload.
        const uint32 payload_size = (static_cast<uint32>(wire[offset]) << 16) | (static_cast<uint32>(wire[offset + 1]) << 8) | static_cast<uint32>(wire[offset + 2]);
        const size_t frame_size = sizeof(http2_frame_header_t) + payload_size;
        if (frame_size > remaining) {
            valid = false;
            break;
        }

        http2_frame_builder builder;
        http2_frame* frame = builder.set(wire[offset + 3]).build();
        if (nullptr == frame) {
            valid = false;
            break;
        }

        size_t frame_pos = 0;
        return_t ret = frame->read(wire.data() + offset, frame_size, frame_pos);
        if ((errorcode_t::success != ret) || (frame_size != frame_pos)) {
            frame->release();
            valid = false;
            break;
        }

        const bool keep_going = callback(frame);
        frame->release();
        if (false == keep_going) {
            valid = false;
            break;
        }

        offset += frame_size;
    }
    return valid && (offset == wire.size());
}

}  // namespace http2
}  // namespace net
}  // namespace test
}  // namespace hotplace

#endif
