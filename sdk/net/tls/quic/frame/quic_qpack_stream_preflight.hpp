/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_qpack_stream_preflight.hpp
 * @brief  Internal QPACK instruction-boundary checks for HTTP/3 stream input.
 */
#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_QUICQPACKSTREAMPREFLIGHT__
#define __HOTPLACE_SDK_NET_TLS_QUIC_QUICQPACKSTREAMPREFLIGHT__

#include <hotplace/sdk/base/nostd/binary.hpp>
#include <hotplace/sdk/net/http/http3/types.hpp>

namespace hotplace {
namespace net {
namespace detail {

static inline bool qpack_read_prefixed_integer(const binary_t& bin, size_t& pos, uint8 prefix, size_t& value) {
    if ((pos >= bin.size()) || (0 == prefix) || (8 < prefix)) {
        return false;
    }

    const uint64 max_value = (static_cast<uint64>(1) << 62) - 1;
    uint8 mask = static_cast<uint8>((1U << prefix) - 1);
    uint8 first = bin[pos++];
    uint64 decoded = first & mask;
    if (decoded == mask) {
        uint32 shift = 0;
        bool complete = false;
        while (pos < bin.size()) {
            uint8 next = bin[pos++];
            uint64 part = next & 0x7f;
            if ((shift >= 62) || (part > ((max_value - decoded) >> shift))) {
                return false;
            }
            decoded += (part << shift);
            if (0 == (next & 0x80)) {
                complete = true;
                break;
            }
            shift += 7;
        }
        if (false == complete) {
            return false;
        }
    }
    if (decoded > static_cast<uint64>(static_cast<size_t>(-1))) {
        return false;
    }
    value = static_cast<size_t>(decoded);
    return true;
}

static inline bool qpack_read_string_literal(const binary_t& bin, size_t& pos) {
    if (pos >= bin.size()) {
        return false;
    }
    size_t length = 0;
    if (false == qpack_read_prefixed_integer(bin, pos, 7, length)) {
        return false;
    }
    if (length > (bin.size() - pos)) {
        return false;
    }
    pos += length;
    return true;
}

/**
 * @brief Return the end of the complete QPACK instruction prefix.
 * @details The returned offset never includes a partial instruction. Input
 *          position is not modified, so callers can retain an incremental
 *          parse cursor while more stream bytes arrive.
 */
static inline size_t qpack_complete_prefix(const binary_t& bin, size_t pos, uint64 stream_type) {
    size_t cursor = pos;
    while (cursor < bin.size()) {
        size_t next = cursor;
        uint8 instruction = bin[next];
        size_t value = 0;
        bool complete = false;

        if (h3_qpack_encoder_stream == stream_type) {
            if (0x80 & instruction) {
                // Insert With Name Reference: index + value string.
                complete = qpack_read_prefixed_integer(bin, next, 6, value) && qpack_read_string_literal(bin, next);
            } else if (0x40 & instruction) {
                // Insert Without Name Reference: name length + raw name bytes + value string.
                complete = qpack_read_prefixed_integer(bin, next, 5, value);
                if (complete && (value > (bin.size() - next))) {
                    complete = false;
                }
                if (complete) {
                    next += value;
                    complete = qpack_read_string_literal(bin, next);
                }
            } else if (0x20 & instruction) {
                // Set Dynamic Table Capacity.
                complete = qpack_read_prefixed_integer(bin, next, 5, value);
            } else {
                // Duplicate.
                complete = qpack_read_prefixed_integer(bin, next, 5, value);
            }
        } else {
            // Decoder stream: Section Acknowledgment, Stream Cancellation,
            // or Insert Count Increment.
            if (0x80 & instruction) {
                complete = qpack_read_prefixed_integer(bin, next, 7, value);
            } else {
                complete = qpack_read_prefixed_integer(bin, next, 6, value);
            }
        }

        if ((false == complete) || (next <= cursor)) {
            break;
        }
        cursor = next;
    }
    return cursor;
}

}  // namespace detail
}  // namespace net
}  // namespace hotplace

#endif
