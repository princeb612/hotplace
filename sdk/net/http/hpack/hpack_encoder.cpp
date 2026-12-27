/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   hpack_encoder.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/encoding/http_huffman_coding.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/net/http/compression/http_dynamic_table.hpp>
#include <hotplace/sdk/net/http/hpack/hpack_encoder.hpp>
#include <hotplace/sdk/net/http/hpack/hpack_static_table.hpp>
#include <hotplace/sdk/net/http/http_resource.hpp>
#include <limits>

namespace hotplace {
namespace net {

hpack_encoder::hpack_encoder() : http_header_compression() {}

hpack_encoder::~hpack_encoder() {}

return_t hpack_encoder::encode(http_dynamic_table* dyntable, binary_t& target, const std::string& name, const std::string& value, uint32 flags) {
    return_t ret = errorcode_t::success;
    match_result_t state = match_result_t::not_matched;
    __try2 {
        if (nullptr == dyntable) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        size_t index = 0;

        auto statable = hpack_static_table::get_instance();
        state = matchall(statable, dyntable, 0, name, value, index);  // set flags = 0
        switch (state) {
            case match_result_t::all_matched:
            case match_result_t::all_matched_dynamic:
                encode_index(target, index);
                break;
            case match_result_t::key_matched:
            case match_result_t::key_matched_dynamic:
                encode_indexed_name(target, flags, index, value);
                if (hpack_indexing & flags) {
                    dyntable->insert(name, value);
                    dyntable->commit();
                }
                break;
            default:
                encode_name_value(target, flags, name, value);
                if (hpack_indexing & flags) {
                    dyntable->insert(name, value);
                    dyntable->commit();
                }
                break;
        }
    }
    __finally2 {}
    return ret;
}

return_t hpack_encoder::decode(http_dynamic_table* dyntable, const byte_t* source, size_t size, size_t& pos, std::string& name, std::string& value, uint32 flags) {
    return decode(dyntable, source, size, pos, name, value, flags, nullptr);
}

return_t hpack_encoder::decode(http_dynamic_table* dyntable, const byte_t* source, size_t size, size_t& pos, std::string& name, std::string& value, uint32 flags,
                               bool* size_update) {
    return_t ret = errorcode_t::success;
    const size_t cursor = pos;
    if (size_update) {
        *size_update = false;
    }
    name.clear();
    value.clear();
    __try2 {
        if ((nullptr == dyntable) || (nullptr == source) || (pos >= size)) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        /**
         * RFC 7541 6. Binary Format.
         * Classify the complete high-bit pattern: 0001xxxx is Never Indexed.
         */
        byte_t b = source[pos];
        uint8 mask = 0;
        uint8 prefix = 0;
        uint32 decode_flags = 0;
        bool dynamic_table_size_update = false;
        if (0x80 & b) {
            mask = 0x80;
            prefix = 7;
            decode_flags |= hpack_layout_index;
        } else if (0x40 & b) {
            mask = 0x40;
            prefix = 6;
            decode_flags |= hpack_indexing;
            decode_flags |= (0x3f & b) ? hpack_layout_indexed_name : hpack_layout_name_value;
        } else if ((b & 0xf0) == 0x10) {
            mask = 0x10;
            prefix = 4;
            decode_flags |= hpack_never_indexed;
            decode_flags |= (0x0f & b) ? hpack_layout_indexed_name : hpack_layout_name_value;
        } else if ((b & 0xf0) == 0x00) {
            mask = 0x00;
            prefix = 4;
            decode_flags |= hpack_wo_indexing;
            decode_flags |= (0x0f & b) ? hpack_layout_indexed_name : hpack_layout_name_value;
        } else if ((b & 0xe0) == 0x20) {
            // RFC 7541 6.3: Dynamic Table Size Update (001xxxxx).
            mask = 0x20;
            prefix = 5;
            dynamic_table_size_update = true;
        } else {
            ret = errorcode_t::bad_request;
            __leave2;
        }

        auto decode_integer = [&](uint8 integer_mask, uint8 integer_prefix, size_t& integer) -> return_t {
            if (pos >= size || integer_prefix < 1 || integer_prefix > 8) {
                return errorcode_t::bad_request;
            }
            const size_t prefix_mask = (1u << integer_prefix) - 1;
            uint8 current = source[pos++];
            current &= ~integer_mask;
            integer = current & prefix_mask;
            if (integer < prefix_mask) {
                return errorcode_t::success;
            }

            size_t shift = 0;
            while (pos < size) {
                current = source[pos++];
                const size_t part = current & 0x7f;
                if (shift >= sizeof(size_t) * 8 || part > (std::numeric_limits<size_t>::max() >> shift)) {
                    return errorcode_t::bad_request;
                }
                const size_t addition = part << shift;
                if (integer > std::numeric_limits<size_t>::max() - addition) {
                    return errorcode_t::bad_request;
                }
                integer += addition;
                if (0 == (current & 0x80)) {
                    return errorcode_t::success;
                }
                shift += 7;
                if (shift >= sizeof(size_t) * 8) {
                    return errorcode_t::bad_request;
                }
            }
            return errorcode_t::bad_request;
        };

        if (dynamic_table_size_update) {
            size_t capacity = 0;
            ret = decode_integer(mask, prefix, capacity);
            if (errorcode_t::success != ret) {
                __leave2;
            }
            // The server does not advertise a smaller SETTINGS_HEADER_TABLE_SIZE;
            // RFC 7541's initial maximum therefore remains 4096 octets.
            if (capacity > 4096) {
                ret = errorcode_t::bad_request;
                __leave2;
            }
            dyntable->set_capacity(capacity);
            if (size_update) {
                *size_update = true;
            }
            __leave2;
        }

        auto decode_literal = [&](std::string& output) -> return_t {
            if (pos >= size) {
                return errorcode_t::bad_request;
            }
            const bool huffman = (0x80 & source[pos]) != 0;
            size_t length = 0;
            return_t result = decode_integer(0x80, 7, length);
            if (errorcode_t::success != result) {
                return result;
            }
            if (length > size - pos) {
                return errorcode_t::bad_request;
            }
            if (huffman) {
                basic_stream decoded;
                auto huffman_coding = http_huffman_coding::get_instance();
                result = huffman_coding->decode(decoded, source + pos, length);
                if (errorcode_t::success != result) {
                    return result;
                }
                output.assign(decoded.c_str());
            } else {
                output.assign(reinterpret_cast<const char*>(source + pos), length);
            }
            pos += length;
            return errorcode_t::success;
        };

        auto statable = hpack_static_table::get_instance();
        size_t index = 0;
        size_t unused_index = 0;
        if (hpack_layout_index & decode_flags) {
            ret = decode_integer(mask, prefix, index);
            if (errorcode_t::success != ret) {
                __leave2;
            }
            ret = selectall(statable, dyntable, decode_flags, index, name, value);
            if (errorcode_t::success != ret) {
                __leave2;
            }
        } else if (hpack_layout_indexed_name & decode_flags) {
            ret = decode_integer(mask, prefix, index);
            if (errorcode_t::success != ret) {
                __leave2;
            }
            ret = selectall(statable, dyntable, decode_flags, index, name, value);
            if (errorcode_t::success != ret) {
                __leave2;
            }
            ret = decode_literal(value);
            if (errorcode_t::success != ret) {
                __leave2;
            }
        } else if (hpack_layout_name_value & decode_flags) {
            // The representation octet is consumed by the prefixed integer.
            ret = decode_integer(mask, prefix, index);
            if (errorcode_t::success != ret) {
                __leave2;
            }
            ret = decode_literal(name);
            if (errorcode_t::success != ret) {
                __leave2;
            }
            ret = decode_literal(value);
            if (errorcode_t::success != ret) {
                __leave2;
            }
        } else {
            ret = errorcode_t::bad_request;
            __leave2;
        }

        if (hpack_indexing & decode_flags) {
            auto match = matchall(statable, dyntable, 0, name, value, unused_index);
            switch (match) {
                case all_matched:
                case all_matched_dynamic:
                    break;
                default:
                    dyntable->insert(name, value);
                    break;
            }
        }
    }
    __finally2 {
        if (errorcode_t::success != ret) {
            pos = cursor;
            name.clear();
            value.clear();
        }
    }
    return ret;
}

hpack_encoder& hpack_encoder::encode_header(http_dynamic_table* dyntable, binary_t& target, const std::string& name, const std::string& value, uint32 flags) {
    encode(dyntable, target, name, value, flags);
    return *this;
}

hpack_encoder& hpack_encoder::decode_header(http_dynamic_table* dyntable, const byte_t* source, size_t size, size_t& pos, std::string& name, std::string& value) {
    decode(dyntable, source, size, pos, name, value);
    return *this;
}

hpack_encoder& hpack_encoder::encode_index(binary_t& target, size_t index) {
    // RFC 7541 Figure 5: Indexed Header Field
    //
    //     0   1   2   3   4   5   6   7
    //   +---+---+---+---+---+---+---+---+
    //   | 1 |        Index (7+)         |
    //   +---+---------------------------+

    encode_int(target, 0x80, 7, index);
    return *this;
}

hpack_encoder& hpack_encoder::encode_indexed_name(binary_t& target, uint32 flags, size_t index, const char* value) {
    if (value) {
        encode_indexed_name(target, flags, index, value, strlen(value));
    }
    return *this;
}

hpack_encoder& hpack_encoder::encode_indexed_name(binary_t& target, uint32 flags, size_t index, const char* value, size_t size) {
    __try2 {
        if (nullptr == value) {
            __leave2;
        }

        if (hpack_indexing & flags) {
            // RFC 7541 Figure 6: Literal Header Field with Incremental Indexing -- Indexed Name
            //
            //     0   1   2   3   4   5   6   7
            //   +---+---+---+---+---+---+---+---+
            //   | 0 | 1 |      Index (6+)       |
            //   +---+---+-----------------------+
            encode_int(target, 0x40, 6, index);
        } else if (hpack_wo_indexing & flags) {
            // RFC 7541 Figure 8: Literal Header Field without Indexing -- Indexed Name
            //
            //     0   1   2   3   4   5   6   7
            //   +---+---+---+---+---+---+---+---+
            //   | 0 | 0 | 0 | 0 |  Index (4+)   |
            //   +---+---+-----------------------+
            encode_int(target, 0x00, 4, index);
        } else if (hpack_never_indexed & flags) {
            // RFC 7541 Figure 10: Literal Header Field Never Indexed -- Indexed Name
            //
            //     0   1   2   3   4   5   6   7
            //   +---+---+---+---+---+---+---+---+
            //   | 0 | 0 | 0 | 1 |  Index (4+)   |
            //   +---+---+-----------------------+
            encode_int(target, 0x10, 4, index);
        } else {
            __leave2;
        }

        //   +-------------------------------+
        //   | H |     Value Length (7+)     |
        //   +---+---------------------------+
        //   | Value String (Length octets)  |
        //   +-------------------------------+
        encode_string(target, flags, value, size);
    }
    __finally2 {}
    return *this;
}

hpack_encoder& hpack_encoder::encode_indexed_name(binary_t& target, uint32 flags, size_t index, const std::string& value) {
    encode_indexed_name(target, flags, index, value.c_str(), value.size());
    return *this;
}

hpack_encoder& hpack_encoder::encode_name_value(binary_t& target, uint32 flags, const char* name, const char* value) {
    if (name && value) {
        encode_name_value(target, flags, name, strlen(name), value, strlen(value));
    }
    return *this;
}

hpack_encoder& hpack_encoder::encode_name_value(binary_t& target, uint32 flags, const char* name, size_t namelen, const char* value, size_t valuelen) {
    __try2 {
        if (nullptr == name || nullptr == value) {
            __leave2;
        }

        if (hpack_indexing & flags) {
            // RFC 7541 Figure 7: Literal Header Field with Incremental Indexing -- New Name
            //
            //     0   1   2   3   4   5   6   7
            //   +---+---+---+---+---+---+---+---+
            //   | 0 | 1 |           0           |
            //   +---+---+-----------------------+
            target.insert(target.end(), 0x40);
        } else if (hpack_wo_indexing & flags) {
            // RFC 7541 Figure 9: Literal Header Field without Indexing -- New Name
            //
            //     0   1   2   3   4   5   6   7
            //   +---+---+---+---+---+---+---+---+
            //   | 0 | 0 | 0 | 0 |       0       |
            //   +---+---+-----------------------+
            target.insert(target.end(), 0);
        } else if (hpack_never_indexed & flags) {
            // RFC 7541 Figure 11: Literal Header Field Never Indexed -- New Name
            //
            //     0   1   2   3   4   5   6   7
            //   +---+---+---+---+---+---+---+---+
            //   | 0 | 0 | 0 | 1 |       0       |
            //   +---+---+-----------------------+
            target.insert(target.end(), 0x10);
        } else {
            __leave2;
        }

        //   +---+---------------------------+
        //   | H |     Name Length (7+)      |
        //   +---+---------------------------+
        //   |  Name String (Length octets)  |
        //   +---+---------------------------+
        //   | H |     Value Length (7+)     |
        //   +---+---------------------------+
        //   | Value String (Length octets)  |
        //   +-------------------------------+
        encode_string(target, flags, name, namelen);
        encode_string(target, flags, value, valuelen);
    }
    __finally2 {}
    return *this;
}

hpack_encoder& hpack_encoder::encode_name_value(binary_t& target, uint32 flags, const std::string& name, const std::string& value) {
    encode_name_value(target, flags, name.c_str(), name.size(), value.c_str(), value.size());
    return *this;
}

return_t hpack_encoder::set_capacity(http_dynamic_table* dyntable, binary_t& target, uint64 maxsize) {
    /**
     * RFC 7541 Figure 12: Maximum Dynamic Table Size Change
     *   0   1   2   3   4   5   6   7
     * +---+---+---+---+---+---+---+---+
     * | 0 | 0 | 1 |   Max size (5+)   |
     * +---+---------------------------+
     *
     * RFC 9204 Figure 5: Set Dynamic Table Capacity
     *   0   1   2   3   4   5   6   7
     * +---+---+---+---+---+---+---+---+
     * | 0 | 0 | 1 |   Capacity (5+)   |
     * +---+---+---+-------------------+
     */

    if (dyntable) {
        /**
         * RFC 7541 4.2.  Maximum Table Size
         * RFC 7541 6.3.  Dynamic Table Size Update
         * RFC 9204 5.  Configuration
         *
         * SETTINGS_HEADER_TABLE_SIZE
         * SETTINGS_QPACK_MAX_TABLE_CAPACITY
         */
        dyntable->set_capacity(maxsize);
    }

    return encode_int(target, 0x20, 5, maxsize);
}

}  // namespace net
}  // namespace hotplace
