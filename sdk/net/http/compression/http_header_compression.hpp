/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http_header_compression.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Shared HPACK/QPACK field representation codec, including prefixed integer,
 *         string literal, table lookup, and encoder-stream instruction helpers.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_COMPRESSION_HTTPHEADERCOMPRESSION__
#define __HOTPLACE_SDK_NET_HTTP_COMPRESSION_HTTPHEADERCOMPRESSION__

#include <functional>
#include <hotplace/sdk/net/http/compression/types.hpp>
#include <hotplace/sdk/net/http/types.hpp>
#include <queue>

namespace hotplace {
namespace net {

enum http_compression_decode_flag_t {
    qpack_decode_capacity = 1 << 0,              // 0x00000001 capacity
    qpack_decode_field_section_prefix = 1 << 1,  // 0x00000002 ric, base
    qpack_decode_index = 1 << 2,                 // 0x00000004 index, name, value
    qpack_decode_nameref = 1 << 3,               // 0x00000008 index, name, value
    qpack_decode_namevalue = 1 << 4,             // 0x00000010 name, value
    qpack_decode_ack = 1 << 5,                   // 0x00000020 streamid
    qpack_decode_cancel = 1 << 6,                // 0x00000040 streamid
    qpack_decode_dup = 1 << 7,                   // 0x00000080 index, name, value
    qpack_decode_inc = 1 << 8,                   // 0x00000100 inc
};
/** Decoded fields from a QPACK encoder/decoder instruction. */
struct http_compression_decode_t {
    // http_compression_decode_flag_t
    uint32 flags;
    // capacity
    size_t capacity;
    // field section prefix
    size_t ric;
    size_t base;
    // index, nameref, dup
    size_t index;
    // index, nameref, namevalue, dup
    std::string name;
    std::string value;
    // ack, cancel
    uint64 streamid;
    // inc
    size_t inc;

    http_compression_decode_t() : flags(0), capacity(0), ric(0), base(0), index(0), streamid(0), inc(0) {}
    void clear() {
        flags = 0;
        capacity = 0;
        ric = 0;
        base = 0;
        index = 0;
        name.clear();
        value.clear();
        streamid = 0;
        inc = 0;
    }
};

/**
 * @brief   Codec primitives for HPACK and QPACK header compression.
 * @details Use the protocol-specific hpack_encoder or qpack_encoder with the matching
 *          dynamic table. This class supplies shared field, integer, string, and table
 *          operations; it is not a substitute for maintaining per-connection table state.
 * @sa      hpack_encoder
 */
class HOTPLACE_NET_API http_header_compression {
   public:
    http_header_compression();
    virtual ~http_header_compression();

    /**
     * @brief   Encode one header field using the selected static/dynamic table entries.
     * @param[in] dyntable - (http_dynamic_table*) dynamic table
     * @param[out] target - (binary_t&)
     * @param[in] name - (const std::string&)
     * @param[in] value - (const std::string&)
     * @param[in] flags - (uint32 optional) see http_header_compression_flag_t
     * @return  error code (see error.hpp)
     */
    virtual return_t encode(http_dynamic_table* dyntable, binary_t& target, const std::string& name, const std::string& value, uint32 flags = 0);
    /**
     * @brief   Decode one header field from a compressed header block.
     * @param[in] dyntable - (http_dynamic_table*) dynamic table
     * @param[in] source - (const byte_t*)
     * @param[in] size - (size_t)
     * @param[in] pos - (size_t&)
     * @param[in] name - (std::string&)
     * @param[in] value - (std::string&)
     * @param[in] flags - (uint32 optional)
     * @return  error code (see error.hpp)
     */
    virtual return_t decode(http_dynamic_table* dyntable, const byte_t* source, size_t size, size_t& pos, std::string& name, std::string& value, uint32 flags = 0);
    virtual return_t decode(http_dynamic_table* dyntable, const byte_t* source, size_t size, size_t& pos, http_compression_decode_t& item, uint32 flags = 0);
    virtual return_t decode(http_dynamic_table* dyntable, const byte_t* source, size_t size, size_t& pos, std::list<http_compression_decode_t>& kv, uint32 flags = 0);

    /**
     * @brief   Integer Representation
     * @param[out] target - (binary_t&)
     * @param[in] mask - (uint8)
     * @param[in] prefix - (uint8)
     * @param[in] value - (size_t)
     * @return  error code (see error.hpp)
     * @remarks
     *          RFC 7541 5.1.  Integer Representation
     *          RFC 9204 4.1.1.  Prefixed Integers
     *                           QPACK implementations MUST be able to decode integers up to and including 62 bits long.
     */
    return_t encode_int(binary_t& target, uint8 mask, uint8 prefix, size_t value);
    /**
     * @brief   Integer Representation
     * @param[in] p - (const byte_t*)
     * @param[in,out] pos - (size_t&)
     * @param[in] mask - (uint8)
     * @param[in] prefix - (uint8)
     * @param[out] value - (size_t&)
     * @return  error code (see error.hpp)
     * @remarks
     *          RFC 7541 5.1.  Integer Representation
     *          RFC 9204 4.1.1.  Prefixed Integers
     */
    return_t decode_int(const byte_t* p, size_t& pos, uint8 mask, uint8 prefix, size_t& value);

    /**
     * @brief   string literal representation
     * @param[out] target - (binary_t&)
     * @param[in] flags - (uint32)
     * @param[in] value - (const char*)
     * @param[in] size - (size_t)
     * @return  error code (see error.hpp)
     * @remarks
     *          RFC 7541 5.2.  String Literal Representation
     *          RFC 9204 4.1.2.  String Literals
     */
    return_t encode_string(binary_t& target, uint32 flags, const char* value, size_t size);
    return_t encode_string(binary_t& target, uint32 flags, const std::string& value);
    /**
     * @brief   string literal representation
     * @param[in] p - (const byte_t*)
     * @param[in,out] pos - (size_t&)
     * @param[in] flags - (uint8)
     * @param[out] value - (std::string&)
     * @return  error code (see error.hpp)
     * @remarks
     *          RFC 7541 5.2.  String Literal Representation
     *          RFC 9204 4.1.2.  String Literals
     */
    return_t decode_string(const byte_t* p, size_t& pos, uint8 flags, std::string& value);

    /**
     * @brief   name reference
     * @param[in] p - (const byte_t*)
     * @param[in,out] pos - (size_t&)
     * @param[in] flags - (uint8)
     * @param[in] mask - (uint8)
     * @param[in] prefix - (uint8)
     * @param[out] name - (std::string&)
     * @return  error code (see error.hpp)
     */
    return_t decode_name_reference(const byte_t* p, size_t& pos, uint8 flags, uint8 mask, uint8 prefix, std::string& name);

    /**
     * @brief   size of entry
     * @param[in] name - (const std::string&)
     * @param[in] value - (const std::string&)
     * @param[out] size - (size_t&)
     * @return  error code (see error.hpp)
     * @remarks
     *          RFC 7541 4.1.  Calculating Table Size
     *          RFC 9204 3.2.1.  Dynamic Table Size
     */
    static return_t sizeof_entry(const std::string& name, const std::string& value, size_t& size);
    /**
     * @brief   Enable safe masking of the prefix bits used by integer encoding.
     * @param[in] enable - (bool)
     * @return  error code (see error.hpp)
     * @sample
     *          hpack_encoder hp;
     *          binary_t bin;
     *          hp.encode(bin, 0x9f, 5, 32);                 // bad output
     *          hp.safe_mask(true).encode(bin, 0x9f, 5, 32); // overwrite mask 1001 1111 to 1000 0000
     */
    void safe_mask(bool enable);

    /**
     * @brief   match
     * @param[in] static_table - (http_static_table*)
     * @param[in] dyntable - (http_dynamic_table*)
     * @param[in] flags - (uint32)
     * @param[in] name - (const std::string&)
     * @param[in] value - (const std::string&)
     * @param[out] index - (size_t&)
     * @return  match_result_t
     * @remarks select index from table where name = arg(name) and value = arg(value)
     */
    match_result_t matchall(http_static_table* static_table, http_dynamic_table* dyntable, uint32 flags, const std::string& name, const std::string& value,
                            size_t& index);
    /**
     * @brief   select
     * @param[in] static_table - (http_static_table*)
     * @param[in] dyntable - (http_dynamic_table*)
     * @param[in] flags - (uint32)
     * @param[in] index - (size_t)
     * @param[out] name - (std::string&)
     * @param[out] value - (std::string&)
     * @return  error code (see error.hpp)
     * @remarks select name, value from table where index = arg(index)
     */
    return_t selectall(http_static_table* static_table, http_dynamic_table* dyntable, uint32 flags, size_t index, std::string& name, std::string& value);

    virtual return_t set_capacity(http_dynamic_table* dyntable, binary_t& target, uint64 maxsize);
    virtual return_t duplicate(http_dynamic_table* dyntable, binary_t& target, size_t index);
    virtual return_t ack(http_dynamic_table* dyntable, binary_t& target, uint32 streamid);
    virtual return_t cancel(http_dynamic_table* dyntable, binary_t& target, uint32 streamid);
    virtual return_t increment(http_dynamic_table* dyntable, binary_t& target, size_t inc);
    virtual return_t pack(http_dynamic_table* dyntable, binary_t& target, uint32 flags = 0);

   protected:
   private:
    bool _safe_mask;
};

}  // namespace net
}  // namespace hotplace

#endif
