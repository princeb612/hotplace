/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   hpack_encoder.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   RFC 7541 HPACK field-block encoder and decoder for HTTP/2 header fields.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HPACK_HPACKENCODER__
#define __HOTPLACE_SDK_NET_HTTP_HPACK_HPACKENCODER__

#include <hotplace/sdk/net/http/compression/http_header_compression.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   HPACK encoder and decoder for HTTP/2.
 * @details Uses the connection's hpack_dynamic_table to resolve and update indexed
 *          fields. The decoder must commit pending dynamic-table updates after the
 *          current header block has been processed.
 */
class HOTPLACE_NET_API hpack_encoder : public http_header_compression {
   public:
    using http_header_compression::decode;

    hpack_encoder();
    virtual ~hpack_encoder();

    /**
     * @brief   Encode one header field into an HPACK block.
     * @param[in] dyntable - (http_dynamic_table*) dynamic table
     * @param[out] target - (binary_t&)
     * @param[in] name - (const std::string&)
     * @param[in] value - (const std::string&)
     * @param[in] flags - (uint32 optional) see http_header_compression_flag_t
     * @return  error code (see error.hpp)
     */
    virtual return_t encode(http_dynamic_table* dyntable, binary_t& target, const std::string& name, const std::string& value, uint32 flags = 0);
    /**
     * @brief   Decode one HPACK representation and advance the block cursor.
     * @param[in] dyntable - (http_dynamic_table*) dynamic table
     * @param[in] source - (const byte_t*)
     * @param[in] size - (size_t)
     * @param[in] pos - (size_t&)
     * @param[in] name - (std::string&)
     * @param[in] value - (std::string&)
     * @param[out] size_update - (bool* optional) true when the representation updates the dynamic table capacity
     * @return  error code (see error.hpp)
     * @sample
     *          pos = 0;
     *          while (pos < streamsize) {
     *              encoder.decode(dyntable, stream, streamsize, pos, name, value, flags);
     *          }
     *          // keep the index until the decoder process is finished
     *          // insert into dynamic table
     *          dyntable->commit();
     */
    virtual return_t decode(http_dynamic_table* dyntable, const byte_t* source, size_t size, size_t& pos, std::string& name, std::string& value, uint32 flags = 0);
    virtual return_t decode(http_dynamic_table* dyntable, const byte_t* source, size_t size, size_t& pos, std::string& name, std::string& value, uint32 flags,
                            bool* size_update);

    /**
     * @brief   encode (header compression)
     * @param[in] dyntable - (http_dynamic_table*) dynamic table
     * @param[out] target - (binary_t&)
     * @param[in] name - (const std::string&)
     * @param[in] value - (const std::string&)
     * @param[in] flags - (uint32 optional) see http_header_compression_flag_t
     */
    hpack_encoder& encode_header(http_dynamic_table* dyntable, binary_t& target, const std::string& name, const std::string& value, uint32 flags = 0);
    /**
     * @brief   decode (header compression)
     * @param[in] dyntable - (http_dynamic_table*) dynamic table
     * @param[in] source - (const byte_t*)
     * @param[in] size - (size_t)
     * @param[in] pos - (size_t&)
     * @param[in] name - (std::string&)
     * @param[in] value - (std::string&)
     */
    hpack_encoder& decode_header(http_dynamic_table* dyntable, const byte_t* source, size_t size, size_t& pos, std::string& name, std::string& value);
    /**
     * @brief   Emit an HPACK dynamic-table size update.
     * @param[in] dyntable - (http_dynamic_table*)
     * @param[out] target - (binary_t&)
     * @param[in] maxsize - (uint64)
     * @return  error code (see error.hpp)
     * @remarks
     *          RFC 7541 6.3.  Dynamic Table Size Update
     *          RFC 9204 4.3.1.  Set Dynamic Table Capacity
     */
    virtual return_t set_capacity(http_dynamic_table* dyntable, binary_t& target, uint64 maxsize);

   protected:
    /**
     * @brief   index
     * @param[out] target - (binary_t&)
     * @param[in] index - (size_t)
     */
    hpack_encoder& encode_index(binary_t& target, size_t index);
    /**
     * @brief   indexed name
     * @param[out] target - (binary_t&)
     * @param[in] flags - (uint32)
     * @param[in] index - (size_t)
     * @param[in] value - (const char*)
     */
    hpack_encoder& encode_indexed_name(binary_t& target, uint32 flags, size_t index, const char* value);
    /**
     * @bried   indexed name
     * @param[out] target - (binary_t&)
     * @param[in] flags - (uint32)
     * @param[in] index - (size_t)
     * @param[in] value - (const char*)
     * @param[in] size - (size_t)
     */
    hpack_encoder& encode_indexed_name(binary_t& target, uint32 flags, size_t index, const char* value, size_t size);
    /**
     * @bried   indexed name
     * @param[out] target - (binary_t&)
     * @param[in] flags - (uint32)
     * @param[in] index - (size_t)
     * @param[in] value - (const std::string&)
     */
    hpack_encoder& encode_indexed_name(binary_t& target, uint32 flags, size_t index, const std::string& value);
    /**
     * @brief   name value
     * @param[out] target - (binary_t&)
     * @param[in] flags - (uint32)
     * @param[in] name - (const char*)
     * @param[in] value - (const char*)
     */
    hpack_encoder& encode_name_value(binary_t& target, uint32 flags, const char* name, const char* value);
    /**
     * @brief   name value
     * @param[out] target - (binary_t&)
     * @param[in] flags - (uint32)
     * @param[in] name - (const char*)
     * @param[in] namelen - (size_t)
     * @param[in] value - (const char*)
     * @param[in] valuelen - (size_t)
     */
    hpack_encoder& encode_name_value(binary_t& target, uint32 flags, const char* name, size_t namelen, const char* value, size_t valuelen);
    /**
     * @brief   name value
     * @param[out] target - (binary_t&)
     * @param[in] flags - (uint32)
     * @param[in] name - (const std::string&)
     * @param[in] value - (const std::string&)
     */
    hpack_encoder& encode_name_value(binary_t& target, uint32 flags, const std::string& name, const std::string& value);
};

}  // namespace net
}  // namespace hotplace

#endif
