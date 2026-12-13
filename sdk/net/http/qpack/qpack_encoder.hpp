/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   qpack_encoder.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   RFC 9204 QPACK field-section codec and encoder/decoder instruction handler
 *         used by HTTP/3 connections.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_QPACK_QPACKENCODER__
#define __HOTPLACE_SDK_NET_HTTP_QPACK_QPACKENCODER__

#include <hotplace/sdk/net/http/compression/http_dynamic_table.hpp>
#include <hotplace/sdk/net/http/compression/http_header_compression.hpp>
#include <hotplace/sdk/net/http/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief QPACK encoder and decoder for HTTP/3 field sections and control streams.
 * @details Uses a per-connection qpack_dynamic_table. Encoder-stream instructions,
 *          decoder-stream feedback, and field-section prefixes must be processed in
 *          protocol order by the surrounding HTTP/3 connection.
 */
class HOTPLACE_NET_API qpack_encoder : public http_header_compression {
   public:
    qpack_encoder();
    virtual ~qpack_encoder();

    /**
     * @brief   Encode a header field and produce the required QPACK encoder instructions.
     * @param[in] dyntable - (http_dynamic_table*) dynamic table
     * @param[out] target - (binary_t&)
     * @param[in] name - (const std::string&)
     * @param[in] value - (const std::string&)
     * @param[in] flags - (uint32 optional) see http_header_compression_flag_t
     * @return  error code (see error.hpp)
     * @remarks
     *          RFC 9204 4.3.  Encoder Instructions
     *          RFC 9204 4.3.2.  Insert with Name Reference
     *          RFC 9204 4.3.3.  Insert with Literal Name
     */
    virtual return_t encode(http_dynamic_table* dyntable, binary_t& target, const std::string& name, const std::string& value, uint32 flags = 0);
    /**
     * @brief   Decode the next QPACK instruction or field-section item.
     * @param[in] dyntable - (http_dynamic_table*) dynamic table
     * @param[in] source - (const byte_t*)
     * @param[in] size - (size_t)
     * @param[in] pos - (size_t&)
     * @param[out] item - (http_compression_decode_t&)
     * @param[in] flags - (uint32 optional)
     * @return  error code (see error.hpp)
     * @sample
     *          pos = 0;
     *          while (pos < streamsize) {
     *              encoder.decode(dyntable, stream, streamsize, pos, item, flags);
     *          }
     */
    return_t decode(http_dynamic_table* dyntable, const byte_t* source, size_t size, size_t& pos, http_compression_decode_t& item, uint32 flags = 0);
    return_t decode(http_dynamic_table* dyntable, const byte_t* source, size_t size, size_t& pos, std::list<http_compression_decode_t>& kv, uint32 flags = 0);
    /**
     * @brief   Encode the RFC 9204 dynamic-table capacity instruction.
     * @param[in] dyntable - (http_dynamic_table*)
     * @param[out] target - (binary_t&)
     * @param[in] capacity - (uint64)
     */
    virtual return_t set_capacity(http_dynamic_table* dyntable, binary_t& target, uint64 capacity);
    /**
     * @brief   encode (qpack_indexing flag)
     * @param[in] dyntable - (http_dynamic_table*)
     * @param[out] target - (binary_t&)
     * @param[in] name - (const std::string&)
     * @param[in] value - (const std::string&)
     * @param[in] flags - (uint32 optional)
     * @return  error code (see error.hpp)
     */
    return_t insert(http_dynamic_table* dyntable, binary_t& target, const std::string& name, const std::string& value, uint32 flags = 0);
    /**
     * @brief   Field Section Prefix
     * @param[in] dyntable - (http_dynamic_table*) dynamic table
     * @param[out] target - (binary_t&)
     * @param[in] flags - (uint32 optional)
     * @return  error code (see error.hpp)
     * @remarks
     *          // sketch
     *          qpackenc.encode
     *          qpackenc.encode
     *          qpackenc.pack -> generate the QPACK field section prefix
     */
    return_t pack(http_dynamic_table* dyntable, binary_t& target, uint32 flags = 0);
    return_t unpack(http_dynamic_table* dyntable, const byte_t* source, size_t size, size_t& pos, http_compression_decode_t& item);

    /**
     * @brief   encode (header compression)
     * @param[in] dyntable - (http_dynamic_table*) dynamic table
     * @param[out] target - (binary_t&)
     * @param[in] name - (const std::string&)
     * @param[in] value - (const std::string&)
     * @param[in] flags - (uint32 optional) see http_header_compression_flag_t
     */
    qpack_encoder& encode_header(http_dynamic_table* dyntable, binary_t& target, const std::string& name, const std::string& value, uint32 flags = 0);
    /**
     * @brief   decode (header compression)
     * @param[in] dyntable - (http_dynamic_table*) dynamic table
     * @param[in] source - (const byte_t*)
     * @param[in] size - (size_t)
     * @param[in] pos - (size_t&)
     * @param[out] item - (http_compression_decode_t&)
     */
    qpack_encoder& decode_header(http_dynamic_table* dyntable, const byte_t* source, size_t size, size_t& pos, http_compression_decode_t& item);

    /**
     * @brief   duplicate
     * @param[out] target - (binary_t&)
     * @param[in] index - (size_t)
     * @remarks
     *          RFC 9204 4.3.  Encoder Instructions
     *          RFC 9204 4.3.4.  Duplicate
     */
    virtual return_t duplicate(http_dynamic_table* dyntable, binary_t& target, size_t index);
    /**
     * @brief   ack
     * @param[out] target - (binary_t&)
     * @param[in] streamid - (uint32)
     * @remarks
     *          RFC 9204 4.4.  Decoder Instructions
     *          RFC 9204 4.4.1.  Section Acknowledgment
     */
    virtual return_t ack(http_dynamic_table* dyntable, binary_t& target, uint32 streamid);
    /**
     * @breif   cancel
     * @param[out] target - (binary_t&)
     * @param[in] streamid - (uint32)
     * @remarks
     *          RFC 9204 4.4.  Decoder Instructions
     *          RFC 9204 4.4.2.  Stream Cancellation
     */
    virtual return_t cancel(http_dynamic_table* dyntable, binary_t& target, uint32 streamid);
    /**
     * @breif   increment
     * @param[out] target - (binary_t&)
     * @param[in] inc - (size_t)
     * @return  error code (see error.hpp)
     * @remarks
     *          RFC 9204 4.4.  Decoder Instructions
     *          RFC 9204 4.4.3.  Insert Count Increment
     */
    virtual return_t increment(http_dynamic_table* dyntable, binary_t& target, size_t inc);

   protected:
    /**
     * @brief   index
     * @param[out] target - (binary_t&)
     * @param[in] flags - (uint32) see http_header_compression_flag_t
     * @param[in] index - (size_t)
     */
    qpack_encoder& encode_index(binary_t& target, uint32 flags, size_t index);
    /**
     * @breif   name reference
     * @param[in] dyntable - (http_dynamic_table*)
     * @param[out] target - (binary_t&)
     * @param[in] flags - (uint32) see http_header_compression_flag_t
     * @param[in] index - (size_t)
     * @param[in] value - (const std::string&)
     */
    qpack_encoder& encode_name_reference(http_dynamic_table* dyntable, binary_t& target, uint32 flags, size_t index, const std::string& value);
    /**
     * @breif   name reference
     * @param[in] dyntable - (http_dynamic_table*)
     * @param[out] target - (binary_t&)
     * @param[in] flags - (uint32) see http_header_compression_flag_t
     * @param[in] name - (const std::string&)
     * @param[in] value - (const std::string&)
     */
    qpack_encoder& encode_name_value(http_dynamic_table* dyntable, binary_t& target, uint32 flags, const std::string& name, const std::string& value);

    return_t decode_encoder_stream(http_dynamic_table* dyntable, const byte_t* source, size_t size, size_t& pos, http_compression_decode_t& item, uint32 flags = 0);
    return_t decode_decoder_stream(http_dynamic_table* dyntable, const byte_t* source, size_t size, size_t& pos, http_compression_decode_t& item, uint32 flags = 0);
    return_t decode_http3_header(http_dynamic_table* dyntable, const byte_t* source, size_t size, size_t& pos, http_compression_decode_t& item, uint32 flags = 0);
};

/**
 * @brief   Field Section Prefix
 * @param[in] capacity - (size_t)
 * @param[in] ric - (size_t)
 * @param[in] base - (size_t)
 * @param[out] eic - (size_t&)
 * @param[out] sign - (bool&)
 * @param[out] deltabase - (size_t&)
 * @return  error code (see error.hpp)
 */
return_t qpack_ric2eic(size_t capacity, size_t ric, size_t base, size_t& eic, bool& sign, size_t& deltabase);
/**
 * @brief   Field Section Prefix (reconstruct)
 * @param[in] capacity - (size_t)
 * @param[in] tni - (size_t) total number of inserts
 * @param[in] eic - (size_t)
 * @param[in] sign - (bool)
 * @param[in] deltabase - (size_t)
 * @param[out] ric - (size_t&)
 * @param[out] base - (size_t&)
 * @return  error code (see error.hpp)
 */
return_t qpack_eic2ric(size_t capacity, size_t tni, size_t eic, bool sign, size_t deltabase, size_t& ric, size_t& base);

}  // namespace net
}  // namespace hotplace

#endif
