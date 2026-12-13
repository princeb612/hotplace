/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   cbor_reader.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *  RFC 7049 Concise Binary Object Representation (CBOR)
 *  RFC 8949 Concise Binary Object Representation (CBOR)
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_IO_CBOR_CBORREADER__
#define __HOTPLACE_SDK_IO_CBOR_CBORREADER__

#include <hotplace/sdk/base/system/bignumber.hpp>
#include <hotplace/sdk/io/cbor/cbor.hpp>

namespace hotplace {
namespace io {

/**
 * @brief   parse
 * @example
 *          const char* input = "8301820203820405";
 *          cbor_reader_context_t* handle = nullptr;
 *          ansi_string bs;
 *          binary_t bin;
 *
 *          reader.open (&handle);
 *          reader.parse (handle, input);
 *          reader.publish (handle, &bs);   // diagnostic "[1,[2,3],[4,5]]"
 *          reader.publish (handle, &bin);  // encoded 0x8301820203820405
 *          reader.close (handle);
 *
 *          std::string concise;
 *          base16_encode (bin, concise);   // base16 "8301820203820405"
 */
class HOTPLACE_IO_API cbor_reader {
   public:
    cbor_reader();

    /**
     * @brief   parse
     * @param[out] handle - (cbor_reader_context_t**)
     * @return  error code (see error.hpp)
     */
    return_t open(cbor_reader_context_t** handle);
    /**
     * @brief   parse
     * @param[in] handle - (cbor_reader_context_t*)
     * @return  error code (see error.hpp)
     */
    return_t close(cbor_reader_context_t* handle);
    /**
     * @brief   parse
     * @param[in] handle - (cbor_reader_context_t*)
     * @param[in] expr - (const char*) base16 encoded
     * @return  error code (see error.hpp)
     */
    return_t parse(cbor_reader_context_t* handle, const char* expr);
    /**
     * @brief   parse
     * @param[in] handle - (cbor_reader_context_t*)
     * @param[in] data - (const byte_t*)
     * @param[in] size - (size_t)
     * @return  error code (see error.hpp)
     */
    return_t parse(cbor_reader_context_t* handle, const byte_t* data, size_t size);
    /**
     * @brief   parse
     * @param[in] handle - (cbor_reader_context_t*)
     * @param[in] bin - (const binary_t&) Encoded CBOR input.
     * @return  error code (see error.hpp)
     */
    return_t parse(cbor_reader_context_t* handle, const binary_t& bin);

    /**
     * @brief   publish
     * @param[in] handle - (cbor_reader_context_t*)
     * @param[out] stream - (stream_t*) diagnostic
     * @return  error code (see error.hpp)
     */
    return_t publish(cbor_reader_context_t* handle, stream_t* stream);
    /**
     * @brief   publish
     * @param[in] handle - (cbor_reader_context_t*)
     * @param[out] bin - (binary_t*) cbor
     * @return  error code (see error.hpp)
     */
    return_t publish(cbor_reader_context_t* handle, binary_t* bin);
    /**
     * @brief   publish
     * @param[in] handle - (cbor_reader_context_t*)
     * @param[out] root - (cbor_object**)
     * @return  error code (see error.hpp)
     */
    return_t publish(cbor_reader_context_t* handle, cbor_object** root);

    /**
     * @brief   foreach
     */
    return_t cbor_foreach(cbor_reader_context_t* handle, void (*function)(unsigned, cbor_object*, binary_t*), binary_t* param) const;
    return_t cbor_foreach(cbor_reader_context_t* handle, void (*function)(unsigned, cbor_object*, stream_t*), stream_t* param) const;

   protected:
    return_t clear(cbor_reader_context_t* handle);

    return_t push(cbor_reader_context_t* handle, uint8 type, uint64 data, uint32 flags);
    return_t push(cbor_reader_context_t* handle, uint8 type, const char* data, size_t size, uint32 flags);
    return_t push(cbor_reader_context_t* handle, uint8 type, const byte_t* data, size_t size, uint32 flags);
    return_t push(cbor_reader_context_t* handle, uint8 type, float data, size_t size);
    return_t push(cbor_reader_context_t* handle, uint8 type, double data, size_t size);

    return_t insert(cbor_reader_context_t* handle, cbor_object* objct);

    return_t pop(cbor_reader_context_t* handle, cbor_object* object);
    bool is_capacity_full(cbor_object* object);

   private:
};

/**
 * @brief   parse
 * @param[out] object - (cbor_object**)
 * @param[in] cbor - (const binary_t&)
 * @return  error code (see error.hpp)
 *          no_data if cbor is empty
 * @remarks
 *          1. if(0 == cbor.size()) return
 *          2. if(errorcode_t::no_data == cbor_parse()) return
 */
HOTPLACE_IO_API return_t cbor_parse(cbor_object** object, const binary_t& cbor);

}  // namespace io
}  // namespace hotplace

#endif
