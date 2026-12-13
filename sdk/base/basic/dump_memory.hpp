/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   dump_memory.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 * 2006.02.17   Soo Han, Kim        codename.hush
 * 2009.07.22   Soo Han, Kim        codename.merlin
 *
 */

#ifndef __HOTPLACE_SDK_BASE_BASIC_DUMPMEMORY__
#define __HOTPLACE_SDK_BASE_BASIC_DUMPMEMORY__

#include <hotplace/sdk/base/basic/types.hpp>
#include <hotplace/sdk/base/stream/types.hpp>
#include <string>

namespace hotplace {

/**
 * @brief dump memory
 * @example
 *  const char* data = "hello world";
 *
 *  basic_stream bs;
 *  dump_memory ((byte_t*) data, strlen (data), &bs, 16, 0, 0x0, dump_memory_flag_t::header);
 *  std::cout << bs << std::endl;
 */

enum dump_memory_flag_t : uint8 {
    dump_header = (1 << 0),
    dump_notrunc = (1 << 1),
    dump_empty = (1 << 2),
    dump_nolf = (1 << 3),  // beautify (no final line feed)
};

/**
 * @brief   dump memory
 * @param[in] dump_address - (const byte_t*)
 * @param[in] dump_size - (size_t)
 * @param[out] stream_object - (stream_t*)
 * @param[in] hex_part - (unsigned optional)
 * @param[in] indent - (unsigned optional)
 * @param[in] rebase - (size_t optional)
 * @param[in] flags - (int optional)
 */
HOTPLACE_BASE_API return_t dump_memory(const byte_t* dump_address, size_t dump_size, stream_t* stream_object, unsigned hex_part = 16, unsigned indent = 0,
                                       size_t rebase = 0x0, int flags = 0);
/**
 * @brief   dump memory
 * @param[in] data - (const char*)
 * @param[out] stream_object - (stream_t*)
 * @param[in] hex_part - (unsigned optional)
 * @param[in] indent - (unsigned optional)
 * @param[in] rebase - (size_t optional)
 * @param[in] flags - (int optional)
 */
HOTPLACE_BASE_API return_t dump_memory(const char* data, stream_t* stream_object, unsigned hex_part = 16, unsigned indent = 0, size_t rebase = 0x0, int flags = 0);
/**
 * @brief   dump memory
 * @param[in] data - (const std::string&)
 * @param[out] stream_object - (stream_t*)
 * @param[in] hex_part - (unsigned optional)
 * @param[in] indent - (unsigned optional)
 * @param[in] rebase - (size_t optional)
 * @param[in] flags - (int optional)
 */
HOTPLACE_BASE_API return_t dump_memory(const std::string& data, stream_t* stream_object, unsigned hex_part = 16, unsigned indent = 0, size_t rebase = 0x0, int flags = 0);
/**
 * @brief   dump memory
 * @param[in] data - (const binary_t&)
 * @param[out] stream_object - (stream_t*)
 * @param[in] hex_part - (unsigned optional)
 * @param[in] indent - (unsigned optional)
 * @param[in] rebase - (size_t optional)
 * @param[in] flags - (int optional)
 */
HOTPLACE_BASE_API return_t dump_memory(const binary_t& data, stream_t* stream_object, unsigned hex_part = 16, unsigned indent = 0, size_t rebase = 0x0, int flags = 0);
/**
 * @brief   dump memory
 * @param[in] data - (const basic_stream&)
 * @param[out] stream_object - (stream_t*)
 * @param[in] hex_part - (unsigned optional)
 * @param[in] indent - (unsigned optional)
 * @param[in] rebase - (size_t optional)
 * @param[in] flags - (int optional)
 */
HOTPLACE_BASE_API return_t dump_memory(const basic_stream& data, stream_t* stream_object, unsigned hex_part = 16, unsigned indent = 0, size_t rebase = 0x0,
                                       int flags = 0);
/**
 * @brief   dump memory
 * @param[in] vt - (const variant_t&)
 * @param[out] stream_object - (stream_t*)
 * @param[in] hex_part - (unsigned optional)
 * @param[in] indent - (unsigned optional)
 * @param[in] rebase - (size_t optional)
 * @param[in] flags - (int optional)
 */
HOTPLACE_BASE_API return_t dump_memory(const variant_t& vt, stream_t* stream_object, unsigned hex_part = 16, unsigned indent = 0, size_t rebase = 0x0, int flags = 0);

}  // namespace hotplace

#endif
