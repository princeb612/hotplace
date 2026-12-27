/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   split.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_BASE_STREAM_SPLIT__
#define __HOTPLACE_SDK_BASE_STREAM_SPLIT__

#include <hotplace/sdk/base/stream/types.hpp>

namespace hotplace {
namespace io {

enum splitter_flag_t : uint32 {
    splitter_noalloc = 1 << 0,      // splitter::add(const byte_t*, size_t, ...)
    splitter_new_segment = 1 << 7,  // splitter::run
    splitter_new_group = 1 << 8,    // splitter::run
};

/**
 * @brief Split a binary buffer into fragments.
 * @param[in] stream - (const binary_t&) Input buffer.
 * @param[in] fragment_size - (size_t) Maximum size of each fragment.
 * @param[in] fn - (std::function<void(const byte_t*, size_t, size_t, size_t)>) Callback receiving the data pointer, total input size, fragment offset, and fragment
 * length.
 * @return Error code (see error.hpp); invalid_parameter is returned when fragment_size is zero or fn is null.
 */
HOTPLACE_BASE_API return_t split(const binary_t& stream, size_t fragment_size, std::function<void(const byte_t*, size_t, size_t, size_t)> fn);
/**
 * @brief Split a byte buffer into fragments.
 * @param[in] stream - (const byte_t*) Input buffer.
 * @param[in] size - (size_t) Number of input bytes.
 * @param[in] fragment_size - (size_t) Maximum size of each fragment.
 * @param[in] fn - (std::function<void(const byte_t*, size_t, size_t, size_t)>) Callback receiving the data pointer, total input size, fragment offset, and fragment
 * length.
 * @return Error code (see error.hpp); invalid_parameter is returned when a non-empty input has a null pointer, fragment_size is zero, or fn is null.
 */
HOTPLACE_BASE_API return_t split(const byte_t* stream, size_t size, size_t fragment_size, std::function<void(const byte_t*, size_t, size_t, size_t)> fn);
/**
 * @brief Split a binary buffer into fragments, accounting for a prefix already supplied by the previous buffer.
 * @param[in] stream - (const binary_t&) Input buffer.
 * @param[in] fragment_size - (size_t) Maximum combined fragment size.
 * @param[in] pre - (size_t) Number of prefix bytes already supplied by the previous buffer; the first fragment contains fragment_size - pre new bytes.
 * @param[in] fn - (std::function<void(const byte_t*, size_t, size_t, size_t)>) Callback receiving the data pointer, total input size, fragment offset, and fragment
 * length.
 * @return Error code (see error.hpp); invalid_parameter is returned when fragment_size is zero or fn is null.
 */
HOTPLACE_BASE_API return_t split(const binary_t& stream, size_t fragment_size, size_t pre, std::function<void(const byte_t*, size_t, size_t, size_t)> fn);
/**
 * @brief Split a byte buffer into fragments, accounting for a prefix already supplied by the previous buffer.
 * @param[in] stream - (const byte_t*) Input buffer.
 * @param[in] size - (size_t) Number of input bytes.
 * @param[in] fragment_size - (size_t) Maximum combined fragment size.
 * @param[in] pre - (size_t) Number of prefix bytes already supplied by the previous buffer; must be less than fragment_size.
 * @param[in] fn - (std::function<void(const byte_t*, size_t, size_t, size_t)>) Callback receiving the data pointer, total input size, fragment offset, and fragment
 * length.
 * @return Error code (see error.hpp); invalid_parameter is returned when a non-empty input has a null pointer, fragment_size is zero, or fn is null.
 */
HOTPLACE_BASE_API return_t split(const byte_t* stream, size_t size, size_t fragment_size, size_t pre, std::function<void(const byte_t*, size_t, size_t, size_t)> fn);

}  // namespace io
}  // namespace hotplace

#endif
