/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   types.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_BASE_BASIC_TYPES__
#define __HOTPLACE_SDK_BASE_BASIC_TYPES__

#include <hotplace/sdk/base/ascii.hpp>
#include <hotplace/sdk/base/callback.hpp>
#include <hotplace/sdk/base/charset.hpp>
#include <hotplace/sdk/base/error.hpp>
#include <hotplace/sdk/base/inline.hpp>
#include <hotplace/sdk/base/stream.hpp>
#include <hotplace/sdk/base/syntax.hpp>
#include <hotplace/sdk/base/trace.hpp>
#include <hotplace/sdk/base/types.hpp>

namespace hotplace {

// for_each resources
enum class resource_type_t : uint32 {
    token_type_symbol = 0,
    token_type_basic = 1,
    token_type_asn1 = 2,
    // ...
};

class http_huffman_coding;
class huffman_coding;
class valist;
struct variant_t;
class variant;

}  // namespace hotplace

#endif
