/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   types.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Enumerations identifying the header-compression format and table-control
 *         commands shared by the HPACK and QPACK implementations.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_COMPRESSION_TYPES__
#define __HOTPLACE_SDK_NET_HTTP_COMPRESSION_TYPES__

#include <functional>
#include <hotplace/sdk/net/http/types.hpp>
#include <queue>

namespace hotplace {
namespace net {

/** Identifies which HTTP header-compression format a dynamic table implements. */
enum header_compression_type_t {
    header_compression_hpack = 0,
    header_compression_qpack = 1,
};

/** Commands exposed by the HPACK/QPACK dynamic-table query interface. */
enum header_compression_cmd_t {
    hpack_cmd_inserted = 1,
    qpack_cmd_inserted = 1,
    hpack_cmd_dropped = 2,
    qpack_cmd_dropped = 2,
    qpack_cmd_postbase_index = 3,
};

}  // namespace net
}  // namespace hotplace

#endif
