/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   hpack_dynamic_table.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Per-connection HPACK dynamic header table used by the HTTP/2 encoder
 *         and decoder.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HPACK_HPACKDYNAMICTABLE__
#define __HOTPLACE_SDK_NET_HTTP_HPACK_HPACKDYNAMICTABLE__

#include <hotplace/sdk/net/http/compression/http_dynamic_table.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   HPACK dynamic table state.
 * @details Maintain one table per HTTP/2 connection and coordinate commits with the
 *          corresponding header-block encoder/decoder lifecycle.
 * @sa      hpack_encoder
 */
class HOTPLACE_NET_API hpack_dynamic_table : public http_dynamic_table {
   public:
    hpack_dynamic_table();
    virtual ~hpack_dynamic_table();

    virtual void for_each(std::function<void(size_t, size_t, const std::string&, const std::string&)> f) const;
    virtual void dump(const std::string& desc, std::function<void(const char*, size_t)> f) const;

    /**
     * @brief   Process an HPACK-specific dynamic-table query command.
     * @param[in] cmd - (int) see header_compression_cmd_t
     * @param[in] req - (void*)
     * @param[in] reqsize - (size_t)
     * @param[out] resp - (void*)
     * @param[in,out] respsize - (size_t&)
     * @return  error code (see error.hpp)
     */
    virtual return_t query(int cmd, void* req, size_t reqsize, void* resp, size_t& respsize) const;
};

}  // namespace net
}  // namespace hotplace

#endif
