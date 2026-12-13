/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   qpack_dynamic_table.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Per-connection QPACK dynamic table, including insertion acknowledgement
 *         and eviction state shared by HTTP/3 header compression.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_QPACK_QPACKDYNAMICTABLE__
#define __HOTPLACE_SDK_NET_HTTP_QPACK_QPACKDYNAMICTABLE__

#include <hotplace/sdk/net/http/compression/http_dynamic_table.hpp>

namespace hotplace {
namespace net {

/**
 * @brief QPACK dynamic table state for an HTTP/3 connection.
 * @details Maintains entries and acknowledgement state used by QPACK field sections
 *          and its encoder/decoder instruction streams. Keep state scoped to a connection.
 */
class HOTPLACE_NET_API qpack_dynamic_table : public http_dynamic_table {
   public:
    qpack_dynamic_table();
    virtual ~qpack_dynamic_table();

    virtual void for_each(std::function<void(size_t, size_t, const std::string&, const std::string&)> f) const;
    virtual void dump(const std::string& desc, std::function<void(const char*, size_t)> f) const;

    /**
     * @brief   Process a QPACK-specific dynamic-table query command.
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
