/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http_static_table.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Base interface for the immutable HPACK and QPACK static header tables.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_COMPRESSION_HTTPSTATICTABLE__
#define __HOTPLACE_SDK_NET_HTTP_COMPRESSION_HTTPSTATICTABLE__

#include <hotplace/sdk/net/http/compression/http_header_compression.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   Base interface for an HTTP header-compression static table.
 * @details Concrete HPACK/QPACK tables own the protocol-defined entries. Consumers
 *          should use those concrete table classes rather than instantiate this base.
 * @remarks cannot access directly, use hpack_static_table or qpack_static_table instead
 */
class HOTPLACE_NET_API http_static_table {
   public:
    /**
     * @brief   Find a matching static-table entry for a name/value pair.
     * @param[in] flags - (uint32)
     * @param[in] name - (const std::string&)
     * @param[in] value - (const std::string&)
     * @param[out] index - (size_t&)
     * @return  error code (see error.hpp)
     */
    virtual match_result_t match(uint32 flags, const std::string& name, const std::string& value, size_t& index);
    /**
     * @brief   Retrieve a static-table entry by its protocol-defined index.
     * @param[in] flags - (uint32)
     * @param[in] index - (size_t)
     * @param[out] name - (std::string&)
     * @param[out] value - (std::string&)
     * @return  error code (see error.hpp)
     */
    virtual return_t select(uint32 flags, size_t index, std::string& name, std::string& value);
    /**
     * @brief   size
     * @return  size of static table
     */
    size_t size() const;

   protected:
    http_static_table();

    virtual void load();

   protected:
    typedef std::pair<std::string, size_t> table_entry_t;
    typedef std::multimap<std::string, table_entry_t> static_table_t;
    typedef std::map<size_t, std::pair<std::string, std::string>> static_table_index_t;

    critical_section _lock;
    static_table_t _static_table;
    static_table_index_t _static_table_index;
};

}  // namespace net
}  // namespace hotplace

#endif
