/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http_dynamic_table.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Shared base implementation for the HPACK and QPACK dynamic header tables.
 *         Tracks indexed entries, pending insertions, capacity, and acknowledgement state.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_COMPRESSION_HTTP2DYNAMICTABLE__
#define __HOTPLACE_SDK_NET_HTTP_COMPRESSION_HTTP2DYNAMICTABLE__

#include <functional>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/net/http/compression/http_header_compression.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   Base interface and storage for an HTTP dynamic header table.
 * @details Concrete HPACK and QPACK tables provide protocol-specific indexing and
 *          control-stream behavior while sharing entry accounting and lookup operations.
 * @sa      hpack_dynamic_table, qpack_dynamic_table
 */
class HOTPLACE_NET_API http_dynamic_table {
   public:
    virtual ~http_dynamic_table();
    /**
     * @brief   for_each
     * @sample
     *          auto lambda = [&](size_t entno, size_t entsize, const std::string& name, const std::string& value) -> void {
     *              _logger->writeln("  - [%3zi](s = %zi) %s: %s", entno, entsize, name.c_str(), value.c_str());
     *          };
     *
     */
    virtual void for_each(std::function<void(size_t, size_t, const std::string&, const std::string&)> f) const;
    virtual void dump(const std::string& desc, std::function<void(const char*, size_t)> f) const;
    /**
     * @brief   compare
     */
    bool operator==(const http_dynamic_table& other);
    bool operator!=(const http_dynamic_table& other);
    /**
     * @brief   match
     * @param[in] flags - (uint32)
     * @param[in] name - (const std::string&)
     * @param[in] value - (const std::string&)
     * @param[out] index - (size_t&)
     * @return  match_result_t
     */
    virtual match_result_t match(uint32 flags, const std::string& name, const std::string& value, size_t& index);
    /**
     * @brief   select
     * @param[in] flags - (uint32)
     * @param[in] index - (size_t)
     * @param[out] name - (std::string&)
     * @param[out] value - (std::string&)
     * @return  error code (see error.hpp)
     */
    virtual return_t select(uint32 flags, size_t index, std::string& name, std::string& value);
    /**
     * @brief   Queue a header field for insertion into the dynamic table.
     * @param[in] name - (const std::string&)
     * @param[in] value - (const std::string&)
     * @return  error code (see error.hpp)
     */
    virtual return_t insert(const std::string& name, const std::string& value);
    /**
     * @brief   Apply queued insertions to the dynamic table.
     */
    virtual return_t commit();
    /**
     * @brief   Evict entries as required by the configured capacity.
     * @return  error code (see error.hpp)
     */
    virtual return_t evict();
    /**
     * @brief   Set the maximum dynamic-table capacity in bytes.
     */
    void set_capacity(size_t capacity);
    size_t get_capacity() const;
    /**
     * @brief   Return the current dynamic-table size in bytes.
     */
    size_t get_tablesize() const;
    /**
     * @brief   entries
     */
    size_t get_entries() const;
    /**
     * @brief   HPACK/QPACK query function
     * @param[in] cmd - (int) see header_compression_cmd_t
     * @param[in] req - (void*)
     * @param[in] reqsize - (size_t)
     * @param[out] resp - (void*)
     * @param[in,out] respsize - (size_t&)
     * @return  error code (see error.hpp)
     */
    virtual return_t query(int cmd, void* req, size_t reqsize, void* resp, size_t& respsize) const;
    /**
     * @brief   type
     * @return  see header_compression_type_t
     */
    uint8 get_type() const;

    void set_debug_hook(std::function<void(trace_category_t, trace_event_t event)> fn);

    void ack();
    void cancel();
    void increment(size_t inc);

   protected:
    http_dynamic_table();

    void set_type(uint8 type);
    size_t dynamic_map_size() const;
    void pick(size_t entry, const std::string& name, std::string& value) const;

    mutable critical_section _lock;
    uint8 _type;  // see header_compression_type_t
    size_t _tablesize;
    size_t _capacity;
    size_t _inserted;
    size_t _dropped;
    size_t _ack;  // qpack

    typedef std::pair<std::string, size_t> table_entry_t;
    typedef std::multimap<std::string, table_entry_t> dynamic_map_t;  // table_entry_t(value, entry)
    typedef std::map<size_t, table_entry_t> dynamic_reversemap_t;     // pair(entry, table_entry_t(name, entry size))
    struct commit_pair {
        std::string name;
        std::string value;
    };
    typedef std::queue<commit_pair> commit_queue_t;

    dynamic_map_t _dynamic_map;
    dynamic_reversemap_t _dynamic_reversemap;
    commit_queue_t _commit_queue;

   private:
    std::function<void(trace_category_t, trace_event_t event)> _hook;
};

}  // namespace net
}  // namespace hotplace

#endif
