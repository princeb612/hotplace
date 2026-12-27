/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http_uri.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Parsed HTTP request-target URI with path and query-string accessors.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTPURI__
#define __HOTPLACE_SDK_NET_HTTP_HTTPURI__

#include <hotplace/sdk/base/nostd/keyvalue.hpp>
#include <hotplace/sdk/base/system/shared_instance.hpp>
#include <hotplace/sdk/net/http/types.hpp>
#include <map>

namespace hotplace {
namespace net {

/**
 * @brief Parsed HTTP URI and query parameters.
 * @details open() separates the URI path from its query string. Query values can
 *          be retrieved individually or accessed as a key/value collection.
 * @example
 *          http_uri uri;
 *          uri.open("/search?q=hotplace&page=2");
 *          std::string query;
 *          uri.query("q", query);
 */
class HOTPLACE_NET_API http_uri {
   public:
    http_uri();
    http_uri(const http_uri& object);
    ~http_uri();

    /**
     * @brief Parse a request-target URI into its path and query components.
     * @param[in] uri - (const std::string&)
     * @return error code (see error.hpp)
     */
    return_t open(const std::string& uri);
    return_t open(const char* uri);
    /**
     * @brief close
     */
    void close();

    /** @brief Replace the query string and refresh the parsed query parameters. */
    return_t set_query(const char* query);
    /** @brief Replace the query string from a std::string. */
    return_t set_query(const std::string& query);

    /**
     * @brief URI
     */
    const char* get_uri() const;
    const char* get_uripath() const;
    const char* get_query() const;
    /**
     * @brief   read a param
     * @param[in] key - (const std::string&)
     * @param[out] value - (std::string&)
     * @return  error code (see error.hpp)
     */
    return_t query(const std::string& key, std::string& value) const;
    /**
     * @brief count of query
     * @remarks
     */
    size_t countof_query() const;
    /** @brief Count occurrences of a parsed query/form parameter name. */
    size_t countof_query(const std::string& key) const;

    /**
     * @brief   Convert a query string into key/value entries.
     * @param[in] value - (const std::string&)
     * @param[out] kv - (skey_value&)
     * @return  error code (see error.hpp)
     * @sample
     *          const char* input = "/resource?client_id=s6BhdRkqt3";
     *          http_uri::to_keyvalue(input, kv);
     *          std::string client_id = kv.get("client_id");
     */
    static return_t to_keyvalue(const std::string& value, skey_value& kv);

    /**
     * @brief   keyvalue of query
     * @example
     *          uri.get_query_keyvalue().foreach(
     *              [&](const std::string& key, const std::string& value, void* param) -> void {
     *                  std::cout << key << " : " << value << std::endl;
     *              }
     *          );
     */
    skey_value& get_query_keyvalue();

    http_uri& operator=(const http_uri& other);

    void addref();
    void release();

   private:
    friend class http_request;

    std::string _uri;
    std::string _uripath;
    std::string _query;
    skey_value _query_kv;
    std::map<std::string, size_t> _query_multiplicity;

    static return_t parse_query(const std::string& value, skey_value& kv, std::map<std::string, size_t>* multiplicity);

    t_shared_reference<http_uri> _shared;
};

}  // namespace net
}  // namespace hotplace

#endif
