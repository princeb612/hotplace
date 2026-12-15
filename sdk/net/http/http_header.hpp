/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http_header.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP field collection with case-insensitive lookup and helpers for parsing
 *         authentication-style comma-separated field values.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTPHEADER__
#define __HOTPLACE_SDK_NET_HTTP_HTTPHEADER__

#include <hotplace/sdk/base/nostd/keyvalue.hpp>
#include <hotplace/sdk/net/http/types.hpp>
#include <list>
#include <map>
#include <vector>

namespace hotplace {
namespace net {

/**
 * @brief HTTP header field collection.
 * @details Maintains ordered field lines for request/response serialization. add()
 *          inserts a field only when its name is absent; append() preserves another
 *          occurrence. get() returns the first value and get_all() returns all values.
 * @example
 *          http_header header;
 *          header.add("Content-Type", "application/json");
 *          std::string value = header.get("Content-Type");
 */
class HOTPLACE_NET_API http_header {
   public:
    http_header();
    http_header(const http_header& object);
    http_header(http_header&& object);
    virtual ~http_header();

    /**
     * @brief   Add a named HTTP field only when that name is not already present.
     * @param[in] name - (const std::string&)
     * @param[in] value - (const std::string&)
     * @return  *this
     * @remarks
     *          header.add ("WWW-Authenticate", "Basic realm=\"protected\"");
     */
    http_header& add(const std::string& name, const std::string& value);

    /**
     * @brief   Append another field line with the same name.
     * @details Preserves repeated field-line order. Use this when parsing a wire
     *          message; field-specific combination rules remain the caller's concern.
     */
    http_header& append(const std::string& name, const std::string& value);

    /**
     * @brief   clear
     * @return  *this
     */
    http_header& clear();

    /**
     * @brief   conversion
     * @param[in] value - (const std::string&)
     * @param[out] kv - (skey_value&)
     * @return  error code (see error.hpp)
     * @sample
     *          const char* auth =
     *              "Digest username=\"user\", realm=\"happiness\", nonce=\"b10d9755f22e0cc887d3b195569dca7a\", uri=\"/auth/digest\", "
     *              "response=\"756ae055c932efce3d1f1a38129aab3b\", opaque=\"553c454bedbdc9bb352df88630663669\", qop=auth, nc=00000002, "
     *              "cnonce=\"f3806458ed81c203\"";
     *
     *          http_header::to_keyvalue(auth, kv);
     *          std::string nonce = kv.get("nonce");
     *          std::string uri = kv.get("uri");
     *          std::string response = kv.get("response");
     *          std::string opaque = kv.get("opaque");
     *          std::string qop = kv.get("qop");
     *          std::string nc = kv.get("nc");
     *          std::string cnonce = kv.get("cnonce");
     */
    static return_t to_keyvalue(const std::string& value, skey_value& kv);

    /**
     * @brief   Retrieve the value of a named header field.
     * @param[in] name - (const std::string&)
     * @param[out] value - (std::string&)
     * @return  value
     * @sample
     *          header.get ("Content-Length", conent_length);
     */
    std::string get(const std::string& name, std::string& value) const;
    std::string get(const std::string& name) const;
    /** @brief Retrieve every occurrence of a field, in original field-line order. */
    std::vector<std::string> get_all(const std::string& name) const;
    /**
     * @brief Retrieve a comma-separated field value from repeated field lines.
     * @details Use only for fields whose definition permits list recombination.
     *          Do not use for fields such as Set-Cookie; use get_all() instead.
     */
    std::string get_list_value(const std::string& name) const;
    /**
     * @brief   contains
     * @param[in] name - (const std::string&)
     * @param[in] value - (const std::string&)
     * @sample
     *          header.add("Content-Type", "text/html;charset=UTF-8");
     *          test = header.contains("Content-Type", "text/html");
     */
    bool contains(const std::string& name, const std::string& value) const;
    /**
     * @brief   Retrieve a whitespace-delimited token from a named header field.
     * @param[in] name - (const std::string&)
     * @param[in] index - (unsigned)
     * @param[out] token - (std::string&)
     * @return  token
     * @sample
     *          // Authorization: Bearer 0123-4567-89ab-cdef
     *          header.get ("Authorization", 0, auth_type); // Bearer
     *          header.get ("Authorization", 1, auth_data); // 0123-4567-89ab-cdef
     *          if (auth_type == "Basic") ...
     *          else if (auth_type == "Digest") ...
     */
    const char* get_token(const std::string& name, unsigned index, std::string& token) const;

    /**
     * @brief Serialize all header fields into a string or visit each name/value pair.
     * @param[out] contents - (std::string&)
     * @return error code (see error.hpp)
     */
    return_t get_headers(std::string& contents) const;
    return_t get_headers(std::function<void(const std::string&, const std::string&)> f) const;

    http_header& operator=(const http_header& object);
    http_header& operator=(http_header&& object);

    http_header& set_version(uint8 version);
    uint8 get_version() const;

   protected:
   private:
    typedef std::list<std::string> http_header_list_t;
    typedef std::map<std::string, std::vector<std::string>> http_header_map_t;
    http_header_list_t _names;
    http_header_map_t _headers;
    uint8 _version;
    mutable critical_section _lock;
};

}  // namespace net
}  // namespace hotplace

#endif
