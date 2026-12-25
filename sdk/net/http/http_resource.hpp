/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http_resource.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Lookup tables and names for HTTP status codes, methods, HTTP/2 frames,
 *         HPACK entries, HTTP/3 frames, QPACK entries, settings, and errors.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTPRESOURCE__
#define __HOTPLACE_SDK_NET_HTTP_HTTPRESOURCE__

#include <hotplace/sdk/net/http/types.hpp>
#include <map>

namespace hotplace {
namespace net {

/**
 * @brief HTTP field occurrence policy.
 */
enum class http_header_multiplicity_t : uint8 {
    singleton,
    repeatable,
};

/**
 * internal data structure
 */
struct http_static_table_entry {
    uint32 index;
    const char* name;
    const char* value;
};

/**
 * @brief Shared HTTP protocol resource tables.
 * @details Provides read-only names and static-table entries used by HTTP/1.x,
 *          HTTP/2, and HTTP/3 parsers, serializers, and diagnostics.
 * @example
 *          auto resource = http_resource::get_instance();
 *          std::string method = resource->get_method(http_method_t::HTTP_GET);
 *          std::string status = resource->load(200);
 */
class HOTPLACE_NET_API http_resource {
   public:
    /**
     * @brief   singleton instance
     */
    static http_resource* get_instance();

    /**
     * @brief   Return the reason phrase associated with an HTTP status code.
     * @remarks RFC 2616 HTTP/1.1 6.1.1 Status Code and Reason Phrase
     */
    std::string load(int status);
    /**
     * @brief   Return the textual name of an HTTP method.
     */
    std::string get_method(http_method_t method) const;
    /** Return the duplicate-field policy; unlisted fields are repeatable by default. */
    http_header_multiplicity_t get_header_multiplicity(const std::string& name) const;
    /**
     * @brief   Return the HTTP/2 frame name for a frame type.
     */
    std::string get_h2_frame_name(uint8 type) const;
    /**
     * @brief   Return the textual names of HTTP/2 frame flags.
     */
    std::string get_h2_frame_flag(uint8 flag) const;
    void for_each_h2_frame_flag_names(uint8 type, uint8 flags, std::function<void(uint8, const std::string&)> func) const;

    /**
     * @brief   SETTINGS
     * @remarks RFC 7540 6.5.2.  Defined SETTINGS Parameters
     */
    std::string get_h2_settings_name(uint16 type) const;

    /**
     * @brief   RFC 7541 Appendix A.  Static Table Definition
     */
    void for_each_hpack_static_table(std::function<void(uint32 index, const char* name, const char* value)> func) const;
    size_t sizeof_hpack_static_table_entries() const;
    /**
     * @brief   RFC 9204 Appendix A.  Static Table
     */
    void for_each_qpack_static_table(std::function<void(uint32 index, const char* name, const char* value)> func) const;
    size_t sizeof_qpack_static_table_entries() const;

    std::string get_h2_error_string(uint16 code) const;

    std::string get_h3_stream_name(uint8 type) const;
    std::string get_h3_frame_name(uint64 type) const;
    std::string get_h3_error_string(uint16 code) const;
    std::string get_h3_settings_name(uint64 id) const;

   protected:
    http_resource();
    void load_resources();
    void doload_resources();
    void doload_resources_h1();
    void doload_resources_h2();
    void doload_resources_h3();

   private:
    static http_resource _instance;
    critical_section _lock;
    std::map<int, std::string> _status_codes;
    std::map<http_method_t, std::string> _methods;
    std::map<std::string, http_header_multiplicity_t> _header_multiplicity;
    std::map<uint8, std::string> _h2_frame_names;
    std::map<uint8, std::string> _h2_frame_flags;
    std::map<uint8, std::string> _h2_frame_flags2;
    std::map<uint8, std::string> _h3_stream_names;
    std::map<uint16, std::string> _h2_frame_settings;
    std::map<uint64, std::string> _h3_frame_names;
    std::map<uint32, std::string> _h2_error_codes;
    std::map<uint16, std::string> _h3_error_codes;
    std::map<uint64, std::string> _h3_frame_settings;
};

}  // namespace net
}  // namespace hotplace

#endif
