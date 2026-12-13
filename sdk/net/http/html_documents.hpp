/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   html_documents.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Maps URI prefixes to document roots, resolves file extensions to content
 *         types, and loads static document content for HTTP responses.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTMLDOCUMENTS__
#define __HOTPLACE_SDK_NET_HTTP_HTMLDOCUMENTS__

#include <hotplace/sdk/net/http/types.hpp>
#include <map>

namespace hotplace {
namespace net {

/**
 * @brief Static-document service for HTTP responses.
 * @details Configure URI-to-directory mappings and content types, then use compose()
 *          to populate an HTTP response for a matching document. Loaded files may be
 *          cached by the service.
 * @example
 *          html_documents documents("/", "/srv/www");
 *          documents.add_content_type(".html", "text/html")
 *                    .add_content_type(".css", "text/css")
 *                    .set_default_document("index.html");
 */
class HOTPLACE_NET_API html_documents {
   public:
    html_documents();
    html_documents(const std::string& root_uri, const std::string& directory);

    bool test();

    /**
     * @brief   Register a URI prefix and filesystem root for static documents.
     * @example
     *          documents.add_documents_root("/", "/opt/htmldocs/")
     *                   .add_content_type(".html", "text/html")
     *                   .set_default_document("index.html");
     */
    html_documents& add_documents_root(const std::string& root_uri, const std::string& directory);
    html_documents& add_content_type(const std::string& dot_ext, const std::string& content_type);
    html_documents& set_default_document(const std::string& document);

    /**
     * @brief   content-type
     * @sample
     *          std::string content_type;
     *          docs.get_content_type("/", content_type);           // text/html
     *          docs.get_content_type("/style.css", content_type);  // text/css
     *          docs.get_content_type("/index.json", content_type); // text/json
     */
    return_t get_content_type(const std::string& uri, std::string& content_type) const;

    /**
     * @brief   Load the document matching a URI and return its content type and bytes.
     * @param[in] uri - (const std::string&)
     * @param[out] content_type - (std::string&)
     * @param[out] content - (binary_t&)
     */
    return_t load(const std::string& uri, std::string& content_type, binary_t& content);
    /**
     * @brief   loadable
     * @param[in] uri - (const std::string&)
     * @param[out] content_type - (std::string&)
     */
    return_t loadable(const std::string& uri, std::string& content_type) const;
    /**
     * @brief   Load a document and compose it into the supplied HTTP response.
     * @param[in] uri - (const std::string&)
     * @param[out] response - (http_response*)
     */
    return_t compose(const std::string& uri, http_response* response);
    /**
     * @brief   redirect
     * @param[in] uri - (const std::string&)
     * @param[out] local - (std::string&)
     * @return  true/false
     * @remarks
     *          get_html_documents().add_documents_root("/", ".").set_default_document("index.html");
     *          get_html_documents().get_local("/", local); // linux-style (../index.html) or window-style (.\index.html)
     */
    bool get_local(const std::string& uri, std::string& local) const;

   protected:
    return_t search_cache(const std::string& uri, binary_t& content);
    return_t insert_cache(const std::string& uri, binary_t& content);
    return_t loadfile(const std::string& uri, binary_t& content);

   private:
    mutable critical_section _lock;
    std::map<std::string, std::string> _urimap;         // map(uri, directory)
    std::map<std::string, time_t> _timestamp_map;       // store file timestamp
    std::map<std::string, binary_t> _cache_map;         // cache
    std::map<std::string, std::string> _content_types;  // map(ext, content_type)
    std::string _document;
    bool _use;
};

}  // namespace net
}  // namespace hotplace

#endif
