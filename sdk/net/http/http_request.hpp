/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http_request.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP request model supporting parsing and composition for the HTTP
 *         protocol versions implemented by this network layer.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTPREQUEST__
#define __HOTPLACE_SDK_NET_HTTP_HTTPREQUEST__

#include <hotplace/sdk/net/http/http_header.hpp>  // http_header
#include <hotplace/sdk/net/http/http_router.hpp>  // http_router
#include <hotplace/sdk/net/http/http_uri.hpp>     // http_uri
#include <hotplace/sdk/net/http/types.hpp>

namespace hotplace {
namespace net {

/** Options controlling HTTP request parsing and composition. */
enum http_request_flag_t {
    http_request_compose = (1 << 0),
};

/**
 * @brief Parsed or caller-composed HTTP request.
 * @details Holds the request method, URI, initial header fields, body, and a
 *          separate trailer-field collection for HTTP/2 request assembly.
 *          HPACK table and stream metadata can be attached by the HTTP/2 session.
 * @example
 *          http_request request;
 *          request.compose(http_method_t::HTTP_GET, "/status");
 *          request.get_http_header().add("Accept", "application/json");
 */
class HOTPLACE_NET_API http_request {
    friend class http_router;

   public:
    http_request();
    http_request(const http_request& object);
    virtual ~http_request();

    /**
     * @brief   Parse a serialized HTTP request.
     * @details The overloads accept a byte range, C string, basic_stream, or std::string.
     * @param[in] request - (const char*)
     * @param[in] size_request - (size_t)
     * @return  error code (see error.hpp)
     */
    return_t open(const char* request, size_t size_request, uint32 flags = 0);
    return_t open(const char* request, uint32 flags = 0);
    return_t open(const basic_stream& request, uint32 flags = 0);
    return_t open(const std::string& request, uint32 flags = 0);
    /**
     * @brief   close
     * @return  error code (see error.hpp)
     */
    return_t close();

    http_router* get_http_router();

    /**
     * @brief   return the http_header object
     */
    http_header& get_http_header();
    /**
     * @brief   Return the HTTP/2 trailer-field collection.
     * @details Trailer fields are kept separate from the initial field section.
     */
    http_header& get_http_trailer();
    /**
     * @brief   return the http_uri object
     */
    http_uri& get_http_uri();
    /**
     * @brief   return the method (GET, POST, ...)
     */
    std::string get_method();
    /**
     * @brief   content
     */
    std::string get_content();

    /**
     * @brief   Compose a request from its method, request target, and optional body.
     * @details The supplied request-target spelling is preserved for serialization;
     *          percent-encoded octets are not decoded in the outbound request line.
     * @param[in] method - (http_method_t)
     * @param[in] uri - (const std::string&)
     * @param[in] body - (const std::string& optional)
     * @example
     *          request.get_http_header()
     *                  .clear()
     *                  .add("User-Agent", "client");
     *          request.compose(http_method_t::HTTP_POST, "/messages", "hello world");
     */
    http_request& compose(http_method_t method, const std::string& uri, const std::string& body = std::string(""));
    /**
     * @brief   Serialize the request into the supplied stream.
     * @param[out] stream - (basic_stream&)
     */
    http_request& get_request(basic_stream& stream);

    std::string get_version_str() const;

    http_request& operator=(const http_request& other);

    /** @brief Append bytes to the request body. */
    http_request& add_content(const char* buf, size_t bufsize);
    /** @brief Append a binary buffer to the request body. */
    http_request& add_content(const binary_t& bin);
    /** @brief Clear the current request body. */
    http_request& clear_content();

    /** @brief Mark that the initial HTTP/2 HEADERS block ended with END_HEADERS. */
    http_request& set_initial_headers_received(bool received);
    /** @brief Whether the initial HTTP/2 HEADERS block has completed. */
    bool has_initial_headers_received() const;

    http_request& set_hpack_dyntable(hpack_dynamic_table* session);
    http_request& set_version(uint8 version);
    http_request& set_stream_id(uint32 stream_id);
    hpack_dynamic_table* get_hpack_dyntable();
    uint8 get_version() const;
    uint32 get_stream_id() const;

    void addref();
    void release();

   protected:
    /**
     * @brief   open
     * @param[in] request - (const char*)
     * @param[in] size_request - (size_t)
     * @param[in] flags - (uint32 optional) reserved
     */
    return_t open_h1(const char* request, size_t size_request, uint32 flags = 0);
    return_t open_h2(const char* request, size_t size_request, uint32 flags = 0);
    /**
     * @brief   open URI
     * @param[in] uri - (const std::string&)
     * @param[in] flags - (uint32 optional)
     */
    return_t open_uri(const std::string& uri, uint32 flags = 0);

    void set_http_router(http_router* router);

    t_shared_reference<http_request> _shared;

   private:
    std::string _method;
    std::string _content;

    http_header _header;
    http_header _trailer;
    http_uri _uri;
    bool _initial_headers_received;

    http_router* _router;
    hpack_dynamic_table* _hpsess;
    uint8 _version;
    uint32 _stream_id;
};

}  // namespace net
}  // namespace hotplace

#endif
