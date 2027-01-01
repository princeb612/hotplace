/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http_response.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP response model supporting parsing, composition, and serialization
 *         for the HTTP protocol versions implemented by this network layer.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTPRESPONSE__
#define __HOTPLACE_SDK_NET_HTTP_HTTPRESPONSE__

#include <hotplace/sdk/base/stream/basic_stream.hpp>  // basic_stream
#include <hotplace/sdk/net/http/http_header.hpp>      // http_header
#include <hotplace/sdk/net/http/http_router.hpp>      // http_router
#include <hotplace/sdk/net/http/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Parsed or caller-composed HTTP response.
 * @details A response may be associated with its originating request and carries
 *          status, headers, and body. HTTP/2 responses retain HPACK and stream metadata.
 * @example
 *          http_response response;
 *          response.compose(200, "text/plain", "ready");
 */
class HOTPLACE_NET_API http_response {
    friend class http_router;

   public:
    http_response();
    http_response(http_request* request);
    http_response(const http_response& object);
    virtual ~http_response();

    /**
     * @brief   Parse a serialized HTTP/1.x response.
     * @param[in] response - (const char*)
     * @param[in] size_response - (size_t)
     * @return  error code (see error.hpp)
     */
    return_t open(const char* response, size_t size_response);
    return_t open(const char* response);
    return_t open(const basic_stream& response);
    return_t open(const std::string& response);
    /**
     * @brief  Clear parsed response state.
     * @return  error code (see error.hpp)
     */
    return_t close();

    /**
     * @brief   Compose a response with the supplied status and optional content.
     */
    http_response& compose(int status_code);
    http_response& compose(int status_code, const char* content_type, const char* content, ...);
    http_response& compose(int status_code, const std::string& content_type, const char* content, ...);
    http_response& compose(int status_code, const std::string& content_type, const binary_t& bin);
    /**
     * @brief   Serialize and send this response through the associated network session.
     * @example
     *          response.get_http_header().clear();
     *          response.compose(200, "text/html", "<html><body>OK</body></html>");
     *          return_t ret = response.respond(session);
     */
    return_t respond(network_session* session);

    http_router* get_http_router();

    /**
     * @brief   Content-Type
     */
    const char* content_type() const;
    /**
     * @brief   content
     */
    const char* content() const;
    /** @brief Return the response body size in bytes. */
    size_t content_size() const;
    /**
     * @brief   status code
     */
    int status_code() const;
    /**
     * @brief   header
     */
    http_header& get_http_header();
    /**
     * @brief   request
     */
    http_request* get_http_request();
    /** @brief Serialize an HTTP/1.x response into a byte stream. */
    http_response& get_response(basic_stream& bs);  // HTTP/1.1
    /** @brief Serialize an HTTP/2 response into its encoded header/body representation. */
    /** Low-level HTTP/2 frame serialization; use respond() for session flow-control scheduling. */
    http_response& get_response_h2(binary_t& bin);  // HTTP/2
    /** Serialize HTTP/2 headers separately from the DATA body for flow-controlled sending. */
    http_response& get_response_h2(binary_t& header_frames, binary_t& body, bool& data_frame);

    virtual std::string get_version_str();

    http_response& operator=(const http_response& object);

    http_response& set_hpack_dyntable(hpack_dynamic_table* session);
    http_response& set_version(uint8 version);
    http_response& set_stream_id(uint32 stream_id);
    hpack_dynamic_table* get_hpack_dyntable();
    uint8 get_version() const;
    uint32 get_stream_id() const;

    void addref();
    void release();

   protected:
    void set_http_router(http_router* router);

    t_shared_reference<http_response> _shared;

   private:
    http_router* _router;
    http_request* _request;
    http_header _header;
    std::string _content_type;
    basic_stream _content;
    int _statuscode;

    hpack_dynamic_table* _dyntable;
    uint8 _version;
    uint32 _stream_id;
};

}  // namespace net
}  // namespace hotplace

#endif
