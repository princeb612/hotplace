/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http_client.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Synchronous HTTP client facade for URL-based requests and caller-composed
 *         HTTP requests. The client selects a plain or secure transport from the URL.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTPCLIENT__
#define __HOTPLACE_SDK_NET_HTTP_HTTPCLIENT__

#include <hotplace/sdk/io/string/string.hpp>       // url_info_t
#include <hotplace/sdk/net/http/http_request.hpp>  // http_request
#include <hotplace/sdk/net/http/types.hpp>
#include <vector>

namespace hotplace {
namespace net {

enum class http_client_tls_backend_t {
    openssl,
    trial,
};

enum class http_client_stage_t {
    none,
    connect,
    send,
    receive,
    parse,
    complete,
};

/**
 * @brief   Synchronous HTTP client.
 * @details request() performs the connection, request serialization, response read,
 *          and response parsing. HTTPS uses OpenSSL by default; select Trial with the
 *          backend constructor when required. The returned response is reference-counted;
 *          release it after use. close() releases the client's active transport resources.
 * @sample
 *      // sketch
 *
 *      http_client client;
 *      http_response* response = nullptr;
 *      client.request("https://localhost:9000/", &response); // connect, send, read
 *      // Inspect the response before releasing the returned reference.
 *      if (nullptr != response) {
 *          response->release();
 *      }
 *
 *      http_request request;
 *      request.compose(http_method_t::HTTP_GET, "/");
 *      request.get_http_header().add("Accept-Encoding", "gzip, deflate");
 *      client.request(request, &response);
 *      // Inspect the response before releasing the returned reference.
 *      if (nullptr != response) {
 *          response->release();
 *      }
 */
class HOTPLACE_NET_API http_client {
   public:
    http_client();
    explicit http_client(http_client_tls_backend_t tls_backend);
    ~http_client();

    /** @brief Set the default request URL used by subsequent requests. */
    http_client& set_url(const std::string& url);
    /** @brief Set the default URL from a previously parsed URL descriptor. */
    http_client& set_url(const url_info_t& url_info);
    /** @brief Set the transport wait timeout in milliseconds. */
    http_client& set_wto(uint32 milliseconds);
    /** @brief Return the last request operation's error code. */
    return_t get_last_error() const;
    /** @brief Return the stage at which the last request completed or failed. */
    http_client_stage_t get_last_stage() const;
    /**
     * @brief Issue a request to a URL and return a referenced parsed response.
     * @details The URL fragment is not transmitted in the HTTP request-target;
     *          escaped path and query octets retain their original spelling.
     */
    http_client& request(const std::string& url, http_response** response);
    /** @brief Send a caller-composed request using the currently configured URL. */
    http_client& request(http_request& request, http_response** response);
    /** @brief Read bytes from a transport after a 101 or successful CONNECT handoff. Buffered bytes are returned first. */
    return_t read_raw(char* data, size_t size_data, size_t* read_size);
    /** @brief Write bytes to the handed-off TCP or TLS transport. */
    return_t write_raw(const char* data, size_t size_data);
    /** @brief Close and release the active client transport. */
    http_client& close();

   protected:
    client_socket* try_connect();
    static return_t send_all(client_socket* client, const char* data, size_t size_data);

    http_client& do_request_and_response(const url_info_t& url_info, http_request& request, http_response** response);

   private:
    // socket_t _socket;
    client_socket* _client_socket;
    client_socket* _tls_client_socket;
    SSL_CTX* _tlsctx;
    url_info_t _url_info;
    uint32 _wto;
    return_t _last_error;
    http_client_stage_t _last_stage;
    client_socket* _active_client;
    std::vector<char> _raw_pending;
    size_t _raw_pending_offset;
    bool _raw_handoff;
    bool _raw_transport_more;
};

}  // namespace net
}  // namespace hotplace

#endif
