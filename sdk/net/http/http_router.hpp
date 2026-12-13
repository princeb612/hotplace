/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http_router.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   URI-to-handler dispatcher for HTTP requests, including status handlers,
 *         authentication providers, static documents, and HTTP/2 server push.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTPROUTER__
#define __HOTPLACE_SDK_NET_HTTP_HTTPROUTER__

#include <hotplace/sdk/net/http/auth/oauth2.hpp>             // oauth2_provider
#include <hotplace/sdk/net/http/html_documents.hpp>          // html_documents
#include <hotplace/sdk/net/http/http2/http2_serverpush.hpp>  // http2_serverpush
#include <hotplace/sdk/net/http/http_authentication_provider.hpp>
#include <hotplace/sdk/net/http/http_authentication_resolver.hpp>  // http_authentication_resolver
#include <hotplace/sdk/net/http/types.hpp>
#include <map>

namespace hotplace {
namespace net {

typedef void (*http_request_handler_t)(network_session*, http_request*, http_response*, http_router*);
typedef std::function<void(network_session*, http_request*, http_response*, http_router*)> http_request_function_t;

/**
 * @brief HTTP request router.
 * @details Register URI handlers with add(uri, handler), then pass parsed requests
 *          to route(). A status-code handler can be registered as a fallback for
 *          responses such as 404 Not Found.
 * @example
 *          http_router router;
 *          router.add("/health", [](network_session*, http_request*, http_response* response, http_router*) {
 *              response->compose(200, "text/plain", "ok");
 *          });
 */
class HOTPLACE_NET_API http_router {
    friend class http_server;  // set_owner
   public:
    http_router();
    ~http_router();

    /**
     * @brief   Register a handler for a URI, optionally guarded by an authentication provider.
     */
    http_router& add(const char* uri, http_request_handler_t handler, http_authentication_provider* auth_provider = nullptr, bool upref = false);
    http_router& add(const char* uri, http_request_function_t handler, http_authentication_provider* auth_provider = nullptr, bool upref = false);
    http_router& add(const std::string& uri, http_request_handler_t handler, http_authentication_provider* auth_provider = nullptr, bool upref = false);
    http_router& add(const std::string& uri, http_request_function_t handler, http_authentication_provider* auth_provider = nullptr, bool upref = false);
    /**
     * @brief   Register a handler for a response status code.
     * @example
     *          router.add(404, [](network_session*, http_request*, http_response* response, http_router*) -> void {
     *              response->compose(404, "text/html", "<html><body>404 Not Found</body></html>");
     *          });
     */
    http_router& add(int status_code, http_request_handler_t handler);
    http_router& add(int status_code, http_request_function_t handler);

    /**
     * @brief   Resolve and invoke the handler for a parsed request.
     * @param[in] session - (network_session*)
     * @param[in] request - (http_request*)
     * @param[in] response - (http_response*)
     */
    return_t route(network_session* session, http_request* request, http_response* response);
    /**
     * @brief   default handler (404 Not Found)
     */
    static void status404_handler(network_session* session, http_request* request, http_response* response, http_router* router);
    /**
     * @brief   resolver
     */
    http_authentication_resolver& get_authenticate_resolver();

    /** @brief Access the static-document service associated with this router. */
    html_documents& get_html_documents();

    /** @brief Access the OAuth 2.0 provider used by registered authentication flows. */
    oauth2_provider& get_oauth2_provider();

    http2_serverpush& get_http2_serverpush();

    http_server* get_http_server();

   protected:
    /**
     * @brief   http_authentication_provider
     * @param[in] request - (http_request*)
     * @param[in] response - (http_response*)
     * @param[out] provider - (http_authentication_provider**)
     * @return True when a provider is registered for the request URI and stored in provider; false otherwise.
     */
    bool get_auth_provider(http_request* request, http_response* response, http_authentication_provider** provider) const;

    void set_owner(http_server* server);

   private:
    void clear();

    typedef struct _http_router_t {
        http_request_handler_t handler;
        http_request_function_t stdfunc;

        _http_router_t() : handler(nullptr), stdfunc(nullptr) {}
    } http_router_t;
    typedef std::map<std::string, http_router_t> handler_map_t;
    typedef std::map<int, http_router_t> status_handler_map_t;
    typedef std::map<std::string, http_authentication_provider*> authenticate_map_t;

    mutable critical_section _lock;
    handler_map_t _handler_map;
    status_handler_map_t _status_handler_map;
    authenticate_map_t _authenticate_map;
    http_authentication_resolver _resolver;
    oauth2_provider _oauth2;
    html_documents _http_documents;
    http2_serverpush _http2_serverpush;
    http_server* _http_server;
};

}  // namespace net
}  // namespace hotplace

#endif
