/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_serverpush.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/2 server-push resource map and helpers for emitting PUSH_PROMISE,
 *         response HEADERS, and DATA frames for configured URI relationships.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2SERVERPUSH__
#define __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2SERVERPUSH__

#include <hotplace/sdk/net/http/types.hpp>
#include <map>

namespace hotplace {
namespace net {

/**
 * @brief   HTTP/2 server-push coordinator.
 * @details Configure parent-resource to dependent-resource mappings with add(). When
 *          the peer has enabled push and a request matches a parent URI, the server can
 *          emit promises and then the associated resource responses.
 * @remarks
 *          scenario
 *              request (stream 1 END_HEADERS END_DATA)
 *                  :method: GET
 *                  :path: /index.html
 *              server push
 *                  push_promise (stream 2)
 *                    fragment
 *                      :method: GET
 *                      :path /style.css
 *                  push_promise (stream 3)
 *                    fragment
 *                      :method: GET
 *                      :path /blah.js
 *                  headers (stream 2, END_HEADERS)
 *                      :status: 200
 *                      content-type: text/css
 *                  data (stream 2, END_STREAM)
 *                      ... contents of /style.css ...
 *                  headers (stream 2, END_HEADERS)
 *                      :status: 200
 *                      content-type: application/javascript
 *                  data (stream 3, END_STREAM)
 *                      ... contents of /blah.js ...
 *              response
 *                  headers (stream 1, END_HEADERS)
 *                      :status: 200
 *                      content-type: text/html
 *                  data (stream 1, END_STREAM)
 *                      ... contents of /index.html ...
 *
 *          sketch
 *              server_push.add("/index.html", "/style.css").add("/index.html", "/blah.js");
 *
 *              if (session->get_http2_session()->is_push_enabled()) {
 *                  if (server_push.is_promised(request)) {
 *                      // request for /index.html (stream 1)
 *                      // send  PUSH_PROMISE frame (stream 2, stream 3)
 *                      server_push.push_promise(request, server, session);
 *                      server_push.push(request, server, session);
 *                  }
 *              }
 */
class HOTPLACE_NET_API http2_serverpush {
   public:
    http2_serverpush();

    /**
     * @brief   HTTP/2 Server Push
     */
    http2_serverpush& add(const char* uri, const char* file);
    http2_serverpush& add(const std::string& uri, const std::string& file);

    /**
     * @brief   Count the configured resources promised for this request.
     * @param[in] request - (http_request*)
     * @param[in] server - (http_server*)
     * @return  number of the promised files
     */
    size_t is_promised(http_request* request, http_server* server);

    /**
     * @brief   Emit PUSH_PROMISE frames for the resources associated with the request.
     * @param[in] request - (http_request*)
     * @param[in] server - (http_server*)
     * @param[in] session - (network_session*)
     * @return  error code (see error.hpp)
     */
    return_t push_promise(http_request* request, http_server* server, network_session* session);
    /**
     * @brief   Emit response HEADERS and DATA frames for promised resources.
     * @param[in] request - (http_request*)
     * @param[in] server - (http_server*)
     * @param[in] session - (network_session*)
     * @return  error code (see error.hpp)
     */
    return_t push(http_request* request, http_server* server, network_session* session);

   protected:
    return_t do_push_promise(const std::string& promise, uint32 streamid, http_request* request, http_server* server, network_session* session, binary_t& stream);
    return_t do_push(const std::string& promise, uint32 streamid, http_request* request, http_server* server, network_session* session, http_response* response);

   private:
    typedef std::multimap<std::string, std::string> server_push_map_t;
    critical_section _lock;
    server_push_map_t _server_push_map;
};

}  // namespace net
}  // namespace hotplace

#endif
