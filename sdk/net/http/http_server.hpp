/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http_server.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP server facade that combines the network event server, socket adapter,
 *         protocol parsers, access control, and request router.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTPSERVER__
#define __HOTPLACE_SDK_NET_HTTP_HTTPSERVER__

#include <hotplace/sdk/net/basic/ipaddr/ipaddr_acl.hpp>  // ipaddr_acl
#include <hotplace/sdk/net/basic/server_socket_adapter.hpp>
#include <hotplace/sdk/net/http/http1/http_protocol.hpp>   // http_protocol
#include <hotplace/sdk/net/http/http2/http2_protocol.hpp>  // http2_protocol
#include <hotplace/sdk/net/http/http_router.hpp>           // http_router
#include <hotplace/sdk/net/http/types.hpp>                 //
#include <hotplace/sdk/net/server/network_server.hpp>      // network_server

namespace hotplace {
namespace net {

enum http_service_t {
    service_http = 0,
    service_https = 1,
    service_http3 = 2,
};

typedef TYPE_CALLBACK_HANDLEREXV http_server_handler_t;

/**
 * @brief   HTTP/HTTPS server facade.
 * @details The server delegates transport creation to its configured server_socket_adapter.
 *          OpenSSL and Trial are alternative adapters; this class coordinates HTTP
 *          protocol handling and does not make either backend the sole Net implementation.
 * @sa      http_server_builder
 */
class HOTPLACE_NET_API http_server {
    friend class http_server_builder;

   public:
    /**
     * @brief Destroy the HTTP server and release its runtime resources.
     * @remarks Destruction performs the same terminal shutdown as stop(). It must run
     *          on an external application thread, never from an accept, event, consumer,
     *          or application callback executed by this server. Serialize destruction
     *          against every other operation on this instance.
     */
    ~http_server();

    /**
     * @brief Start the configured HTTP services and their network event loops.
     * @remarks Serialize this operation against stop(), destruction, and other public
     *          operations on this instance.
     */
    return_t start();
    /**
     * @brief Stop the active HTTP services and release their runtime handles.
     * @details This is terminal shutdown for the configured handles; it delegates to
     *          network_server::close(), which joins the server worker groups.
     * @remarks Call only from an external application thread, never from an accept,
     *          event, consumer, or application callback executed by this server.
     *          Serialize stop() against start(), destruction, and every other public
     *          operation on this instance. Do not use the instance once destruction
     *          begins.
     */
    return_t stop();

    /** @brief Access the underlying network event server. */
    network_server& get_network_server();
    server_conf& get_server_conf();
    skey_value& get_http_conf();

    http_protocol& get_http_protocol();
    http2_protocol& get_http2_protocol();
    /** @brief Access the router used to dispatch parsed HTTP requests. */
    http_router& get_http_router();
    ipaddr_acl& get_ipaddr_acl();

   protected:
    http_server(server_socket_adapter* adapter);

    static return_t accept_handler(socket_t socket, sockaddr_storage_t* client_addr, CALLBACK_CONTROL* control, void* parameter);

    /**
     * @param[in] scheme - (uint32) socket_scheme_tls, socket_scheme_quic
     * @param[in] server_cert - (const std::string&)
     * @param[in] server_key - (const std::string&)
     * @param[in] cipher_suites - (const std::string&)
     * @param[in] verify_peer - (int)
     */
    return_t startup(uint32 scheme, const std::string& server_cert, const std::string& server_key, const std::string& cipher_suites, int verify_peer);
    /**
     * @param[in] scheme - (uint32) socket_scheme_tls, socket_scheme_quic
     */
    return_t shutdown(uint32 scheme);
    /**
     * @brief   startup
     * @param[in] service - (http_service_t)
     * @param[in] family - (uint16)
     * @param[in] port - (uint16)
     * @param[in] handler - (http_server_handler_t)
     * @param[in] user_context - (void* optional)
     */
    return_t startup_server(http_service_t service, uint16 family, uint16 port, http_server_handler_t handler, void* user_context = nullptr);
    /**
     * @brief   shutdown
     */
    return_t shutdown_server();

    void shutdown();

    /**
     * @brief   server handler
     * @param[in] type - (uint32) multiplexer_event_type_t
     * @param[in] data_count - (uint32) 5
     * @param[in] data_array - (void*[]) Array of callback data values.
     *              data_array[0] netsocket_t*
     *              data_array[1] transfered buffer
     *              data_array[2] transfered size
     *              data_array[3] network_session*
     *              data_array[4] http_server*
     * @param[in] callback_control - (CALLBACK_CONTROL*) nullptr
     * @param[in] server_context - (void*) http_server*
     */
    static return_t consume_routine(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* server_context);
    /**
     * @brief   consume
     * @param[in] type - (uint32)
     * @param[in] data_count - (uint32)
     * @param[in] data_array - (void*[]) Array of callback data values.
     * @param[in] callback_control - (CALLBACK_CONTROL*)
     * @param[in] user_context - (void*)
     */
    return_t consume(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* user_context);

    server_socket_adapter* get_server_socket_adapter();

   private:
    network_server _server;
    server_conf _conf;
    skey_value _httpconf;  // t_stringkey_value<std::string>

    server_socket_adapter* _server_socket_adapter;

    // ACL
    ipaddr_acl _acl;

    // HTTP/1.1
    http_protocol _protocol;

    // HTTP/2
    http2_protocol _protocol2;

    // consume handler
    http_server_handler_t _consumer;
    void* _user_context;

    // route
    http_router _router;
    typedef std::list<network_multiplexer_context_t*> http_handles_t;
    http_handles_t _http_handles;
};

}  // namespace net
}  // namespace hotplace

#endif
