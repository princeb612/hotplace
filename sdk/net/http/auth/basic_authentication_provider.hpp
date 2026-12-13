/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   basic_authentication_provider.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP Basic authentication provider for an authentication realm.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_AUTH_BASICAUTHENTICATIONPROVIDER__
#define __HOTPLACE_SDK_NET_HTTP_AUTH_BASICAUTHENTICATIONPROVIDER__

#include <hotplace/sdk/net/http/http_authentication_provider.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   HTTP Basic authentication provider.
 * @details The client sends a Base64-encoded username/password pair in the Authorization
 *          header. Base64 is an encoding, not encryption; use this provider over HTTPS.
 *          RFC 2617 HTTP Authentication: Basic and Digest Access Authentication
 *
 *          Server
 *              WWW-Authenticate: Basic realm="basic realm"
 *          Client
 *              Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==
 */
class HOTPLACE_NET_API basic_authentication_provider : public http_authentication_provider {
   public:
    basic_authentication_provider(const std::string& realm);
    virtual ~basic_authentication_provider();

    /**
     * @brief   Validate the Authorization header using the Basic credential resolver.
     * @param[in] resolver - (http_authentication_resolver*)
     * @param[in] session - (network_session*)
     * @param[in] request - (http_request*)
     * @param[in] response - (http_response*)
     * @return  error code (see error.hpp)
     */
    virtual bool try_auth(http_authentication_resolver* resolver, network_session* session, http_request* request, http_response* response);
    /**
     * @brief   Issue a WWW-Authenticate Basic challenge for this realm.
     * @param[in] session - (network_session*)
     * @param[in] request - (http_request*)
     * @param[in] response - (http_response*)
     * @return  error code (see error.hpp)
     */
    virtual return_t request_auth(network_session* session, http_request* request, http_response* response);
};

}  // namespace net
}  // namespace hotplace

#endif
