/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   bearer_authentication_provider.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP Bearer-token authentication provider for a configured realm.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_AUTH_BEARERAUTHENTICATIONPROVIDER__
#define __HOTPLACE_SDK_NET_HTTP_AUTH_BEARERAUTHENTICATIONPROVIDER__

#include <hotplace/sdk/net/http/http_authentication_provider.hpp>

namespace hotplace {
namespace net {

/**
 * @brief HTTP Bearer-token authentication provider.
 * @details Validates the complete RFC 6750 Authorization credential syntax before delegating
 *          token validation to the resolver's Bearer credential store or callback.
 * @example
 *          bearer_authentication_provider provider("api");
 *          resolver.get_bearer_credentials("api").add("client-1", "access-token");
 */
class HOTPLACE_NET_API bearer_authentication_provider : public http_authentication_provider {
   public:
    bearer_authentication_provider(const std::string& realm);
    virtual ~bearer_authentication_provider();

    /**
     * @brief   Validate the Bearer token supplied in the Authorization header.
     * @param[in] resolver - (http_authentication_resolver*)
     * @param[in] session - (network_session*)
     * @param[in] request - (http_request*)
     * @param[in] response - (http_response*)
     * @return  error code (see error.hpp)
     */
    virtual bool try_auth(http_authentication_resolver* resolver, network_session* session, http_request* request, http_response* response);
    /**
     * @brief   Prepare a Bearer challenge (400 for malformed syntax, otherwise 401), or preserve an explicit application 4xx policy challenge.
     * @param[in] session - (network_session*)
     * @param[in] request - (http_request*)
     * @param[in] response - (http_response*)
     * @return  error code (see error.hpp)
     */
    virtual return_t request_auth(network_session* session, http_request* request, http_response* response);

    /** @brief Build the Bearer challenge value for the current request. */
    virtual std::string get_challenge(http_request* request) const;
};

}  // namespace net
}  // namespace hotplace

#endif
