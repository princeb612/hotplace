/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http_authentication_resolver.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Dispatches HTTP authentication checks to registered Basic, Digest, Bearer,
 *         or custom credential-verification callbacks and credential stores.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTPAUTHENTICATIONRESOLVER__
#define __HOTPLACE_SDK_NET_HTTP_HTTPAUTHENTICATIONRESOLVER__

#include <hotplace/sdk/net/http/auth/basic_credentials.hpp>   // basic_credentials
#include <hotplace/sdk/net/http/auth/bearer_credentials.hpp>  // bearer_credentials
#include <hotplace/sdk/net/http/auth/custom_credentials.hpp>  // custom_credentials
#include <hotplace/sdk/net/http/auth/digest_credentials.hpp>  // digest_credentials
#include <hotplace/sdk/net/http/auth/oauth2_credentials.hpp>  // oauth2_credentials
#include <hotplace/sdk/net/http/types.hpp>
#include <map>

namespace hotplace {
namespace net {

typedef std::function<bool(http_authentication_provider*, network_session*, http_request* request, http_response* response)> authenticate_handler_t;

/**
 * @brief HTTP authentication resolver and credential registry.
 * @details Each resolver callback validates credentials for its authentication scheme.
 *          Credential collections are separated by realm where the scheme requires one.
 * @example
 *          http_authentication_resolver resolver;
 *          resolver.basic_resolver([&resolver](http_authentication_provider* provider, network_session*,
 *                                              http_request*, http_response*) -> bool {
 *              return resolver.get_basic_credentials(provider->get_realm()).verify(provider, "...");
 *          });
 */
class HOTPLACE_NET_API http_authentication_resolver {
   public:
    http_authentication_resolver();

    /**
     * @brief   Invoke the resolver registered for the provider's authentication scheme.
     * @param[in] provider - (http_authentication_provider*)
     * @param[in] session - (network_session*)
     * @param[in] request - (http_request*)
     * @param[in] response - (http_response*)
     * @return True when the provider authenticates the request; false when authentication fails.
     */
    bool resolve(http_authentication_provider* provider, network_session* session, http_request* request, http_response* response);

    /**
     * @brief   Register the callback used to validate Basic credentials.
     * @param[in] resolver - (authenticate_handler_t)
     */
    http_authentication_resolver& basic_resolver(authenticate_handler_t resolver);
    /**
     * @brief   Verify a Basic Authorization credential using the registered callback.
     * @param[in] provider - (http_authentication_provider*)
     * @param[in] session - (network_session*) Session being authenticated.
     * @param[in] request - (http_request*) Request containing the credentials.
     * @param[in] response - (http_response*) Response to populate on failure.
     * @remarks
     *          RFC2617 HTTP Authentication: Basic and Digest Access Authentication
     */
    bool basic_authenticate(http_authentication_provider* provider, network_session* session, http_request* request, http_response* response);
    /**
     * @brief   Register the callback used to validate Digest credentials.
     * @param[in] resolver - (authenticate_handler_t)
     */
    http_authentication_resolver& digest_resolver(authenticate_handler_t resolver);
    /**
     * @brief   Verify a Digest Authorization credential using the registered callback.
     * @param[in] provider - (http_authentication_provider*)
     * @param[in] session - (network_session*) Session being authenticated.
     * @param[in] request - (http_request*) Request containing the credentials.
     * @param[in] response - (http_response*) Response to populate on failure.
     * @remarks
     *          RFC2617 HTTP Authentication: Basic and Digest Access Authentication
     */
    bool digest_authenticate(http_authentication_provider* provider, network_session* session, http_request* request, http_response* response);
    /**
     * @brief   Register the callback used to validate Bearer tokens.
     * @details The callback receives only syntactically valid Bearer credentials. It may add a
     *          WWW-Authenticate error challenge to response. For an insufficient_scope policy
     *          denial, prepare the HTTP 403 response and challenge before returning false; the
     *          Bearer provider preserves that explicit application response.
     * @param[in] resolver - (authenticate_handler_t)
     */
    http_authentication_resolver& bearer_resolver(authenticate_handler_t resolver);
    /**
     * @brief   Verify a Bearer token using the registered callback.
     * @param[in] provider - (http_authentication_provider*)
     * @param[in] session - (network_session*) Session being authenticated.
     * @param[in] request - (http_request*) Request containing the Bearer token.
     * @param[in] response - (http_response*) Response to populate on failure.
     * @remarks
     *          RFC6750 The OAuth 2.0 Authorization Framework: Bearer Token Usage
     */
    bool bearer_authenticate(http_authentication_provider* provider, network_session* session, http_request* request, http_response* response);

    /**
     * @brief   Register the callback used to validate custom credentials.
     * @param[in] resolver - (authenticate_handler_t)
     */
    http_authentication_resolver& custom_resolver(authenticate_handler_t resolver);
    /**
     * @brief   Verify custom credentials using the registered callback.
     * @param[in] provider - (http_authentication_provider*)
     * @param[in] session - (network_session*) Session being authenticated.
     * @param[in] request - (http_request*) Request containing the custom credentials.
     * @param[in] response - (http_response*) Response to populate on failure.
     * @remarks
     *          RFC2617 HTTP Authentication: Basic and Digest Access Authentication
     */
    bool custom_authenticate(http_authentication_provider* provider, network_session* session, http_request* request, http_response* response);

    basic_credentials& get_basic_credentials(const std::string& realm);
    digest_credentials& get_digest_credentials(const std::string& realm);
    bearer_credentials& get_bearer_credentials(const std::string& realm);
    oauth2_credentials& get_oauth2_credentials();
    custom_credentials& get_custom_credentials();

   private:
    authenticate_handler_t _basic_resolver;
    authenticate_handler_t _digest_resolver;
    authenticate_handler_t _bearer_resolver;
    authenticate_handler_t _custom_resolver;

    typedef std::map<std::string, basic_credentials> realm_basic_credentials_t;
    typedef std::map<std::string, digest_credentials> realm_digest_credentials_t;
    typedef std::map<std::string, bearer_credentials> realm_bearer_credentials_t;

    realm_basic_credentials_t _realm_basic_credentials;    // map<realm, credentials>
    realm_digest_credentials_t _realm_digest_credentials;  // map<realm, credentials>
    realm_bearer_credentials_t _realm_bearer_credentials;  // map<realm, credentials>
    oauth2_credentials _oauth2_credentials;
    custom_credentials _custom_credentials;
};

}  // namespace net
}  // namespace hotplace

#endif
