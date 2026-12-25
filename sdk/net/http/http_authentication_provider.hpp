/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http_authentication_provider.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Abstract authentication strategy used by the HTTP router to validate a
 *         request and generate an authentication challenge when required.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTPAUTHENTICATIONPROVIDER__
#define __HOTPLACE_SDK_NET_HTTP_HTTPAUTHENTICATIONPROVIDER__

#include <hotplace/sdk/base/system/shared_instance.hpp>
#include <hotplace/sdk/net/http/types.hpp>
#include <string>

namespace hotplace {
namespace net {

/**
 * @brief Compare complete HTTP authentication scheme tokens without ASCII case sensitivity.
 * @details Scheme names are case-insensitive; credential bytes are not part of this comparison.
 */
static inline bool http_authentication_scheme_equal(const std::string& actual, const char* expected) {
    if (nullptr == expected) {
        return false;
    }
    size_t expected_size = 0;
    while (expected[expected_size]) {
        ++expected_size;
    }
    return (actual.size() == expected_size) && (0 == stricmp(actual.c_str(), expected));
}

/**
 * @brief   Base class for HTTP authentication providers.
 * @details try_auth() validates the request through the configured resolver. When
 *          credentials are missing or invalid, request_auth() prepares the challenge
 *          response (typically HTTP 401) for the client.
 * @example
 *          // sketch
 *          bool xxx_provider::try_auth(http_authentication_resolver* resolver, network_session* session, http_request* request,
 *                                                      http_response* response) {
 *              ...
 *              ret_value  = resolver->xxx_authenticate(this, session, request, response);
 *              if (false == ret_value) {
 *                  do not call resolver->request_auth // after request_auth, session data change
 *              }
 *          }
 */
class HOTPLACE_NET_API http_authentication_provider {
   public:
    http_authentication_provider(const std::string& realm);
    virtual ~http_authentication_provider();

    /**
     * @brief   Validate the request credentials using the supplied resolver.
     * @param[in] resolver - (http_authentication_resolver*)
     * @param[in] session - (network_session*)
     * @param[in] request - (http_request*)
     * @param[in] response - (http_response*)
     * @return  error code (see error.hpp)
     */
    virtual bool try_auth(http_authentication_resolver* resolver, network_session* session, http_request* request, http_response* response) = 0;
    /**
     * @brief   Prepare an authentication challenge response for the request.
     * @param[in] session - (network_session*)
     * @param[in] request - (http_request*)
     * @param[in] response - (http_response*)
     * @return  error code (see error.hpp)
     */
    virtual return_t request_auth(network_session* session, http_request* request, http_response* response) = 0;
    /**
     * @brief   Return the challenge value to be placed in the authentication header.
     * @param[in] request - (http_request*)
     */
    virtual std::string get_challenge(http_request* request) const;

    virtual int addref();
    virtual int release();

    /**
     * @brief   Return the authentication realm associated with this provider.
     */
    const std::string& get_realm() const;

   protected:
   private:
    t_shared_reference<http_authentication_provider> _shared;
    std::string _realm;
};

}  // namespace net
}  // namespace hotplace

#endif
