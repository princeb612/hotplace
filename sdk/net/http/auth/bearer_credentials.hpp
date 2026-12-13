/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   bearer_credentials.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Thread-safe mapping of Bearer access tokens to client identifiers.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_AUTH_BEARERCREDENTIALS__
#define __HOTPLACE_SDK_NET_HTTP_AUTH_BEARERCREDENTIALS__

#include <hotplace/sdk/base/system/critical_section.hpp>
#include <map>
#include <string>

namespace hotplace {
namespace net {

class http_authentication_provider;
/**
 * @brief Credential store for HTTP Bearer tokens.
 * @details add() registers a client identifier and its access token. verify() checks
 *          a token presented by the specified authentication provider.
 * @example
 *          resolver.get_bearer_credentials("api").add("client-1", "access-token");
 */
class HOTPLACE_NET_API bearer_credentials {
   public:
    bearer_credentials();

    /** @brief Register an access token for a client identifier. */
    bearer_credentials& add(const std::string& client_id, const std::string& access_token);
    /** @brief Verify a presented access token against the provider's credential set. */
    bool verify(http_authentication_provider* provider, const std::string& token);

   private:
    critical_section _lock;
    std::map<std::string, std::string> _bearer_credential;  // map(access_token, client_id)
};

}  // namespace net
}  // namespace hotplace

#endif
