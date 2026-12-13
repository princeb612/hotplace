/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   custom_credentials.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Thread-safe username/password store for application-defined HTTP
 *         authentication schemes.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_AUTH_CUSTOMCREDENTIALS__
#define __HOTPLACE_SDK_NET_HTTP_AUTH_CUSTOMCREDENTIALS__

#include <hotplace/sdk/net/http/types.hpp>
#include <map>
#include <string>

namespace hotplace {
namespace net {

/**
 * @brief Credential store for application-defined authentication.
 * @details Unlike the standardized Basic, Digest, and Bearer providers, this store
 *          leaves the credential interpretation to the registered custom resolver.
 * @example
 *          resolver.get_custom_credentials().add("alice", "application-secret");
 */
class HOTPLACE_NET_API custom_credentials {
   public:
    custom_credentials();

    /** @brief Register an application-defined username/password pair. */
    custom_credentials& add(const std::string& username, const std::string& password);
    /** @brief Verify credentials in the context of the supplied provider. */
    bool verify(http_authentication_provider* provider, const std::string& username, const std::string& password);

   private:
    critical_section _lock;
    std::map<std::string, std::string> _custom_credential;
};

}  // namespace net
}  // namespace hotplace

#endif
