/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   digest_credentials.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Thread-safe credential store used to verify HTTP Digest authentication
 *         responses, including realm/algorithm-specific user-hash entries.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_AUTH_DIGESTCREDENTIALS__
#define __HOTPLACE_SDK_NET_HTTP_AUTH_DIGESTCREDENTIALS__

#include <hotplace/sdk/base/nostd/keyvalue.hpp>
#include <hotplace/sdk/net/types.hpp>
#include <map>
#include <string>

namespace hotplace {
namespace net {

/**
 * @brief Credential store for HTTP Digest Access Authentication.
 * @details Stores user passwords and the corresponding user-hash lookup values used
 *          by Digest verification. The provider supplies the challenge parameters.
 * @example
 *          resolver.get_digest_credentials("members").add("alice", "password");
 */
class HOTPLACE_NET_API digest_credentials {
   public:
    digest_credentials();

    /** @brief Register a user identifier and password. */
    digest_credentials& add(const std::string& userid, const std::string& password);
    /** @brief Register credentials with explicit realm and digest algorithm metadata. */
    digest_credentials& add(const std::string& realm, const std::string& algorithm, const std::string& userid, const std::string& password);
    /** @brief Verify the parsed Digest authorization parameters for the provider. */
    bool verify(http_authentication_provider* provider, skey_value& kv);

   private:
    critical_section _lock;
    std::map<std::string, std::string> _digest_access_credential;  // map(userid, password)
    std::map<std::string, std::string> _digest_access_userhash;    // map(_H(userid:realm), userid)
};

}  // namespace net
}  // namespace hotplace

#endif
