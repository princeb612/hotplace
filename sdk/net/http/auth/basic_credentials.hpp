/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   basic_credentials.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Thread-safe collection of HTTP Basic username/password credentials.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_AUTH_BASICCREDENTIALS__
#define __HOTPLACE_SDK_NET_HTTP_AUTH_BASICCREDENTIALS__

#include <hotplace/sdk/net/http/http_authentication_provider.hpp>
#include <map>
#include <set>
#include <string>

namespace hotplace {
namespace net {

class http_authentication_provider;
/**
 * @brief Credential store for HTTP Basic authentication.
 * @details add() stores the encoded username/password credential. verify() compares
 *          a request credential against the registered values for the provider's realm.
 * @example
 *          resolver.get_basic_credentials("members").add("alice", "secret");
 */
class HOTPLACE_NET_API basic_credentials {
   public:
    basic_credentials();

    /** @brief Add a username/password pair to the credential store. */
    basic_credentials& add(const std::string& username, const std::string& password);
    /** @brief Add a pre-encoded Basic credential value. */
    basic_credentials& add(const std::string& challenge);
    /** @brief Verify a presented credential against the selected provider's realm. */
    bool verify(http_authentication_provider* provider, const std::string& credential);

   private:
    critical_section _lock;
    std::set<std::string> _basic_credential;  // set(base64_encode(concat(username, ":", password)))
};

}  // namespace net
}  // namespace hotplace

#endif
