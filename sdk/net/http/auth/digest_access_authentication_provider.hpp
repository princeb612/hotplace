/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   digest_access_authentication_provider.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP Digest Access Authentication provider with configurable algorithm,
 *         quality-of-protection, and user-hash challenge parameters.
 *
 * Revision History
 * Date         Name                Description
 *
 * spec list
 *      qop=auth
 *      algorithm=MD5|MD5-sess|SHA-256|SHA-256-sess
 *      userhash
 * todo list
 *      qop=auth-int
 *      nextnonce
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_AUTH_DIGESTACCESSAUTHENTICATIONPROVIDER__
#define __HOTPLACE_SDK_NET_HTTP_AUTH_DIGESTACCESSAUTHENTICATIONPROVIDER__

#include <hotplace/sdk/base/nostd/keyvalue.hpp>
#include <hotplace/sdk/net/http/http_authentication_provider.hpp>
#include <hotplace/sdk/net/types.hpp>
#include <map>
#include <string>

namespace hotplace {
namespace net {

/**
 * @brief   HTTP Digest Access Authentication provider.
 * @details Implements the algorithm and qop combinations listed below. The current
 *          implementation notes retain qop=auth-int and nextnonce as follow-up items;
 *          consult the implementation before relying on those options.
 *          RFC 2069 An Extension to HTTP : Digest Access Authentication
 *          RFC 2617 HTTP Authentication: Basic and Digest Access Authentication
 *
 *          Server
 *              WWW-Authenticate: Digest realm="digest realm", qop="auth, auth-int",
 *                                       nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41"
 *
 *          Client
 *              Authorization: Digest username="test",
 *                             realm="Protected",
 *                             nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093",
 *                             uri="/login",
 *                             response="dc17f5db4addad1490b3f565064c3621",
 *                             opaque="5ccc069c403ebaf9f0171e9517f40e41",
 *                             qop=auth, nc=00000001, cnonce="3ceef920aacfb49e"
 */
class HOTPLACE_NET_API digest_access_authentication_provider : public http_authentication_provider {
   public:
    /**
     * @brief   constructor
     * @param[in] realm - (const char*)
     */
    digest_access_authentication_provider(const std::string& realm);
    digest_access_authentication_provider(const std::string& realm, const char* algorithm, const char* qop, bool userhash = false);
    digest_access_authentication_provider(const std::string& realm, const std::string& algorithm, const std::string& qop, bool userhash = false);
    virtual ~digest_access_authentication_provider();

    /**
     * @brief   Validate the Digest Authorization header and response hash.
     * @param[in] resolver - (http_authentication_resolver*)
     * @param[in] session - (network_session*)
     * @param[in] request - (http_request*)
     * @param[in] response - (http_response*)
     * @return  error code (see error.hpp)
     */
    virtual bool try_auth(http_authentication_resolver* resolver, network_session* session, http_request* request, http_response* response);
    /**
     * @brief   Generate a Digest challenge for the configured realm and parameters.
     * @param[in] session - (network_session*)
     * @param[in] request - (http_request*)
     * @param[in] response - (http_response*)
     * @return  error code (see error.hpp)
     */
    virtual return_t request_auth(network_session* session, http_request* request, http_response* response);

    /**
     * @brief   compare opaque
     * @param[in] session - (network_session*)
     * @param[in] request - (http_request*)
     * @param[in] response - (http_response*)
     * @param[in,out] kv - (skey_value&)
     */
    return_t prepare_digest_access(network_session* session, http_request* request, http_response* response, skey_value& kv);
    /**
     * @brief   digest
     * @param[in] session - (network_session*)
     * @param[in] request - (http_request*)
     * @param[in] response - (http_response*)
     * @param[in,out] kv - (skey_value&)
     */
    return_t auth_digest_access(network_session* session, http_request* request, http_response* response, skey_value& kv);

    /**
     * @brief   Select the digest algorithm advertised in the challenge.
     * @param[in] algorithm - (const char*) "MD5", "MD5-sess", "SHA-256", "SHA-256-sess" (tested - chrome, edge)
     *                                     "SHA-512-256", "SHA-512-256-sess"
     */
    digest_access_authentication_provider& set_algorithm(const char* algorithm);
    /**
     * @brief   Select the quality-of-protection tokens advertised in the challenge.
     * @details auth authenticates the request; auth-int additionally covers the entity body.
     * @param[in] qop - (const char* optional) "auth, auth-int", "auth-int, auth", "auth", "auth-int"
     */
    digest_access_authentication_provider& set_qop(const char* qop);
    /**
     * @brief   Enable or disable hashed usernames in Digest challenges and credentials.
     * @param[in] enable - (bool)
     * @remarks RFC7616 HTTP Digest Access Authentication
     */
    digest_access_authentication_provider& set_userhash(bool enable);

    std::string get_algorithm();
    std::string get_qop();
    bool get_userhash();

   private:
    std::string _algorithm;
    std::string _qop;
    bool _userhash;
};

}  // namespace net
}  // namespace hotplace

#endif
