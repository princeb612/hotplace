/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   server_socket_builder.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_SERVERSOCKETBUILDER__
#define __HOTPLACE_SDK_NET_BASIC_SERVERSOCKETBUILDER__

#include <hotplace/sdk/net/basic/types.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>

namespace hotplace {
namespace net {

/**
 * @example
 *          server_socket_builder builder;
 *          tls_socket = builder
 *                          .set(socket_scheme_tls | socket_scheme_openssl)
 *                          .set_certificate("rsa.crt", "rsa.key")
 *                          .set_ciphersuites(ciphersuites)
 *                          .set_groups("X25519")
 *                          .set_group_policy(tls_group_policy_t::restricted)
 *                          .set_verify(0)
 *                          .build();
 */
class HOTPLACE_NET_API server_socket_builder {
   public:
    server_socket_builder();

    /**
     * @param   uint32 scheme [in] socket_scheme_t
     */
    server_socket_builder& set(uint32 scheme);
    /**
     * @brief   certificate
     * @param   const std::string& server_cert [in]
     * @param   const std::string& server_key [in]
     */
    server_socket_builder& set_certificate(const std::string& server_cert, const std::string& server_key);
    /**
     * @brif    cipher suites
     * @param   const std::string& cipher_suites [in]
     */
    server_socket_builder& set_ciphersuites(const std::string& cipher_suites);
    /**
     * @brief Configure backend-specific TLS groups.
     * @details OpenSSL applies this list through SSL_CTX_set1_groups_list().
     *          Trial stages it for set_group_policy(restricted).
     */
    server_socket_builder& set_groups(const std::string& groups);
    /**
     * @brief Select the explicit Trial TLS group policy.
     * @details This setting is used only by the Trial backend. restricted requires a
     *          non-empty group allow-list. OpenSSL ignores this policy and uses its own
     *          SSL_CTX group-list configuration through set_groups(). Trial applies policy
     *          through the shared tls_advisor singleton, so it affects all Trial TLS sessions
     *          rather than isolating policy to this server socket.
     */
    server_socket_builder& set_group_policy(tls_group_policy_t policy);
    /**
     * @param   int verify_peer [in]
     */
    server_socket_builder& set_verify(int verify_peer);
    /**
     * @brief   build
     */
    server_socket* build();
    /**
     * @example
     *          server_socket_builder builder;
     *          adapter = builder
     *                          .set(socket_scheme_openssl)
     *                          .build_adapter();
     */
    server_socket_adapter* build_adapter();

    uint32 get_scheme() const;

   protected:
   private:
    uint32 _scheme;
    std::string _server_cert;
    std::string _server_key;
    std::string _cipher_suites;
    std::string _groups;
    int _verify;
    tls_group_policy_t _group_policy;
};

}  // namespace net
}  // namespace hotplace

#endif
