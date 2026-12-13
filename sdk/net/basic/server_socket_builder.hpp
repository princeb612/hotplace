/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   server_socket_builder.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Select a server socket transport/backend and configure its secure-channel
 *         parameters before constructing a socket or adapter.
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
 * @brief   Fluent builder for server socket implementations and backend adapters.
 * @details The scheme combines transport, backend, role, and optional protocol-version
 *          flags. build() creates the selected server socket; build_adapter() creates
 *          the adapter that manages server sockets for the selected backend.
 * @example
 *          server_socket_builder builder;
 *          server_socket* tls_socket = builder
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
     * @param[in] scheme - (uint32) socket_scheme_t
     */
    server_socket_builder& set(uint32 scheme);
    /**
     * @brief   Set the server certificate chain and corresponding private-key file.
     * @param[in] server_cert - (const std::string&)
     * @param[in] server_key - (const std::string&)
     */
    server_socket_builder& set_certificate(const std::string& server_cert, const std::string& server_key);
    /**
     * @brief    Set the cipher-suite list passed to the selected secure backend.
     * @param[in] cipher_suites - (const std::string&)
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
     * @brief   Configure peer-certificate verification for secure transports.
     * @param[in] verify_peer - (int)
     */
    server_socket_builder& set_verify(int verify_peer);
    /**
     * @brief   Construct the configured server socket implementation.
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

    /** @brief Return the combined scheme flags currently selected by set(). */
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
