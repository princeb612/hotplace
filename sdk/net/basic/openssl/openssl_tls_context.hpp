/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   openssl_tls_context.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   OpenSSL SSL_CTX creation and configuration helpers for TLS and DTLS
 *         server/client socket implementations.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_OPENSSL_OPENSSLTLSCONTEXT__
#define __HOTPLACE_SDK_NET_BASIC_OPENSSL_OPENSSLTLSCONTEXT__

#include <hotplace/sdk/crypto/basic/types.hpp>
#include <hotplace/sdk/net/basic/types.hpp>

namespace hotplace {
namespace net {

/** Select the OpenSSL transport method and optional protocol-version bounds. */
enum tlscontext_flag_t : uint32 {
    tlscontext_flag_tls = (1 << 0),            // using TLS_method
    tlscontext_flag_dtls = (1 << 1),           // using DTLS_method
    tlscontext_flag_allow_tls1_3 = (1 << 2),   // SSL_CTX_set_max_proto_version(context, TLS1_3_VERSION)
    tlscontext_flag_allow_tls1_2 = (1 << 3),   // SSL_CTX_set_min_proto_version(context, TLS1_2_VERSION)
    tlscontext_flag_allow_expired = (1 << 5),  // reserved
};

/**
 * @brief Create a basic OpenSSL context for TLS or DTLS.
 * @details The TLS version flags configure the permitted version range. With neither
 *          version flag specified, OpenSSL's context defaults are retained. DTLS support
 *          is determined by the OpenSSL version and method available in the build.
 * @param[out] context - (SSL_CTX**)
 * @param[in] flag - (uint32) tlscontext_flag_tls or tlscontext_flag_dtls
 * @remarks
 *          tlscontext_flag_tls
 *              to support TLS 1.3 and TLS 1.2
 *                  tlscontext_open_simple(&context, tlscontext_flag_tls);
 *                  tlscontext_open_simple(&context, tlscontext_flag_tls | tlscontext_flag_allow_tls1_3 | tlscontext_flag_allow_tls1_2);
 *              to support only TLS 1.3
 *                  tlscontext_open_simple(&context, tlscontext_flag_tls | tlscontext_flag_allow_tls1_3);
 *              to support only TLS 1.2
 *                  tlscontext_open_simple(&context, tlscontext_flag_tls | tlscontext_flag_allow_tls1_2);
 *          tlscontext_flag_dtls
 *              openssl not support DTLS 1.3 yet
 *              only works DTLS 1.2
 */
HOTPLACE_NET_API return_t tlscontext_open_simple(SSL_CTX** context, uint32 flag);

/**
 * @brief   Create an OpenSSL context and load its certificate and private key.
 * @param[out] context - (SSL_CTX**)
 * @param[in] flag - (uint32) tlscontext_flag_tls or tlscontext_flag_dtls
 * @param[in] cert_file - (const char*)
 * @param[in] key_file - (const char*)
 * @param[in] password - (const char* optional)
 * @param[in] chain_file - (const char* optional)
 * @return error code (see error.hpp)
 *      invalid_parameter : check parameters
 *      internal_error_1  : something wrong cert_file
 *      internal_error_2  : something wrong key_file
 *      internal_error_3  : reserved/implementation-specific key loading failure
 *      internal_error_4  : something wrong chain_file
 *      internal_error_5  : SSL_new fails
 *      internal_error_6  : SSL_get_certificate fails
 *      expired           : expired
 * @desc
 *      SSL_CTX_set_default_passwd_cb : set passwd callback for encrypted PEM file handling
 *        encrypted primary key (ex. -----BEGIN ENCRYPTED PRIVATE KEY-----)
 *          openssl 1.x set password parameter
 *          openssl 3.x connection failure ? message (SSL alert number 40, 70)
 *        unencrypted key (ex. -----BEGIN PRIVATE KEY-----)
 *          works good, password parameter useless
 */
HOTPLACE_NET_API return_t openssl_tls_context_open(SSL_CTX** context, uint32 flag, const char* cert_file, const char* key_file, const char* password = nullptr,
                                                   const char* chain_file = nullptr);

/**
 * @brief RAII-style wrapper around an OpenSSL SSL_CTX pointer.
 * @details Provides fluent configuration for cipher suites, supported groups, DH,
 *          peer verification, and ALPN. get_ctx() exposes the underlying OpenSSL context.
 * @example
 *          openssl_tls_context context(tlscontext_flag_tls, "server.crt", "server.key");
 *          context.set_cipher_list("ECDHE-RSA-AES128-GCM-SHA256").set_verify(0);
 */
class HOTPLACE_NET_API openssl_tls_context {
   public:
    openssl_tls_context(uint32 flag = tlscontext_flag_tls);
    /**
     * @brief   SSL_CTX*
     * @param[in] flag - (uint32) tlscontext_flag_tls, tlscontext_flag_dtls
     * @param[in] cert_file - (const char*)
     * @param[in] key_file - (const char*)
     * @param[in] password - (const char* optional)
     * @param[in] chain_file - (const char* optional)
     */
    openssl_tls_context(uint32 flag, const char* cert_file, const char* key_file, const char* password = nullptr, const char* chain_file = nullptr);
    openssl_tls_context(const openssl_tls_context& other);
    openssl_tls_context(openssl_tls_context&& other);
    openssl_tls_context(openssl_tls* tls);
    openssl_tls_context(SSL_CTX* ctx);
    ~openssl_tls_context();

    /**
     * @brief Configure the OpenSSL cipher list using SSL_CTX_set_cipher_list().
     */
    openssl_tls_context& set_cipher_list(const char* list);
    /**
     * @brief Apply an OpenSSL group list and report invalid names or unsupported groups.
     * @details The builder uses this checked form so an invalid list cannot silently fall
     *          back to OpenSSL defaults.
     */
    return_t set_group_list_checked(const char* list);
    /**
     * @brief Chainable compatibility wrapper; it does not expose the checked result.
     */
    openssl_tls_context& set_group_list(const char* list);
    /**
     * @brief Configure temporary Diffie-Hellman parameters for applicable TLS suites.
     */
    openssl_tls_context& set_use_dh(int bits);
    /**
     * @brief Configure peer-certificate verification mode.
     */
    openssl_tls_context& set_verify(int mode);
    /**
     * @brief Enable or disable the HTTP/2 ALPN selection callback.
     */
    openssl_tls_context& enable_alpn_h2(bool enable);

    /**
     * @brief   call openssl api
     */
    SSL_CTX* get_ctx();

   private:
    SSL_CTX* _ctx;
};

}  // namespace net
}  // namespace hotplace

#endif
