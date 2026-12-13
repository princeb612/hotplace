/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   openssl_server_socket_adapter.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   OpenSSL implementation of the server socket adapter for TLS and DTLS
 *         server socket schemes.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_OPENSSL_OPENSSLSERVERSOCKETADAPTER__
#define __HOTPLACE_SDK_NET_BASIC_OPENSSL_OPENSSLSERVERSOCKETADAPTER__

#include <hotplace/sdk/net/basic/server_socket_adapter.hpp>
#include <hotplace/sdk/net/basic/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief OpenSSL server socket backend adapter.
 * @details Maps secure server schemes to the OpenSSL-backed TLS/DTLS socket classes,
 *          configures their SSL_CTX state, and registers ALPN selection protocols.
 * @sa      http_server_builder
 */
class HOTPLACE_NET_API openssl_server_socket_adapter : public server_socket_adapter {
   public:
    openssl_server_socket_adapter();
    virtual ~openssl_server_socket_adapter();

    /** @brief Resolve a requested secure scheme to its OpenSSL-backed implementation. */
    virtual uint32 get_adapter_scheme(uint32 scheme, return_t& retcode);

    /** @brief Register an ALPN protocol with the OpenSSL server context. */
    virtual return_t enable_alpn(const char* prot);

   protected:
   private:
};

}  // namespace net
}  // namespace hotplace

#endif
