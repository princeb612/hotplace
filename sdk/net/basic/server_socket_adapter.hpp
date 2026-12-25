/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   server_socket_adapter.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Backend adapter that maps a requested socket scheme to concrete server
 *         socket implementations and manages their startup/shutdown lifecycle.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_SERVERSOCKETADAPTER__
#define __HOTPLACE_SDK_NET_BASIC_SERVERSOCKETADAPTER__

#include <hotplace/sdk/base/system/shared_instance.hpp>
#include <hotplace/sdk/net/basic/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   Abstract server socket backend adapter.
 * @details Net selects an adapter such as OpenSSL or Trial, then asks that adapter
 *          to create and manage the concrete server sockets for the requested scheme.
 *          The adapter is a backend boundary, not a replacement for the Net socket API.
 * @sa      http_server_builder
 * @example
 *          http_server_builder builder;
 *          if (use_openssl_libssl) {
 *              builder.set(new openssl_server_socket_adapter);
 *          } else {
 *              builder.set(new trial_server_socket_adapter);
 *          }
 */
class HOTPLACE_NET_API server_socket_adapter {
   public:
    /** @brief Destroy the Adapter and release any socket references still owned by its scheme map. */
    virtual ~server_socket_adapter();

    /** @brief Map the requested scheme to a backend-specific scheme and report the result. */
    virtual uint32 get_adapter_scheme(uint32 scheme, return_t& retcode);

    /**
     * @example
     *          startup(socket_scheme_tls, "server.crt", "server.key", "TLS_CHACHA20_POLY1305_SHA256", 0);
     *          auto svrsock = get_server_socket(socket_scheme_tls);
     *          shutdown(socket_scheme_tls);
     */
    /**
     * @brief Initialize the selected server socket implementation with its TLS settings.
     * @return already_exist when the scheme is already registered; shut it down before reinitializing.
     * @remarks Calls to startup(), get_server_socket(), and shutdown() for the same scheme must be externally serialized. This prevents lazy registration from racing
     * configured startup.
     */
    virtual return_t startup(uint32 scheme, const std::string& server_cert, const std::string& server_key, const std::string& cipher_suites, int verify_peer);
    /**
     * @brief Shut down and release the server socket associated with the scheme.
     * @remarks Do not race shutdown with startup(), get_server_socket(), or users of the borrowed socket pointer.
     */
    virtual return_t shutdown(uint32 scheme);
    /**
     * @brief Return the adapter-managed server socket for the requested scheme.
     * @remarks The returned pointer is borrowed. Keep the adapter and scheme alive, and
     *          externally serialize its use against shutdown until the consumer has
     *          acquired its own reference or finished the operation.
     */
    virtual server_socket* get_server_socket(uint32 scheme);

    /** @brief Register an ALPN protocol with the selected secure backend. */
    virtual return_t enable_alpn(const char* prot);

    void addref();
    void release();

   protected:
    server_socket_adapter();

   private:
    critical_section _lock;
    std::map<uint32, server_socket*> _sockets;

    t_shared_reference<server_socket_adapter> _shared;
};

}  // namespace net
}  // namespace hotplace

#endif
