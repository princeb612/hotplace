/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   trial_server_socket_adapter.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Trial implementation of the server socket adapter for supported Trial
 *         TLS, DTLS, QUIC, and QUIC2 socket schemes.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_TRIAL_TRIALSERVERSOCKETADAPTER__
#define __HOTPLACE_SDK_NET_BASIC_TRIAL_TRIALSERVERSOCKETADAPTER__

#include <hotplace/sdk/net/basic/server_socket_adapter.hpp>
#include <hotplace/sdk/net/basic/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Maps supported secure server schemes to trial socket implementations.
 *
 * Marks TLS, DTLS, QUIC, and QUIC2 schemes with socket_scheme_trial and
 * rejects other scheme families. enable_alpn() forwards protocol registration
 * to the TLS advisor.
 */
class HOTPLACE_NET_API trial_server_socket_adapter : public server_socket_adapter {
   public:
    trial_server_socket_adapter();
    virtual ~trial_server_socket_adapter();

    /** @brief Map a secure server scheme to the corresponding Trial socket implementation. */
    virtual uint32 get_adapter_scheme(uint32 scheme, return_t& retcode);

    /** @brief Register an ALPN protocol with the TLS advisor used by Trial sessions. */
    virtual return_t enable_alpn(const char* prot);

   protected:
   private:
};

}  // namespace net
}  // namespace hotplace

#endif
