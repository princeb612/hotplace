/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   trial_tcp_client_socket.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Plain TCP client transport implemented on the Trial event-driven
 *         client socket prosumer.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_TRIAL_TRIALTCPCLIENTSOCKET__
#define __HOTPLACE_SDK_NET_BASIC_TRIAL_TRIALTCPCLIENTSOCKET__

#include <hotplace/sdk/net/basic/trial/client_socket_prosumer.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Plain TCP client built on the event-driven client prosumer.
 * @details Provides the stream transport used by Trial secure client specializations;
 *          TLS record protection is added by secure_client_socket-derived classes.
 *
 * Selects SOCK_STREAM and reports the TCP trial-client scheme. It supplies
 * transport identity only; TLS behavior is provided by the secure client
 * socket specializations.
 */
class HOTPLACE_NET_API trial_tcp_client_socket : public client_socket_prosumer {
   public:
    trial_tcp_client_socket();
    virtual ~trial_tcp_client_socket();

    /** @brief Return SOCK_STREAM for the underlying TCP transport. */
    virtual int socket_type() const;

    /** @brief Return the TCP client scheme combined with the Trial backend flag. */
    virtual uint32 get_scheme() const;
};

}  // namespace net
}  // namespace hotplace

#endif
