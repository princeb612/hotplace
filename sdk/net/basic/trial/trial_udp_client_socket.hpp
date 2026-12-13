/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   trial_udp_client_socket.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Plain UDP client transport implemented on the Trial event-driven
 *         client socket prosumer.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_TRIAL_TRIALUDPCLIENTSOCKET__
#define __HOTPLACE_SDK_NET_BASIC_TRIAL_TRIALUDPCLIENTSOCKET__

#include <hotplace/sdk/net/basic/trial/client_socket_prosumer.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Plain UDP client built on the event-driven client prosumer.
 *
 * Selects SOCK_DGRAM and reports the UDP trial-client scheme. It provides
 * datagram transport mechanics without adding TLS or DTLS record protection.
 */
class HOTPLACE_NET_API trial_udp_client_socket : public client_socket_prosumer {
   public:
    trial_udp_client_socket();
    virtual ~trial_udp_client_socket();

    /** @brief Return SOCK_DGRAM for the underlying UDP transport. */
    virtual int socket_type() const;

    /** @brief Return the UDP client scheme combined with the Trial backend flag. */
    virtual uint32 get_scheme() const;
};

}  // namespace net
}  // namespace hotplace

#endif
