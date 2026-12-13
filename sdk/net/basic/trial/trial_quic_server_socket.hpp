/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   trial_quic_server_socket.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Trial QUIC server socket specialization that reuses the Trial datagram
 *         server session scaffolding and advertises the QUIC server scheme.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_TRIAL_TRIALQUICSERVERSOCKET__
#define __HOTPLACE_SDK_NET_BASIC_TRIAL_TRIALQUICSERVERSOCKET__

#include <hotplace/sdk/net/basic/trial/trial_dtls_server_socket.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Trial QUIC server socket specialization of the DTLS server shell.
 *
 * Reuses the server-side session/socket scaffolding and advertises the QUIC
 * trial-server scheme. Its QUIC handshake composition is handled by
 * tls_composer; this class itself adds no separate socket I/O interface.
 */
class HOTPLACE_NET_API trial_quic_server_socket : public trial_dtls_server_socket {
   public:
    trial_quic_server_socket();
    virtual ~trial_quic_server_socket();

    /** @brief Return the QUIC server scheme combined with the Trial backend flag. */
    virtual uint32 get_scheme() const;

   protected:
   private:
};

}  // namespace net
}  // namespace hotplace

#endif
