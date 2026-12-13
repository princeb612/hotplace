/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   trial_quic_client_socket.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Trial QUIC client socket declaration built on the secure client session
 *         base and TLS 1.3 handshake state.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_TRIAL_TRIALQUICCLIENTSOCKET__
#define __HOTPLACE_SDK_NET_BASIC_TRIAL_TRIALQUICCLIENTSOCKET__

#include <hotplace/sdk/net/basic/trial/secure_client_socket.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Trial QUIC client socket using TLS 1.3 session machinery.
 *
 * Derives from the secure client transport base, fixes the configured TLS
 * version to TLS 1.3, and identifies itself as a QUIC client scheme. QUIC
 * packet and stream transport behavior is supplied by the surrounding
 * transport integration rather than this declaration. This class does not expose
 * an independent TCP/UDP-style read or send interface.
 */
class HOTPLACE_NET_API trial_quic_client_socket : public secure_client_socket {
   public:
    trial_quic_client_socket();
    virtual ~trial_quic_client_socket();

    /** @brief Return the QUIC client scheme combined with the Trial backend flag. */
    virtual uint32 get_scheme() const;

   protected:
   private:
};

}  // namespace net
}  // namespace hotplace

#endif
