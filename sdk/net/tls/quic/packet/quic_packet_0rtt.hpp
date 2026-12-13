/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_packet_0rtt.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   QUIC 0-RTT packet specialization for application data protected with
 *         the client early-data keys derived from the TLS 1.3 resumption PSK.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_PACKET_QUICPACKET0RTT__
#define __HOTPLACE_SDK_NET_TLS_QUIC_PACKET_QUICPACKET0RTT__

#include <hotplace/sdk/net/tls/quic/packet/quic_packet.hpp>

namespace hotplace {
namespace net {

/**
 * @brief QUIC 0-RTT packet.
 * @details Uses the long-header format and early-data packet protection. 0-RTT and
 *          1-RTT packets share the QUIC Application Data packet-number space.
 */
class HOTPLACE_NET_API quic_packet_0rtt : public quic_packet {
   public:
    quic_packet_0rtt(tls_session* session);
    quic_packet_0rtt(const quic_packet_0rtt& other);
    virtual ~quic_packet_0rtt();

   protected:
   private:
    /**
     * Figure 16: 0-RTT Packet
     *  Length (i),
     *  Packet Number (8..32),
     *  Packet Payload (8..),
     */
    uint32 _pn;
    binary_t _payload;
};

}  // namespace net
}  // namespace hotplace

#endif
