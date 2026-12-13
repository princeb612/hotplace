/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_packet_1rtt.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   QUIC 1-RTT packet specialization for application data protected with
 *         the negotiated application traffic keys.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_PACKET_QUICPACKET1RTT__
#define __HOTPLACE_SDK_NET_TLS_QUIC_PACKET_QUICPACKET1RTT__

#include <hotplace/sdk/net/tls/quic/packet/quic_packet.hpp>

namespace hotplace {
namespace net {

/**
 * @brief QUIC 1-RTT short-header packet.
 * @details Uses the short-header format, destination connection ID context, and the
 *          Application Data packet-number space for protected application traffic.
 * @remarks
 *          Figure 19: 1-RTT Packet
 *           Packet Number (8..32),
 *           Packet Payload (8..),
 */
class HOTPLACE_NET_API quic_packet_1rtt : public quic_packet {
   public:
    quic_packet_1rtt(tls_session* session);
    quic_packet_1rtt(const quic_packet_1rtt& other);
    virtual ~quic_packet_1rtt();

    /** @brief Estimate the short-header and packet-protection overhead. */
    virtual size_t estimate_overhead() const;

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos, size_t& pos_unprotect);
    virtual return_t do_read(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos, size_t pos_unprotect);
    virtual return_t do_write(tls_direction_t dir, binary_t& header, binary_t& ciphertag);
};

}  // namespace net
}  // namespace hotplace

#endif
