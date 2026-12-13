/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_packet_handshake.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   QUIC Handshake long-header packet specialization carrying frames protected
 *         with the TLS handshake traffic secrets.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_PACKET_QUICPACKETHANDSHAKE__
#define __HOTPLACE_SDK_NET_TLS_QUIC_PACKET_QUICPACKETHANDSHAKE__

#include <hotplace/sdk/net/tls/quic/packet/quic_packet.hpp>

namespace hotplace {
namespace net {

/**
 * @brief QUIC Handshake packet.
 * @details Uses the Handshake packet-number space and handshake traffic keys derived
 *          from the TLS 1.3 handshake. Its payload contains QUIC frames such as CRYPTO,
 *          ACK, and padding.
 */
class HOTPLACE_NET_API quic_packet_handshake : public quic_packet {
   public:
    quic_packet_handshake(tls_session* session);
    quic_packet_handshake(const quic_packet_handshake& other);
    virtual ~quic_packet_handshake();

    /** @brief Return the encoded QUIC packet payload length. */
    uint64 get_bodysize() const;
    /** @brief Estimate long-header, packet-number, and protection overhead. */
    virtual size_t estimate_overhead() const;

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos, size_t& pos_unprotect);
    virtual return_t do_read(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos, size_t pos_unprotect);
    virtual return_t do_write(tls_direction_t dir, binary_t& header, binary_t& ciphertag);
    virtual void dump();

   private:
    /**
     * Figure 17: Handshake Protected Packet
     *  Length (i),
     *  Packet Number (8..32),
     *  Packet Payload (8..),
     */
    uint64 _length;
    size_t _sizeof_length;
};

}  // namespace net
}  // namespace hotplace

#endif
