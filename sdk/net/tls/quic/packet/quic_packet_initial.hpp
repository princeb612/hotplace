/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_packet_initial.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   QUIC Initial long-header packet specialization, including the token field
 *         and Initial packet-number protection.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_PACKET_QUICPACKETINITIAL__
#define __HOTPLACE_SDK_NET_TLS_QUIC_PACKET_QUICPACKETINITIAL__

#include <hotplace/sdk/net/tls/quic/packet/quic_packet.hpp>

namespace hotplace {
namespace net {

/**
 * @brief QUIC Initial packet.
 * @details Carries the version, connection IDs, optional token, packet number, and
 *          protected payload. Initial packet protection keys are derived from the
 *          destination connection ID rather than the TLS handshake traffic secrets.
 */
class HOTPLACE_NET_API quic_packet_initial : public quic_packet {
   public:
    quic_packet_initial(tls_session* session);
    quic_packet_initial(const quic_packet_initial& other);
    virtual ~quic_packet_initial();

    /** @brief Set the address-validation token carried by the Initial packet. */
    quic_packet_initial& set_token(const binary_t& token);
    /** @brief Return the token parsed from or configured for this Initial packet. */
    const binary_t& get_token();

    /** @brief Return the encoded Initial packet payload length. */
    uint64 get_bodysize() const;
    /** @brief Estimate long-header, token, packet-number, and protection overhead. */
    virtual size_t estimate_overhead() const;

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos, size_t& pos_unprotect);
    virtual return_t do_read(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos, size_t pos_unprotect);
    virtual return_t do_write(tls_direction_t dir, binary_t& header, binary_t& ciphertag);
    virtual void dump();

   private:
    /**
     * Figure 15: Initial Packet
     *  Token Length (i),
     *  Token (..),
     *  Length (i),
     *  Packet Number (8..32),
     *  Packet Payload (8..),
     */
    binary_t _token;
    uint64 _length;
    uint8 _sizeof_length;
};

}  // namespace net
}  // namespace hotplace

#endif
