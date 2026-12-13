/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_packet_retry.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   QUIC Retry long-header packet specialization for returning a retry token
 *         and integrity tag to the client.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_PACKET_QUICPACKETRETRY__
#define __HOTPLACE_SDK_NET_TLS_QUIC_PACKET_QUICPACKETRETRY__

#include <hotplace/sdk/net/tls/quic/packet/quic_packet.hpp>

namespace hotplace {
namespace net {

/**
 * @brief QUIC Retry packet.
 * @details A Retry packet carries the server's new destination connection ID, the
 *          original destination connection ID context, a retry token, and a 128-bit
 *          Retry Integrity Tag. It is not protected with packet AEAD keys.
 */
class HOTPLACE_NET_API quic_packet_retry : public quic_packet {
   public:
    quic_packet_retry(tls_session* session);
    quic_packet_retry(const quic_packet_retry& other);
    virtual ~quic_packet_retry();

    virtual return_t write(tls_direction_t dir, binary_t& packet);

    /** @brief Set the token that the client must present in its next Initial packet. */
    quic_packet_retry& set_retry_token(const binary_t& token);
    /** @brief Set the 128-bit Retry Integrity Tag. */
    quic_packet_retry& set_integrity_tag(const binary_t& tag);

    /** @brief Return the Retry token. */
    const binary_t& get_retry_token() const;
    /** @brief Return the Retry Integrity Tag. */
    const binary_t& get_integrity_tag() const;

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos, size_t& pos_unprotect);

    virtual void dump();

    /**
     * @brief   retry packet
     * @param[in] retry_packet - (const quic_packet_retry&)
     * @param[out] tag - (binary_t&)
     */
    return_t retry_integrity_tag(const quic_packet_retry& retry_packet, binary_t& tag);

   private:
    /**
     * Figure 18: Retry Packet
     *  Retry Token (..),
     *  Retry Integrity Tag (128),
     */
    binary_t _retry_token;
    binary_t _retry_integrity_tag;
};

}  // namespace net
}  // namespace hotplace

#endif
