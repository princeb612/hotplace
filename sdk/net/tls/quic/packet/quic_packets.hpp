/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_packets.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Ordered collection and batch codec for QUIC packets associated with one
 *         TLS/QUIC session and wire direction.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_PACKET_QUICPACKETS__
#define __HOTPLACE_SDK_NET_TLS_QUIC_PACKET_QUICPACKETS__

#include <hotplace/sdk/net/tls/quic/types.hpp>
#include <hotplace/sdk/net/tls/tls_container.hpp>
#include <hotplace/sdk/net/tls/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Collection and batch codec for QUIC packets.
 * @details read() parses consecutive packets from a datagram or packet buffer; write()
 *          serializes the stored packets in insertion order. The collection owns packet
 *          references according to the generic TLS container policy.
 * @example
 *          quic_packets packets;
 *          packets.add(packet);
 *          packets.write(session, from_client, datagram);
 */
class HOTPLACE_NET_API quic_packets {
   public:
    quic_packets();

    /** @brief Parse consecutive QUIC packets from the input buffer. */
    return_t read(tls_session* session, tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    return_t read(tls_session* session, tls_direction_t dir, const binary_t& bin);
    /** @brief Serialize the stored packets into the output buffer. */
    return_t write(tls_session* session, tls_direction_t dir, binary_t& bin);

    /** @brief Append an existing packet; optionally acquire an additional reference. */
    return_t add(quic_packet* packet, bool upref = false);
    quic_packets& operator<<(quic_packet* packet);
    return_t for_each(std::function<return_t(quic_packet*)> func);
    quic_packet* getat(size_t index, bool upref = false);
    quic_packet* operator[](size_t index);
    bool empty() const;
    size_t size() const;
    void clear();

   protected:
   private:
    t_tls_container<quic_packet*, uint8> _packets;
};

}  // namespace net
}  // namespace hotplace

#endif
