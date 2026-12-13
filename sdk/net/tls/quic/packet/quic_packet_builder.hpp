/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_packet_builder.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Fluent factory for selecting and constructing the concrete QUIC packet
 *         class from packet type, protection space, session, and direction.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_PACKET_QUICPACKETBUILDER__
#define __HOTPLACE_SDK_NET_TLS_QUIC_PACKET_QUICPACKETBUILDER__

#include <hotplace/sdk/base/stream/types.hpp>
#include <hotplace/sdk/net/tls/quic/packet/quic_packet.hpp>
#include <hotplace/sdk/net/tls/quic/types.hpp>
#include <hotplace/sdk/net/tls/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Builder for concrete QUIC packet objects.
 * @details Select the packet type, protection space, session, and direction. construct()
 *          requests packet-number construction before build() creates the selected packet.
 * @example
 *          quic_packet_builder builder;
 *          quic_packet* packet = builder.set(packet_type)
 *                                        .set(protection_space_t::initial)
 *                                        .set(session)
 *                                        .set(from_client)
 *                                        .construct()
 *                                        .build();
 */
class HOTPLACE_NET_API quic_packet_builder {
   public:
    quic_packet_builder();

    /** @brief Select the QUIC packet type. */
    quic_packet_builder& set(quic_packet_t type);
    /** @brief Select the packet-number and key-protection space. */
    quic_packet_builder& set(protection_space_t space);
    /** @brief Set the header's most-significant bits when decoding/constructing a packet. */
    quic_packet_builder& set_msb(uint8 msb);
    /** @brief Associate the TLS/QUIC session used for packet protection. */
    quic_packet_builder& set(tls_session* session);
    /** @brief Select the packet sender direction. */
    quic_packet_builder& set(tls_direction_t dir);
    /**
     * @brief Request construction of the packet number and associated header fields.
     */
    quic_packet_builder& construct();

    /** @brief Construct the selected packet; the caller owns the returned reference. */
    quic_packet* build();

   protected:
    tls_direction_t get_direction() const;
    uint8 get_msb() const;
    tls_session* get_session();
    bool is_construct() const;

   private:
    uint8 _type;
    uint8 _msb;
    tls_session* _session;
    tls_direction_t _dir;
    size_t _concat;
    bool _construct;
};

}  // namespace net
}  // namespace hotplace

#endif
