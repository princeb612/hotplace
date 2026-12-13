/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_packet_version_negotiation.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   QUIC Version Negotiation long-header packet containing the versions
 *         supported by the endpoint responding to an unsupported version.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_PACKET_QUICPACKETVERSIONNEGOTIATION__
#define __HOTPLACE_SDK_NET_TLS_QUIC_PACKET_QUICPACKETVERSIONNEGOTIATION__

#include <hotplace/sdk/net/tls/quic/packet/quic_packet.hpp>

namespace hotplace {
namespace net {

/**
 * @brief QUIC Version Negotiation packet.
 * @details Carries the connection IDs and a list of supported 32-bit version values.
 *          The packet is not protected and is used before a version is selected.
 */
class HOTPLACE_NET_API quic_packet_version_negotiation : public quic_packet {
   public:
    quic_packet_version_negotiation(tls_session* session);
    quic_packet_version_negotiation(const quic_packet_version_negotiation& other);
    virtual ~quic_packet_version_negotiation();

   protected:
   private:
    /**
     * Figure 14: Version Negotiation Packet
     *  Supported Version (32) ...,
     */
    std::vector<uint32> _version;
};

}  // namespace net
}  // namespace hotplace

#endif
