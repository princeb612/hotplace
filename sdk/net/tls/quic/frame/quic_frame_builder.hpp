/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_frame_builder.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Fluent factory for selecting a QUIC frame implementation and associating
 *         its session, direction, stream metadata, and packet context.
 *
 * Revision History
 * Date         Name                Description
 *
 * reference
 *  https://quic.xargs.org/
 *
 * studying...
 *
 * RFC 9000 QUIC: A UDP-Based Multiplexed and Secure Transport
 * RFC 9001 Using TLS to Secure QUIC
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAMEBUILDER__
#define __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAMEBUILDER__

#include <hotplace/sdk/net/tls/quic/types.hpp>
#include <hotplace/sdk/net/tls/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Builder for concrete QUIC frame objects.
 * @details Select the frame type and session, then provide any required direction,
 *          stream type/identifier, packet, or ALPN context before build(). The returned
 *          frame is reference-counted and the caller owns its initial reference.
 * @example
 *          quic_frame_builder builder;
 *          auto frame = builder.set(type).set(session).build();
 *          if (frame) {
 *              frame->release();
 *          }
 */
class HOTPLACE_NET_API quic_frame_builder {
   public:
    quic_frame_builder();

    /** @brief Select the QUIC frame type to construct. */
    quic_frame_builder& set(quic_frame_t type);
    /** @brief Associate the TLS/QUIC session used by the frame. */
    quic_frame_builder& set(tls_session* session);
    /** @brief Select the sender direction for directional frame processing. */
    quic_frame_builder& set(tls_direction_t dir);
    /** @brief Set the stream identifier and unidirectional stream type metadata. */
    quic_frame_builder& set(uint64 streamid, uint8 unitype);
    /** @brief Associate the packet that will contain the constructed frame. */
    quic_frame_builder& set(quic_packet* packet);
    /** @brief Set the negotiated ALPN identifier used by HTTP/3 stream frame selection. */
    quic_frame_builder& enable_alpn(const std::string& alpn);
    /** @brief Enable context-sensitive construction of the selected frame. */
    quic_frame_builder& construct();

    /** @brief Construct the selected frame; the caller owns the returned reference. */
    quic_frame* build();

   protected:
    quic_frame_t get_type() const;
    tls_session* get_session();
    tls_direction_t get_direction() const;
    uint64 get_streamid() const;
    quic_packet* get_packet();
    bool is_construct() const;

   private:
    quic_frame_t _type;
    tls_session* _session;
    tls_direction_t _dir;
    uint64 _streamid;
    uint8 _unitype;
    quic_packet* _packet;
    std::string _alpn;
    bool _construct;
};

}  // namespace net
}  // namespace hotplace

#endif
