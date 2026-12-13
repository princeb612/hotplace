/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_frames.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Ordered collection and batch codec for QUIC frames carried in one packet
 *         payload, with helpers for constructing ordinary and HTTP/3 stream frames.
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

#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAMES__
#define __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAMES__

#include <hotplace/sdk/net/tls/quic/frame/quic_frame.hpp>
#include <hotplace/sdk/net/tls/quic/types.hpp>
#include <hotplace/sdk/net/tls/tls_container.hpp>
#include <hotplace/sdk/net/tls/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Collection and codec for QUIC frames in one packet payload.
 * @details read()/write() parse or serialize frames in wire order. The collection can
 *          construct frame types directly or select HTTP/3-aware STREAM frames through
 *          add_h3(). Its underlying TLS container provides reference management and a
 *          distinct-type policy that callers can inspect or adjust through get_container().
 * @example
 *          quic_frames frames(session);
 *          frames.add(quic_frame_type_ping, session);
 *          frames.write(from_client, payload);
 */
class HOTPLACE_NET_API quic_frames {
   public:
    /**
     * @constructor
     */
    quic_frames();
    /**
     * @constructor
     */
    quic_frames(tls_session* session);

    /** @brief Parse consecutive QUIC frames from a packet payload. */
    return_t read(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    return_t read(tls_direction_t dir, const binary_t& bin);
    /** @brief Serialize the stored frames in insertion order. */
    return_t write(tls_direction_t dir, binary_t& bin);

    /**
     * t_tls_distinct_container
     */
    return_t add(quic_frame* frame, bool upref = false);
    quic_frames& add(quic_frame_t type, tls_session* session, std::function<return_t(quic_frame*)> func = nullptr, bool upref = false);
    /** @brief Construct and append an HTTP/3-aware frame for the selected stream context. */
    quic_frames& add_h3(quic_frame_t type, tls_session* session, std::function<return_t(quic_frame*)> func = nullptr, bool upref = false);
    quic_frames& operator<<(quic_frame* frame);
    return_t for_each(std::function<return_t(quic_frame*)> func);
    quic_frame* get(uint8 type, bool upref = false);
    quic_frame* getat(size_t index, bool upref = false);
    quic_frame* operator[](size_t index);
    bool empty() const;
    size_t size() const;
    void clear();

    tls_session* get_session();
    void set_session(tls_session* session);
    /**
     * return true if there is any frame other than ACK, PADDING
     */
    /** @brief Return true when the collection contains a frame other than ACK or PADDING. */
    bool is_significant();

    t_tls_distinct_container<quic_frame*, uint64>& get_container();

   protected:
   private:
    t_tls_distinct_container<quic_frame*, uint64> _frames;  // quic_frame_t
    tls_session* _session;
};

}  // namespace net
}  // namespace hotplace

#endif
