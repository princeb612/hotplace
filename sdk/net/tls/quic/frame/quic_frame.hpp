/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_frame.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Base QUIC frame model and common wire codec for frame-type decoding,
 *         packet/session association, and frame-specific payload hooks.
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

#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAME__
#define __HOTPLACE_SDK_NET_TLS_QUIC_FRAME_QUICFRAME__

#include <hotplace/sdk/base/system/shared_instance.hpp>
#include <hotplace/sdk/net/tls/quic/types.hpp>
#include <hotplace/sdk/net/tls/tls/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Base representation of one QUIC frame.
 * @details Associates the frame with a TLS session and, when published, its packet and
 *          packet publisher. Concrete frame classes implement the type-specific payload
 *          codec; the base read/write methods coordinate frame parsing and serialization.
 * @example
 *          quic_frame_builder builder;
 *          quic_frame* frame = builder.set(quic_frame_type_ping).set(session).build();
 *          if (frame) {
 *              frame->write(from_client, wire);
 *              frame->release();
 *          }
 */
class HOTPLACE_NET_API quic_frame {
   public:
    quic_frame(quic_frame_t type, tls_session* session);
    virtual ~quic_frame();

    /** @brief Parse one QUIC frame from a packet payload and advance pos. */
    virtual return_t read(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    /** @brief Serialize the frame into the packet payload buffer. */
    virtual return_t write(tls_direction_t dir, binary_t& bin);
    virtual return_t write(tls_direction_t dir, const byte_t* stream, size_t size, size_t pos, size_t len, binary_t& bin);

    /** @brief Return the QUIC frame type identifier. */
    quic_frame_t get_type() const;
    /** @brief Return the associated TLS/QUIC session (borrowed pointer). */
    tls_session* get_session() const;

    void addref();
    void release();

    void set(quic_packet_publisher* publisher, quic_packet* packet);
    quic_packet_publisher* get_publisher();
    quic_packet* get_packet();

   protected:
    virtual return_t do_preprocess(tls_direction_t dir);
    virtual return_t do_postprocess(tls_direction_t dir);
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);
    virtual return_t do_write_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t pos, size_t len, binary_t& bin);

    void set_type(uint64 type);

   private:
    quic_frame_t _type;
    tls_session* _session;
    t_shared_reference<quic_frame> _shared;
    quic_packet_publisher* _publisher;
    quic_packet* _packet;
};

/**
 * @brief   read
 * @param[in] session - (tls_session*)
 * @param[in] stream - (const byte_t**)
 * @param[in] size - (size_t)
 * @param[in,out] pos - (size_t&)
 */
return_t quic_dump_frame(tls_session* session, const byte_t* stream, size_t size, size_t& pos, tls_direction_t dir = from_server);
return_t quic_dump_frame(tls_session* session, const binary_t frame, size_t& pos, tls_direction_t dir = from_server);

}  // namespace net
}  // namespace hotplace

#endif
