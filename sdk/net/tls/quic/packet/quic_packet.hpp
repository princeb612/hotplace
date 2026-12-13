/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_packet.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Base QUIC packet model and common long-/short-header codec for connection IDs,
 *         packet numbers, payload protection, and contained frame collections.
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

#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_PACKET_QUICPACKET__
#define __HOTPLACE_SDK_NET_TLS_QUIC_PACKET_QUICPACKET__

#include <hotplace/sdk/base/nostd/binary.hpp>
#include <hotplace/sdk/base/system/shared_instance.hpp>
#include <hotplace/sdk/net/tls/quic/frame/quic_frames.hpp>
#include <hotplace/sdk/net/tls/quic/types.hpp>
#include <hotplace/sdk/net/tls/tls/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Base representation of a QUIC packet.
 * @details Holds packet type, version, source/destination connection IDs, packet number,
 *          payload, and frames. Concrete packet classes specialize long- or short-header
 *          parsing and protection for Initial, 0-RTT, Handshake, Retry, and 1-RTT packets.
 * @example
 *          quic_packet_builder builder;
 *          quic_packet* packet = builder.set(packet_type).set(session).set(from_client).construct().build();
 *          if (packet) {
 *              packet->write(from_client, wire);
 *              packet->release();
 *          }
 * @see RFC 9000 §17 Packet Formats, RFC 9001 Using TLS to Secure QUIC
 */
class HOTPLACE_NET_API quic_packet {
   public:
    quic_packet(tls_session* session);
    quic_packet(quic_packet_t type, tls_session* session);
    quic_packet(const quic_packet& other);
    virtual ~quic_packet();

    /**
     * @brief   Return the packet type represented by this object.
     */
    uint8 get_type() const;
    /**
     * @brief   Decode the packet type and header form from the first header byte.
     * @param[in] hdr - (uint8)
     * @param[out] type - (uint8&)
     * @param[out] is_longheader - (bool&)
     */
    void get_type(uint8 hdr, uint8& type, bool& is_longheader) const;
    /**
     * @brief   Encode the packet type and header form into the first header byte.
     * @param[in] type - (uint8)
     * @param[out] hdr - (uint8&)
     * @param[out] is_longheader - (bool&)
     */
    void set_type(uint8 type, uint8& hdr, bool& is_longheader);
    /**
     * @brief   Return the QUIC version carried by the packet.
     */
    uint32 get_version() const;
    /**
     * @brief   Set or retrieve the destination connection ID.
     * @param[in] cid - (const binary_t&) DCID
     */
    quic_packet& set_dcid(const binary_t& cid);
    /**
     * @brief   Set or retrieve the source connection ID.
     * @param[in] cid - (const binary_t&) SCID
     */
    quic_packet& set_scid(const binary_t& cid);
    /**
     * @brief   Return the destination connection ID.
     */
    const binary_t& get_dcid() const;
    /**
     * @brief   Return the source connection ID.
     */
    const binary_t& get_scid() const;

    /**
     * @brief   Parse one QUIC packet and advance the input cursor.
     * @param[in] dir - (tls_direction_t)
     * @param[in] stream - (const byte_t*)
     * @param[in] size - (size_t)
     * @param[in,out] pos - (size_t&)
     * @remarks
     */
    virtual return_t read(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t read(tls_direction_t dir, const binary_t& bin, size_t& pos);

    /**
     * @brief   Serialize the packet header, protected payload, and authentication tag.
     * @param[in] dir - (tls_direction_t)
     * @param[out] packet - (binary_t&) header || ciphertext || tag
     */
    virtual return_t write(tls_direction_t dir, binary_t& packet);
    /**
     * @brief   Serialize the packet header and protected payload/tag into separate buffers.
     * @param[in] dir - (tls_direction_t)
     * @param[out] header - (binary_t&)
     * @param[out] ciphertag - (binary_t&) ciphertext || tag
     */
    virtual return_t write(tls_direction_t dir, binary_t& header, binary_t& ciphertag);

    virtual return_t write_unprotected_header(binary_t& packet);

    /*
     * @brief   Set the packet number and optionally its encoded byte length.
     * @param[in] pn - (uint32)
     * @param[in] len - (uint8 optional)
     * @sample
     *          packet.set_pn(0x00000000, 1); // 00
     *          packet.set_pn(0x00000000, 4); // 00000000
     *          packet.set_pn(0x00000000);    // 00
     *          packet.set_pn(0x12345678, 4); // 12345678
     *          packet.set_pn(0x12345678);    // 12345678
     *
     * @remarks
     *          Initial, 1-RTT, Handshake, 0-RTT
     *          Packet Number (8..32)
     *          pn_length = (_ht & 0x03) + 1
     *
     */
    virtual void set_pn(uint32 pn, uint8 len = 0);
    uint8 get_pn_length() const;
    uint8 get_pn_length(uint8 ht) const;
    uint32 get_pn() const;

    quic_frames& get_quic_frames();
    quic_packet& operator<<(quic_frame* frame);

    /**
     * @remarks for a test
     */
    quic_packet& set_payload(const binary_t& payload);
    quic_packet& set_payload(const byte_t* stream, size_t size);
    const binary_t& get_payload();

    tls_session* get_session() const;
    void set_session(tls_session* session);

    void addref();
    void release();
    uint32 get_flags() const;

    size_t get_max_payload_size() const;
    virtual size_t estimate_overhead() const;

   protected:
    virtual return_t do_read_header(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos, size_t& pos_unprotect);
    virtual return_t do_read(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos, size_t pos_unprotect);
    return_t do_unprotect(tls_direction_t dir, const byte_t* stream, size_t size, size_t pos, protection_space_t space);
    virtual return_t do_write_header(binary_t& packet, const binary_t& body = binary_t());
    virtual return_t do_write_body(tls_direction_t dir, binary_t& body);
    virtual return_t do_write(tls_direction_t dir, binary_t& header, binary_t& ciphertag);

    /**
     * @brief   dump
     */
    void dump();

    /**
     * @brief   protect
     * @param[in] dir - (tls_direction_t)
     * @param[in] space - (protection_space_t)
     * @param[in] bin_ciphertext - (const binary_t&)
     * @param[in] hdr - (uint8)
     * @param[in] pn_length - (uint8)
     * @param[in,out] bin_pn - (binary_t&)
     * @param[in,out] bin_protected_header - (binary_t&)
     */
    return_t header_protect(tls_direction_t dir, protection_space_t space, const binary_t& bin_ciphertext, uint8 hdr, uint8 pn_length, binary_t& bin_pn,
                            binary_t& bin_protected_header);
    /**
     * @brief   unprotect
     * @param[in] dir - (tls_direction_t)
     * @param[in] stream - (const byte_t*) packet number ...
     * @param[in] size - (size_t)
     * @param[in] space - (protection_space_t)
     * @param[in,out] hdr - (uint8&)
     * @param[out] pn - (uint32&)
     * @param[in,out] bin_payload - (binary_t&)
     */
    return_t header_unprotect(tls_direction_t dir, const byte_t* stream, size_t size, protection_space_t space, uint8& hdr, uint32& pn, binary_t& bin_payload);

    /**
     * @brief   version
     */
    quic_packet& set_version();

   protected:
    uint8 _type;
    uint8 _ht;              // header type, public flag
    tls_session* _session;  // session
    uint32 _version;        // version
    uint32 _pn;             // packet number
    binary_t _dcid;         // destination
    binary_t _scid;         // source
    binary_t _payload;
    binary_t _tag;
    quic_frames _frames;

    t_shared_reference<quic_packet> _shared;
};

/**
 * @brief   QUIC packet MSB
 * @param[in] version - (uint32) see quic_version_t
 * @param[in] hdr - (uint8)
 * @param[out] type - (uint8&) see quic_packet_t
 * @param[out] is_longheader - (bool&)
 */
HOTPLACE_NET_API void quic_packet_get_type(uint32 version, uint8 hdr, uint8& type, bool& is_longheader);
/**
 * @brief   QUIC packet MSB
 * @param[in] version - (uint32)
 * @param[in] type - (uint8)
 * @param[out] hdr - (uint8&)
 * @param[out] is_longheader - (bool&)
 */
HOTPLACE_NET_API void quic_packet_set_type(uint32 version, uint8 type, uint8& hdr, bool& is_longheader);

HOTPLACE_NET_API return_t quic_read_packet(uint8& type, tls_session* session, tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
HOTPLACE_NET_API return_t quic_read_packet(uint8& type, tls_session* session, tls_direction_t dir, const binary_t& packet);

/**
 *                              TYPE VERSION len(DCID) DCID len(SCID) SCID TOKEN PN
 *  quic_packet_type_initial      O     O       O        O       O      O     O   O
 *  quic_packet_type_handshake    O     O       O        O       O      O         O
 *  quic_packet_type_1_rtt        O                      O                        O
 */
HOTPLACE_NET_API uint32 estimate_quic_packet_size(uint8 type, uint8 dcidlen, uint8 scidlen, uint8 tokenlen, uint8 pnl, uint16 payload, uint8 taglen);

}  // namespace net
}  // namespace hotplace

#endif
