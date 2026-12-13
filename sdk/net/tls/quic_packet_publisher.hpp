/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_packet_publisher.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   QUIC packet publisher that assembles TLS CRYPTO, QUIC control/data frames,
 *         HTTP/3 frames, and QPACK stream bytes into protected packets and datagrams.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_QUICPACKETPUBLISHER__
#define __HOTPLACE_SDK_NET_TLS_QUICPACKETPUBLISHER__

#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/net/http/compression/http_header_compression_stream.hpp>
#include <hotplace/sdk/net/http/http3/http3_frames.hpp>
#include <hotplace/sdk/net/tls/quic/frame/quic_frame_http3_stream.hpp>
#include <hotplace/sdk/net/tls/quic/frame/quic_frame_stream.hpp>
#include <hotplace/sdk/net/tls/quic/frame/quic_frames.hpp>
#include <hotplace/sdk/net/tls/quic/packet/quic_packets.hpp>
#include <hotplace/sdk/net/tls/quic/types.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshakes.hpp>
#include <queue>
#include <set>

namespace hotplace {
namespace net {

/** Options controlling packet padding and ACK frame inclusion during publication. */
enum quic_packet_flag_t {
    quic_pad_packet = (1 << 0),
    quic_ack_packet = (1 << 1),
};

/** A bounded slice of a CRYPTO or STREAM byte sequence selected for packetization. */
struct segment_t {
    const byte_t* stream;  // stream
    size_t size;           // size of stream
    size_t limit;          // segment size
    size_t pos;            // position
    size_t len;            // length

    segment_t() { clear(); }
    void clear() {
        stream = nullptr;
        size = 0;
        limit = 0;
        pos = 0;
        len = 0;
    }
    void calc(size_t bumper) {
        auto capacity = size - pos;
        auto l = (limit - bumper);
        len = (capacity < l) ? capacity : l;
    }
};

/**
 * @brief QUIC packet and stream publisher.
 * @details Queues handshake messages, QUIC frames, HTTP/3 frames, and QPACK stream
 *          instructions, then segments them by protection space and configured payload
 *          size. publish() serializes each packet through the transport callback; consume()
 *          exposes received stream/CRYPTO data as bounded segments.
 * @example
 *          quic_packet_publisher publisher;
 *          // ACK, CRYPTO[SH], PADDING
 *          publisher.set_session(session)
 *              .set_flags(flags)
 *              .add(tls_handshake_type_t::server_hello, dir)
 *              .publish(dir, [&](tls_session* session, binary_t& packet) -> void { do_something(); });
 */
class HOTPLACE_NET_API quic_packet_publisher {
   public:
    quic_packet_publisher();
    ~quic_packet_publisher();

    /** @brief Associate the TLS/QUIC session whose keys and connection IDs protect packets. */
    quic_packet_publisher& set_session(tls_session* session);
    /** @brief Set the target QUIC packet payload size used during segmentation. */
    quic_packet_publisher& set_payload_size(size_t size);

    /**
     * @param[in] flags - (uint32) see quic_packet_flag_t
     */
    quic_packet_publisher& set_flags(uint32 flags);

    tls_session* get_session() const;
    size_t get_payload_size() const;
    uint32 get_flags() const;

    /**
     * @brief Queue a TLS handshake message to be carried in QUIC CRYPTO frames.
     * @par QUIC CRYPTO FRAME
     * @param[in] type - (tls_handshake_type_t)
     * @param[in] dir - (tls_direction_t)
     * @param[in] func - (std::function<return_t(tls_handshake*, tls_direction_t)> optional)
     * @example
     *          // EE
     *          publisher.set_session(session)
     *              .set_flags(flags)
     *              .add(tls_handshake_type_t::encrypted_extensions, dir,
     *                   [](tls_handshake* handshake, tls_direction_t dir) -> return_t {
     *                       handshake->get_extensions()
     *                           .add(tls_extension_type_t::sni, dir, handshake,
     *                                [](tls_extension* extension) -> return_t {
     *                                    (*(tls_extension_sni*)extension).set_hostname("localhost");
     *                                    return errorcode_t::success;
     *                                })
     *                           .add(tls_extension_type_t::alpn, dir, handshake,
     *                                [](tls_extension* extension) -> return_t {
     *                                    binary_t protocols;
     *                                    binary_append(protocols, uint8(2));
     *                                    binary_append(protocols, "h3");
     *                                    (*(tls_extension_alpn*)extension).set_protocols(protocols);
     *                                    return errorcode_t::success;
     *                                })
     *                           .add(tls_extension_type_t::quic_transport_parameters, dir, handshake,  //
     *                                [](tls_extension* extension) -> return_t {
     *                                    (*(tls_extension_quic_transport_parameters*)extension)
     *                                        .set(quic_param_initial_max_stream_data_bidi_local, 0x20000)
     *                                        .set(quic_param_stateless_reset_token, binary_t())
     *                                        .set(quic_param_initial_max_stream_data_uni, 0x20000)
     *                                        .set(quic_param_initial_source_connection_id, binary_t())
     *                                        .set(quic_param_version_information, binary_t())
     *                                        .set(quic_param_initial_max_data, 0x30000)
     *                                        .set(quic_param_original_destination_connection_id, binary_t())
     *                                        .set(quic_param_max_idle_timeout, 240000)
     *                                        .set(quic_param_initial_max_streams_uni, 103)
     *                                        .set(quic_param_initial_max_stream_data_bidi_remote, 0x20000)
     *                                        .set(quic_param_google_version, binary_t())
     *                                        .set(quic_param_max_datagram_frame_size, 0x10000)
     *                                        .set(quic_param_max_udp_payload_size, max_udp_payload_size)
     *                                        .set(quic_param_initial_max_streams_bidi, 100);
     *                                    return errorcode_t::success;
     *                                });
     *                       return errorcode_t::success;
     *                   })
     *              .publish(dir, [&](tls_session* session, binary_t& packet) -> void { do_something(); });
     */
    quic_packet_publisher& add(tls_handshake_type_t type, tls_direction_t dir, std::function<return_t(tls_handshake*, tls_direction_t)> func = nullptr);
    /**
     * @brief Queue a QUIC frame to be included in a packet.
     * @par QUIC FRAME (1-RTT)
     * @param[in] type - (quic_frame_t)
     * @param[in] func - (std::function<return_t(quic_frame*)> optional)
     * @example
     *          publisher.set_session(session)
     *              .set_flags(flags)
     *              .add(quic_frame_type_ping)
     *              .add(quic_frame_type_ack)
     *              .publish(dir, [&](tls_session* session, binary_t& packet) -> void { do_something(); });
     */
    quic_packet_publisher& add(quic_frame_t type, std::function<return_t(quic_frame*)> func = nullptr);
    /**
     * @brief Queue an HTTP/3 frame on the specified QUIC stream.
     * @par STREAM FRAME (1-RTT)
     * @param[in] stream_id - (uint64)
     * @param[in] uni_type - (uint8)
     * @param[in] type - (h3_frame_t)
     * @param[in] func - (std::function<return_t(http3_frame*)> optional)
     * @example
     *          publisher.set_session(session)
     *             .add_stream(quic_stream_server_uni, h3_control_stream, h3_frame_settings,
     *                         [&](http3_frame* frame) -> return_t {
     *                             return_t ret = errorcode_t::success;
     *                             http3_frame_settings* settings = (http3_frame_settings*)frame;
     *                             (*settings)
     *                                 .set(h3_settings_qpack_max_table_capacity, 0x10000)
     *                                 .set(h3_settings_max_field_section_size, 0x10000)
     *                                 .set(h3_settings_qpack_blocked_streams, 100)
     *                                 .set(h3_settings_enable_connect_protocol, 1)
     *                                 .set(h3_settings_h3_datagram, 1);
     *                             return ret;
     *                         })
     *              .publish(dir, [&](tls_session* session, binary_t& packet) -> void { do_something(); });
     */
    quic_packet_publisher& add_stream(uint64 stream_id, uint8 uni_type, h3_frame_t type, std::function<return_t(http3_frame*)> func = nullptr);
    /**
     * @brief Queue QPACK encoder/decoder instructions on a unidirectional stream.
     * @param[in] stream_id - (uint64)
     * @param[in] uni_type - (uint8)
     * @param[in] func - (std::function<return_t(qpack_stream&)> optional)
     * @example
     *          publisher.set_session(session)
     *              .set_flags(flags)
     *              .add_stream(6, h3_qpack_encoder_stream,
     *                          [](qpack_stream& stream) -> return_t {
     *                              stream.set_encode_flags(qpack_indexing | qpack_huffman | qpack_intermediary)
     *                                  .set_capacity(4096)
     *                                  .encode_header(":authority", "localhost")
     *                                  .encode_header("user-agent", "hotplace 1.58.864");
     *                              return errorcode_t::success;
     *                          })
     *              .publish(dir, [&](tls_session* session, binary_t& packet) -> void { do_something(); });
     */
    quic_packet_publisher& add_stream(uint64 stream_id, uint8 uni_type, std::function<return_t(qpack_stream&)> func = nullptr);

    /** @brief Packetize queued entries and send each serialized packet to the callback. */
    return_t publish(tls_direction_t dir, std::function<void(tls_session*, binary_t&)> func);

    /** @brief Extract received CRYPTO/STREAM payload slices from a packet for reassembly. */
    return_t consume(quic_packet* packet, size_t paid, std::function<return_t(segment_t& segment)> func);

    /** @brief Access the queued TLS handshake messages awaiting CRYPTO-frame publication. */
    tls_handshakes& get_handshakes();

    /**
     * @example
     *          publisher
     *              .publish(dir, lambda_publish)
     *              .for_each_pkn([](protection_space_t space, uint64 pkn) -> void {
     *                                // do something
     *                            });
     */
    /** @brief Visit packet numbers published in each QUIC protection space. */
    void for_each_pkn(std::function<void(protection_space_t, uint64)> func);

   protected:
    return_t probe_spaces(std::set<protection_space_t>& spaces);
    return_t prepare_packet_cid(quic_packet* packet, protection_space_t space, tls_direction_t dir);
    return_t publish_space(protection_space_t space, tls_direction_t dir, uint32 flags, std::list<binary_t>& container);

   private:
    tls_session* _session;
    size_t _payload_size;
    uint32 _flags;

    // QUIC CRYPTO FRAME
    tls_handshakes _handshakes;

    enum frame_entry_enum {
        frame_entry_quic = 1,
        frame_entry_h3frame = 2,
        frame_entry_qpack = 3,
    };
    // QUIC FRANE
    // QUIC STREAM FRAME (HTTP/3)
    struct frame_entry_t {
        frame_entry_enum how;

        quic_frame_t type;
        std::function<return_t(quic_frame*)> func;  // QUIC FRAME

        uint64 stream_id;
        uint8 uni_stream_type;

        http3_frame* frame;  // HTTP/3 FRAME
        binary_t bin;        // QPACK ENCODER/DECODER

        frame_entry_t() : how(frame_entry_quic), type(quic_frame_type_padding), stream_id(0), uni_stream_type(0), frame(nullptr) {}
    };
    std::list<frame_entry_t> _frame_layout;

    // segmentation (CRYPTO, STREAM)
    struct entry_t {
        frame_entry_enum how;

        quic_frame_t type;
        binary_t bin;
        size_t pos;
        uint64 stream_id;
        uint8 uni_stream_type;
        std::function<return_t(quic_frame*)> func;

        entry_t() : type(quic_frame_type_padding), pos(0), stream_id(0), uni_stream_type(0) {}
        ~entry_t() {}
    };
    critical_section _lock;
    /**
     * segmentation
     */
    std::map<protection_space_t, std::list<entry_t>> _segment;
    /**
     * PKNs published
     */
    std::map<protection_space_t, std::set<uint64>> _pkns_published;
    // simple
    //  std::map<protection_space_t, t_binaries<uint32>> _retrans;
    // complex
    //  handshake 5 + application 6
};

}  // namespace net
}  // namespace hotplace

#endif
