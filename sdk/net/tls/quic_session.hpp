/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_session.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   QUIC connection state for connection IDs, peer settings, QPACK dynamic-table
 *         state, packet-number acknowledgments, stream metadata, and packet publication.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_QUICSESSION__
#define __HOTPLACE_SDK_NET_TLS_QUICSESSION__

#include <hotplace/sdk/base/nostd/binaries.hpp>
#include <hotplace/sdk/base/nostd/keyvalue.hpp>
#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/net/http/qpack/qpack_dynamic_table.hpp>
#include <hotplace/sdk/net/http/qpack/qpack_encoder.hpp>
#include <hotplace/sdk/net/tls/quic/types.hpp>
#include <hotplace/sdk/net/tls/quic_packet_publisher.hpp>
#include <hotplace/sdk/net/tls/quic_streams.hpp>
#include <hotplace/sdk/net/tls/types.hpp>
#include <queue>

namespace hotplace {
namespace net {

/**
 * @brief Per-connection QUIC state container.
 * @details Maintains connection-ID tracking, negotiated settings, the QPACK dynamic table,
 *          acknowledged packet-number ranges by protection space, stream metadata, and the
 *          packet publisher. Keep one instance per QUIC connection.
 * @example
 *          quic_session session;
 *          session.get_setting().set(quic_param_max_idle_timeout, 30000);
 *          session.get_streams().set_unistream_type(stream_id, h3_control_stream);
 */
class HOTPLACE_NET_API quic_session {
   public:
    quic_session();
    ~quic_session();

    /**
     * NCI
     */
    /** @brief Access the connection-ID sequence-to-value tracker. */
    std::map<uint64, binary_t>& get_cid_tracker();
    /**
     * setting
     */
    /** @brief Access negotiated peer/local QUIC transport settings. */
    t_key_value<uint64, uint64>& get_setting();
    /**
     * settings, headers
     */
    /** @brief Access the QPACK dynamic table associated with this connection. */
    qpack_dynamic_table& get_dynamic_table();
    /**
     * add pkn when reading packet
     * quic_frame_ack reference this
     */
    /** @brief Access received packet-number ranges for the selected protection space. */
    t_range_set<uint32>& get_pkns(protection_space_t space);
    /**
     * stream
     */
    /** @brief Access the connection's QUIC stream metadata registry. */
    quic_streams& get_streams();
    /**
     * publisher
     */
    /** @brief Access the publisher that assembles outbound QUIC packets. */
    quic_packet_publisher& get_quic_packet_publisher();

   protected:
   private:
    // NCI
    std::map<uint64, binary_t> _cid_tracker;
    // setting
    t_key_value<uint64, uint64> _setting;
    // settings, headers
    qpack_dynamic_table _qpack_dyntable;
    // ack
    std::map<protection_space_t, t_range_set<uint32>> _pkn;
    // stream
    quic_streams _streams;
    // publisjer
    quic_packet_publisher _quic_packet_publisher;
};

}  // namespace net
}  // namespace hotplace

#endif
