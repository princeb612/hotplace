/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_session.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Per-connection HTTP/2 state for request assembly, closed-stream identity, HPACK, and directional flow control.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2SESSION__
#define __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2SESSION__

#include <cstdint>
#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/net/http/hpack/hpack_dynamic_table.hpp>
#include <hotplace/sdk/net/http/http_request.hpp>
#include <hotplace/sdk/net/http/types.hpp>
#include <hotplace/sdk/net/server/network_protocol.hpp>
#include <map>
#include <set>

namespace hotplace {
namespace net {

/**
 * @brief HTTP/2 connection state shared with its stateless protocol interpreter.
 */
class HOTPLACE_NET_API http2_session : public network_protocol_extstate {
   public:
    http2_session();

    hpack_dynamic_table& get_hpack_dyntable() { return _hpack_dyntable; }
    hpack_dynamic_table& get_hpack_encoder_dyntable() { return _hpack_encoder_dyntable; }
    bool is_push_enabled() const { return _enable_push; }

    /** Queue response headers and flow-controlled DATA for one HTTP/2 stream. */
    return_t queue_response(uint32 stream_id, const binary_t& header_frames, const binary_t& body, bool data_frame, binary_t& output);

   private:
    friend class http2_protocol;
    return_t flush_pending_responses(uint32 stream_id, binary_t& output);
    return_t flush_pending_response(uint32 stream_id, binary_t& output);
    critical_section _lock;
    typedef std::map<uint32, http_request> headers_t;
    typedef std::map<uint32, bool> header_block_trailer_t;
    typedef std::map<uint32, bool> initial_headers_complete_t;
    typedef std::map<uint32, uint64> data_octets_t;
    typedef std::map<uint32, bool> end_stream_t;
    typedef std::map<uint32, bool> invalid_headers_t;
    typedef std::map<uint32, bool> header_block_field_seen_t;
    headers_t _headers;
    std::set<uint32> _closed_streams;
    header_block_trailer_t _header_block_trailer;
    initial_headers_complete_t _initial_headers_complete;
    data_octets_t _data_octets;
    end_stream_t _end_stream;
    invalid_headers_t _invalid_headers;
    header_block_field_seen_t _header_block_field_seen;
    typedef std::map<uint32, std::int64_t> flow_window_map_t;
    struct pending_response_t {
        binary_t body;
        size_t offset;
        bool data_frame;
        pending_response_t() : offset(0), data_frame(false) {}
    };
    flow_window_map_t _send_stream_windows;
    flow_window_map_t _receive_stream_windows;
    std::int64_t _send_connection_window;
    std::int64_t _receive_connection_window;
    uint32 _peer_initial_window_size;
    uint32 _local_initial_window_size;
    std::map<uint32, pending_response_t> _pending_responses;
    hpack_dynamic_table _hpack_dyntable;
    hpack_dynamic_table _hpack_encoder_dyntable;
    bool _enable_push;
};

}  // namespace net
}  // namespace hotplace

#endif
