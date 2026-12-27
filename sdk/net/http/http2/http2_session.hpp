/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_session.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Per-connection HTTP/2 state for request assembly and HPACK management.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2SESSION__
#define __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2SESSION__

#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/net/http/hpack/hpack_dynamic_table.hpp>
#include <hotplace/sdk/net/http/http_request.hpp>
#include <hotplace/sdk/net/http/types.hpp>
#include <hotplace/sdk/net/server/network_protocol.hpp>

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

   private:
    friend class http2_protocol;
    critical_section _lock;
    typedef std::map<uint32, http_request> headers_t;
    typedef std::map<uint32, bool> header_block_trailer_t;
    typedef std::map<uint32, bool> initial_headers_complete_t;
    typedef std::map<uint32, uint64> data_octets_t;
    typedef std::map<uint32, bool> end_stream_t;
    typedef std::map<uint32, bool> invalid_headers_t;
    typedef std::map<uint32, bool> header_block_field_seen_t;
    headers_t _headers;
    header_block_trailer_t _header_block_trailer;
    initial_headers_complete_t _initial_headers_complete;
    data_octets_t _data_octets;
    end_stream_t _end_stream;
    invalid_headers_t _invalid_headers;
    header_block_field_seen_t _header_block_field_seen;
    hpack_dynamic_table _hpack_dyntable;
    hpack_dynamic_table _hpack_encoder_dyntable;
    bool _enable_push;
};

}  // namespace net
}  // namespace hotplace

#endif
