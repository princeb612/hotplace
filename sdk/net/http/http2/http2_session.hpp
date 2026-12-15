/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_session.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Per-connection HTTP/2 state for frame processing, request assembly,
 *         stream metadata, and HPACK dynamic-table management.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2SESSION__
#define __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2SESSION__

#include <hotplace/sdk/net/http/hpack/hpack_dynamic_table.hpp>
#include <hotplace/sdk/net/http/http_request.hpp>
#include <hotplace/sdk/net/http/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Server-side HTTP/2 connection session state.
 * @details Keep one session per HTTP/2 server connection. consume() processes frames
 *          received from the client, maintains request fragments by stream identifier,
 *          checks a present Content-Length against decoded DATA content octets, and keeps
 *          trailing HEADERS in the request's separate trailer collection. A completed
 *          request is exposed only after the stream completion flags are observed.
 *          Client-originated PUSH_PROMISE frames are connection errors because a client
 *          cannot initiate server push.
 * @example
 *          http2_session session;
 *          http_request* request = nullptr;
 *          binary_t response_frames;
 *          session.consume(data, size, &request, response_frames);
 */
class HOTPLACE_NET_API http2_session {
   public:
    http2_session();

    /**
     * @brief   Process a multiplexer event and dispatch any completed HTTP/2 request.
     * @param[in] type - (uint32)
     * @param[in] data_count - (uint32)
     * @param[in] data_array - (void*[]) Array of callback data values.
     * @param[in] server - (http_server*)
     * @param[out] request - (http_request** optional) can be nullptr if END_HEADERS, END_STREAM is not set
     */
    http2_session& consume(uint32 type, uint32 data_count, void* data_array[], http_server* server, http_request** request);
    /** @brief Parse a byte sequence of HTTP/2 frames and collect generated response frames. */
    return_t consume(const byte_t* buf, size_t bufsize, http_request** request, binary_t& bin_resp);

    /** @brief Access this connection's HPACK dynamic table. */
    hpack_dynamic_table& get_hpack_dyntable();

    /**
     * @brief   enable push
     * @remarks
     *          RFC 7540 6.5.2.  Defined SETTINGS Parameters
     *            SETTINGS_ENABLE_PUSH (0x2):
     *              This setting can be used to disable server push (Section 8.2).
     *              An endpoint MUST NOT send a PUSH_PROMISE frame if it receives this parameter set to a value of 0.
     */
    http2_session& enable_push(bool enable);
    bool is_push_enabled();

   protected:
   private:
    critical_section _lock;
    typedef std::map<uint32, uint8> flags_t;
    typedef std::map<uint32, http_request> headers_t;
    flags_t _flags;
    headers_t _headers;  // map<stream_identifier, http_request>
    hpack_dynamic_table _hpack_dyntable;
    uint32 _last_stream_id;  // highest request stream identifier processed by this server
    bool _enable_push;
};

}  // namespace net
}  // namespace hotplace

#endif
