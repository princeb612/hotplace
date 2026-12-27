/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_protocol.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/2 protocol interpreter used by network_server to recognize the
 *         HTTP/2 connection preface and frame stream.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2PROTOCOL__
#define __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2PROTOCOL__

#include <hotplace/sdk/net/http/http_request.hpp>
#include <hotplace/sdk/net/http/types.hpp>
#include <hotplace/sdk/net/server/network_protocol.hpp>  // network_protocol

namespace hotplace {
namespace net {

class http2_session;

/**
 * @brief   HTTP/2 protocol interpreter.
 * @details Implements the network_protocol interface for HTTP/2 byte streams. The
 *          Frame semantics use connection state supplied by the transport session.
 */
class HOTPLACE_NET_API http2_protocol : public network_protocol {
   public:
    using network_protocol::read_stream;

    http2_protocol();
    virtual ~http2_protocol();
    /**
     * @brief   Identify whether the supplied bytes match the HTTP/2 protocol preface.
     * @param[in] stream - (void*)
     * @param[in] stream_size - (size_t)
     * @return  error code (see error.hpp)
     */
    virtual return_t is_kind_of(void* stream, size_t stream_size) const;
    /**
     * @brief   Consume stream bytes and report HTTP/2 protocol progress.
     * @param[in] stream - (IBufferStream*)
     * @param[in,out] consumed_size - (size_t*)
     * @param[out] state - (PROTOCOL_STATE*)
     *                                              PROTOCOL_STATE_COMPLETE
     *                                              PROTOCOL_STATE_CRASH : drop
     * @param[out] priority - (int* optional)
     * @return  error code (see error.hpp)
     * @remarks
     */
    virtual return_t read_stream(basic_stream* stream, size_t* consumed_size, protocol_state_t* state, int* priority = nullptr);
    /**
     * @brief   id
     */
    virtual const char* protocol_id() const;
    virtual network_protocol_extstate* create_extstate() const;
    return_t consume(http2_session* session, const byte_t* buf, size_t bufsize, http_request** request, binary_t& bin_resp) const;
};

}  // namespace net
}  // namespace hotplace

#endif
