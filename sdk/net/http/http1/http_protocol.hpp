/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http_protocol.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/1.x protocol interpreter used by network_server to identify incoming
 *         request bytes and assemble complete HTTP messages.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTPPROTOCOL__
#define __HOTPLACE_SDK_NET_HTTP_HTTPPROTOCOL__

#include <hotplace/sdk/net/http/types.hpp>
#include <hotplace/sdk/net/server/network_protocol.hpp>  // network_protocol
#include <string>

namespace hotplace {
class basic_stream;
namespace net {

namespace detail {
return_t decode_http1_chunked_body(const std::string& message, size_t body_begin, std::string* decoded_body);
}  // namespace detail

/**
 * @brief   HTTP/1.x protocol interpreter.
 * @details Implements the network_protocol interface so the network server can detect
 *          HTTP/1.x traffic and determine when a complete request is available.
 */
class HOTPLACE_NET_API http_protocol : public network_protocol {
   public:
    http_protocol();
    virtual ~http_protocol();

    /**
     * Parse one HTTP response from caller-owned accumulated bytes.
     * This client-side helper does not construct or mutate a network_protocol instance.
     * @param[in] stream - accumulated response bytes
     * @param[in] request_method - method of the request associated with this response
     * @param[in] eof - whether the response transport has reached EOF
     * @param[out] result - per-invocation framing result
     */
    static return_t read_response_stream(basic_stream* stream, const std::string& request_method, bool eof, network_protocol_parse_result_t* result);
    /**
     * @brief   Identify whether the supplied bytes begin an HTTP/1.x message.
     * @param[in] stream - (void*)
     * @param[in] stream_size - (size_t)
     * @return  error code (see error.hpp)
     */
    virtual return_t is_kind_of(void* stream, size_t stream_size) const;
    /**
     * @brief   Consume stream bytes and update the HTTP message assembly state.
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
    virtual return_t read_stream(basic_stream* stream, network_protocol_parse_result_t* result) override;
    /**
     * @brief   id
     */
    virtual const char* protocol_id() const;

   private:
    static return_t read_stream_impl(basic_stream* stream, network_protocol_parse_result_t* result, bool response_mode, const std::string& request_method, bool eof,
                                     size_t packet_size);
};

}  // namespace net
}  // namespace hotplace

#endif
