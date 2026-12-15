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
namespace net {

namespace detail {
// Shared HTTP/1 chunk decoder used by protocol framing and request parsing.
return_t decode_http1_chunked_body(const std::string& message, size_t body_begin, std::string* decoded_body);
}  // namespace detail

enum class http_message_type_t {
    request,
    response,
};

/**
 * @brief   HTTP/1.x protocol interpreter.
 * @details Implements the network_protocol interface for HTTP/1.x detection and framing.
 *          It also supplies per-connection HTTP feature state for interim and rejection
 *          control responses without placing HTTP semantics in the generic network layer.
 */
class HOTPLACE_NET_API http_protocol : public network_protocol {
   public:
    http_protocol();
    explicit http_protocol(http_message_type_t type);
    /** @brief Construct a response parser with the originating request method for body-length precedence. */
    http_protocol(http_message_type_t type, const std::string& request_method);
    virtual ~http_protocol();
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
     * @param[in,out] request_size - (size_t*)
     * @param[out] state - (PROTOCOL_STATE*)
     *                                              PROTOCOL_STATE_COMPLETE
     *                                              PROTOCOL_STATE_CRASH : drop
     * @param[out] priority - (int* optional)
     * @return  error code (see error.hpp)
     * @remarks
     */
    virtual return_t read_stream(basic_stream* stream, size_t* request_size, protocol_state_t* state, int* priority = nullptr);
    /** @brief Create the HTTP-specific per-connection feature state used by the network protocol pipeline. */
    virtual network_protocol_session* create_session() const;
    /** @brief Mark transport EOF so close-delimited HTTP responses can be completed. */
    void set_end_of_stream(bool value = true);
    /**
     * @brief   id
     */
    virtual const char* protocol_id() const;

   private:
    http_message_type_t _message_type;
    std::string _request_method;
    bool _end_of_stream;
};

}  // namespace net
}  // namespace hotplace

#endif
