/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   network_stream.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Network cleartext stream and stream declaration umbrella.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_SERVER_NETWORKSTREAM__
#define __HOTPLACE_SDK_NET_SERVER_NETWORKSTREAM__

#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/net/server/netstream_queue.hpp>
#include <hotplace/sdk/net/server/network_protocol.hpp>
#include <hotplace/sdk/net/server/types.hpp>

namespace hotplace {
namespace net {
class server_socket;
class network_protocol_group;
class protocol_stream;
struct socket_context_t;

/**
 * @brief Cleartext Network stage between the transport adapter and Protocol processing.
 * @details Receives adapter-produced plaintext before framing and owns ordered outbound
 *          plaintext until it is accepted by the selected adapter.
 */
class HOTPLACE_NET_API network_stream : public netstream_queue<network_protocol_send_t> {
    friend class network_protocol_dispatcher;

   public:
    network_stream();
    ~network_stream() override;
    /** Transfer staged transport Send data into this cleartext stream's ordered Send queue. */
    return_t enqueue_send_queue(send_queue<network_protocol_send_t>* staged);
    /** Append application cleartext after earlier Send items. */
    return_t enqueue_send(const byte_t* data, size_t size);
    /** Reserve the FIFO head, prepare it through the Adapter outside the Send Queue lock, then settle its progress. */
    return_t flush_send(server_socket* adapter, socket_context_t* context, bool* drained, bool settle_disposition = false);
    /* Legacy output-named wrappers retained for source compatibility. */
    return_t enqueue_output_queue(send_queue<network_protocol_send_t>* staged) { return enqueue_send_queue(staged); }
    return_t enqueue_output(const byte_t* data, size_t size) { return enqueue_send(data, size); }
    return_t flush_output(server_socket* adapter, socket_context_t* context, bool* drained, bool settle_disposition = false) {
        return flush_send(adapter, context, drained, settle_disposition);
    }
    return_t peek_disposition(network_protocol_send_kind_t* disposition);
    return_t take_disposition(network_protocol_send_kind_t* disposition);
    return_t begin_async(const char** data, size_t* size);
    return_t complete_async(size_t transferred, bool succeeded, bool* drained);
    /** Clear queued Send data without invalidating an outstanding asynchronous lease. */
    return_t clear_send();

   private:
    critical_section _send_lock;
    size_t _send_offset;
    bool _send_async_inflight;
    bool _send_prepare_inflight;
    bool _send_abort_pending;
    bool _send_clear_pending;

    /** Own accumulated-input parsing, retry, and exact-prefix queue retirement. */
    return_t dispatch_protocol_read(network_protocol_group* protocol_group, network_protocol* selected_protocol, protocol_stream* target,
                                    network_protocol_parse_result_t* parse_result = nullptr);
};
}  // namespace net
}  // namespace hotplace

#include <hotplace/sdk/net/server/network_protocol_dispatcher.hpp>
#include <hotplace/sdk/net/server/network_wire_stream.hpp>
#include <hotplace/sdk/net/server/protocol_stream.hpp>

#endif
