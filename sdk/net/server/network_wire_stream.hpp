/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   network_wire_stream.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Typed queue for inbound and outbound transport wire bytes.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_SERVER_NETWORKWIRESTREAM__
#define __HOTPLACE_SDK_NET_SERVER_NETWORKWIRESTREAM__

#include <functional>
#include <hotplace/sdk/net/basic/types.hpp>
#include <hotplace/sdk/net/server/netstream_queue.hpp>
#include <list>
#include <utility>

namespace hotplace {
namespace net {

/**
 * @brief Queue of raw transport bytes on the socket side of the TLS adapter.
 * @details Owns inbound wire data and outbound transport bytes. Before Session attachment,
 *          a socket context may temporarily own a bootstrap instance of this same stream.
 */
class HOTPLACE_NET_API network_wire_stream : public netstream_queue<binary_t> {
   public:
    network_wire_stream() = default;
    ~network_wire_stream() override = default;

    /** Attach a socket context and adopt any wire bytes queued before Session creation. */
    return_t attach_send(socket_context_t* context);
    return_t enqueue_send(const binary_t& wire);
    return_t enqueue_send(binary_t&& wire);
    return_t flush_send(const std::function<return_t(const char*, size_t, size_t*)>& sender, bool* drained);
    /* Legacy output-named wrappers retained for source compatibility. */
    return_t attach_output(socket_context_t* context) { return attach_send(context); }
    return_t enqueue_output(const binary_t& wire) { return enqueue_send(wire); }
    return_t enqueue_output(binary_t&& wire) { return enqueue_send(std::move(wire)); }
    return_t flush_output(const std::function<return_t(const char*, size_t, size_t*)>& sender, bool* drained) { return flush_send(sender, drained); }
    return_t begin_async(const char** data, size_t* size);
    return_t complete_async(size_t transferred, bool succeeded, bool* drained);
    return_t complete_async(size_t transferred, bool succeeded, bool* drained, bool* discarded);
    void clear_send();
    void clear_output() { clear_send(); }

   private:
    return_t transfer_send_from(network_wire_stream* source);
    critical_section _send_lock;
    size_t _send_offset{0};
    bool _send_async_inflight{false};
    bool _send_clear_pending{false};
};

}  // namespace net
}  // namespace hotplace

#endif
