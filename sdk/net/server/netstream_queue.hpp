/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   netstream_queue.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Bidirectional stream queue composition.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_SERVER_NETWORKSTREAMQUEUE__
#define __HOTPLACE_SDK_NET_SERVER_NETWORKSTREAMQUEUE__

#include <hotplace/sdk/net/server/read_queue.hpp>
#include <hotplace/sdk/net/server/send_queue.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Compose independent inbound and typed outbound queue directions.
 * @details Read storage is shared by all stream stages; outbound storage is
 *          typed by each concrete stage so wire bytes and Network output
 *          dispositions remain distinct.
 */
template <typename T>
class HOTPLACE_NET_API netstream_queue : public read_queue, public send_queue<T> {
   public:
    using read_queue_type = read_queue;
    using send_queue_type = send_queue<T>;

    netstream_queue() = default;
    ~netstream_queue() override = default;

    read_queue_type& get_read_queue() { return *this; }
    const read_queue_type& get_read_queue() const { return *this; }

    send_queue_type& get_send_queue() { return *this; }
    const send_queue_type& get_send_queue() const { return *this; }
};

}  // namespace net
}  // namespace hotplace
#endif
