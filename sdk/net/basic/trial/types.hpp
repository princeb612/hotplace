/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   types.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Shared data types for the Trial network adapter's asynchronous socket
 *         producer/consumer and secure-record processing paths.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_TRIAL_TYPES__
#define __HOTPLACE_SDK_NET_BASIC_TRIAL_TYPES__

#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/net/tls/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Queued socket input unit used by the Trial producer/consumer path.
 *
 * Holds the received bytes in a basic_stream and the source address for
 * datagram transports. The constructor clears the address storage so an
 * unused or stream-oriented address field starts in a deterministic state.
 */
struct socket_buffer_t {
    basic_stream buffer;
    sockaddr_storage_t addr;  // UDP

    socket_buffer_t() { memset(&addr, 0, sizeof(addr)); }
};

}  // namespace net
}  // namespace hotplace

#endif
