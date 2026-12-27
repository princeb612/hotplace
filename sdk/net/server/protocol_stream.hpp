/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   protocol_stream.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Typed queue for complete logical protocol units.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_SERVER_PROTOCOLSTREAM__
#define __HOTPLACE_SDK_NET_SERVER_PROTOCOLSTREAM__

#include <hotplace/sdk/net/server/netstream_queue.hpp>
#include <hotplace/sdk/net/server/network_protocol.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Queue of complete logical protocol units delivered to application consumers.
 * @details Owns only completed logical protocol data. It is not a Protocol Session and
 *          does not own protocol-specific connection state.
 */
class protocol_stream : public netstream_queue<network_protocol_send_t> {
   public:
    HOTPLACE_NET_API protocol_stream();
    HOTPLACE_NET_API ~protocol_stream() override;
};

}  // namespace net
}  // namespace hotplace

#endif
