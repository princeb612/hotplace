/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   netstream_base.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Common byte-queue interface for independent Network stream stages.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_SERVER_NETWORKSTREAMBASE__
#define __HOTPLACE_SDK_NET_SERVER_NETWORKSTREAMBASE__

#include <hotplace/sdk/base/stream/types.hpp>
#include <hotplace/sdk/net/server/netstream_data.hpp>

namespace hotplace {
namespace net {

/** Common byte-queue contract. Protocol selection/framing belongs to network_stream_dispatcher. */
class HOTPLACE_NET_API netstream_base {
   public:
    netstream_base();
    virtual ~netstream_base();
    virtual return_t produce(byte_t* buf_read, size_t size_buf_read, const sockaddr_storage_t* addr = nullptr);
    virtual bool ready();
    virtual return_t consume(netstream_data** ptr_buffer_object);
    virtual return_t copy_to(basic_stream* target);
};

}  // namespace net
}  // namespace hotplace
#endif
