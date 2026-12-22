/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   read_queue.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Thread-safe FIFO for inbound Network stream byte-range nodes.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_SERVER_READQUEUE__
#define __HOTPLACE_SDK_NET_SERVER_READQUEUE__

#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/net/server/netstream_base.hpp>
#include <hotplace/sdk/net/server/types.hpp>
#include <list>

namespace hotplace {
namespace net {

/** Thread-safe owner of inbound netstream_data nodes; outbound sending is managed by each stream's send queue. */
class HOTPLACE_NET_API read_queue : public netstream_base {
   public:
    read_queue();
    virtual ~read_queue();
    return_t produce(byte_t* buf_read, size_t size_buf_read, const sockaddr_storage_t* addr = nullptr) override;
    bool ready() override;
    return_t consume(netstream_data** ptr_buffer_object) override;
    return_t copy_to(basic_stream* target) override;
    /** Release all queued input nodes owned by this queue. */
    void clear();

   protected:
    typedef std::list<netstream_data*> read_queue_list_t;

   private:
    friend class network_protocol_dispatcher;
    friend class network_stream;
    void clear_locked();
    critical_section _read_lock;
    read_queue_list_t _read_queue;
};

}  // namespace net
}  // namespace hotplace
#endif
