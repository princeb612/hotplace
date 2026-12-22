/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   netstream_data.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Reference-counted byte-range node used by Network stream queues.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_SERVER_NETWORKSTREAMDATA__
#define __HOTPLACE_SDK_NET_SERVER_NETWORKSTREAMDATA__

#include <hotplace/sdk/base/system/shared_instance.hpp>
#include <hotplace/sdk/net/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Reference-counted node containing one received byte range.
 * @details A node may also carry a peer address for datagram input and a priority used
 *          by the session's consumer queue. Nodes are linked in arrival order.
 */
class HOTPLACE_NET_API netstream_data {
    friend class network_protocol_dispatcher;
    friend class network_stream;

   public:
    netstream_data();
    ~netstream_data();

    /**
     * @brief Assign a byte range to this stream node.
     * @param[in] ptr - (byte_t*)
     * @param[in] size - (size_t)
     */
    return_t assign(byte_t* ptr, size_t size);
    /**
     * @brief Return the number of bytes stored in the node.
     */
    size_t size() const;
    /**
     * @brief Return a pointer to the node's byte content.
     */
    byte_t* content();

    /**
     * @brief Return the next node in the queued stream chain.
     */
    netstream_data* next();
    /** @brief Link this node to the next queued node. */
    void set_next(netstream_data* next);

    /** @brief Return the scheduling priority associated with this node. */
    int get_priority() const;
    /** @brief Set the scheduling priority associated with this node. */
    void set_priority(int priority);

    int addref();
    /**
     * @brief destruct
     */
    int release();

    /*
     * udp client address
     */
    /** @brief Store the peer address associated with a received datagram. */
    void set_sockaddr(const sockaddr_storage_t* cliaddr);
    /** @brief Copy the stored peer address to the caller's buffer. */
    void get_sockaddr(sockaddr_storage_t* cliaddr);
    /** @brief Return a borrowed pointer to the stored peer address, if present. */
    const sockaddr_storage_t* get_sockaddr();

   protected:
   private:
    t_shared_reference<netstream_data> _instance;
    byte_t* _ptr;
    size_t _size;
    netstream_data* _next;
    int _priority;
    sockaddr_storage_t* _addr;  // udp
};

}  // namespace net
}  // namespace hotplace

#endif
