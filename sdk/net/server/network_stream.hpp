/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   network_stream.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Queued byte-stream abstraction used by network_session to separate raw
 *         transport input from protocol-composed message data.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_SERVER_NETWORKSTREAM__
#define __HOTPLACE_SDK_NET_SERVER_NETWORKSTREAM__

#include <hotplace/sdk/net/types.hpp>

namespace hotplace {
class basic_stream;
namespace net {

class network_protocol;
class network_protocol_session;

/**
 * @brief Reference-counted node containing one received byte range.
 * @details A node may also carry a peer address for datagram input and a priority used
 *          by the session's consumer queue. Nodes are linked in arrival order.
 */
class HOTPLACE_NET_API network_stream_data {
    friend class network_stream;

   public:
    network_stream_data();
    ~network_stream_data();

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
    network_stream_data* next();
    /** @brief Link this node to the next queued node. */
    void set_next(network_stream_data* next);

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
    t_shared_reference<network_stream_data> _instance;
    byte_t* _ptr;
    size_t _size;
    network_stream_data* _next;
    int _priority;
    sockaddr_storage_t* _addr;  // udp
};

/**
 * @brief Thread-safe queue of network_stream_data nodes.
 * @details produce() appends received bytes. consume() transfers the head node to the
 *          caller, while read()/write() move data between raw and protocol-composed
 *          streams using the registered network_protocol_group. The selected protocol
 *          may supply a per-connection extension; the stream forwards parser progress
 *          and exposes its opaque control output without interpreting protocol semantics.
 */
class HOTPLACE_NET_API network_stream {
   public:
    network_stream();
    ~network_stream();

    /**
     * @brief Append a received byte range and optional peer address to the queue.
     * @param[in] buf_read - (byte_t*)
     * @param[in] size_buf_read - (size_t)
     * @param[in] addr - (const sockaddr_storage_t* optional)
     */
    return_t produce(byte_t* buf_read, size_t size_buf_read, const sockaddr_storage_t* addr = nullptr);
    /**
     * @brief Return whether the queue contains consumable data.
     */
    bool ready();
    /**
     * @brief Remove the next queued node and transfer its reference to the caller.
     * @param[out] ptr_buffer_object - (network_stream_data**) use release to free
     * @return error code (see error.hpp)
     * @remarks
     *          network_stream_data* buffer;
     *          stream.consume (&buffer);
     *          while (buffer)
     *          {
     *              item = buffer;
     *              do_something (item->content(), item->size());
     *              buffer = buffer->next ();
     *              item->release ();
     *          }
     */
    return_t consume(network_stream_data** ptr_buffer_object);
    /**
     * @brief Interpret bytes from another stream and append completed protocol data here.
     * @param[in] protocol - (network_protocol_group*) Protocol group used to encode the stream.
     * @param[in] from - (network_stream*)
     * @return error code (see error.hpp)
     */
    return_t read(network_protocol_group* protocol_group, network_stream* from);
    /**
     * @brief Dispatch composed protocol data into the target stream.
     * @param[in] protocol_group - (network_protocol_group*)
     * @param[in] target - (network_stream*)
     * @return error code (see error.hpp)
     */
    return_t write(network_protocol_group* protocol, network_stream* target);
    /** @brief Return whether the stream has a terminal protocol condition and its session must be retired. */
    bool close_after_write();
    /** @brief Transfer protocol-specific control output without interpreting its payload. */
    return_t take_protocol_output(basic_stream* output, bool* close_after_write);
    /** @brief Mark the session for closure after the current response is written. */
    void set_close_after_write();

   protected:
    /**
     * @brief write if no protocol interpreter exist
     * @param[out] target - (network_stream*)
     * @return error code (see error.hpp)
     */
    return_t do_write(network_stream* target);
    /**
     * @brief write using protocol interpreter
     * @param[in] protocol - (network_protocol_group*)
     * @param[out] target - (network_stream*)
     * @return error code (see error.hpp)
     */
    return_t do_writep(network_protocol_group* protocol, network_stream* target);

    typedef std::list<network_stream_data*> network_stream_list_t;

   private:
    critical_section _lock;
    network_stream_list_t _queue;
    bool _close_after_write;
    network_protocol* _protocol;
    network_protocol_session* _protocol_session;
};

}  // namespace net
}  // namespace hotplace

#endif
