/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   client_socket_prosumer.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Event-driven client socket base that adapts native transport events to
 *         queued application reads and writes.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_TRIAL_CLIENTSOCKETPROSUMER__
#define __HOTPLACE_SDK_NET_BASIC_TRIAL_CLIENTSOCKETPROSUMER__

#include <atomic>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/base/system/semaphore.hpp>
#include <hotplace/sdk/io/system/multiplexer.hpp>
#include <hotplace/sdk/net/basic/client_socket.hpp>
#include <hotplace/sdk/net/basic/trial/types.hpp>
#include <queue>

namespace hotplace {
namespace net {

/**
 * @brief Event-driven client transport with producer and consumer paths.
 *
 * Adapts stream and datagram sockets to the platform multiplexer, queues
 * received socket buffers, and wakes synchronous read/consume callers through
 * a semaphore. Derived clients supply transport security, handshake, shutdown,
 * and disconnect behavior through the do_* hooks.
 */
class HOTPLACE_NET_API client_socket_prosumer : public client_socket {
   public:
    virtual ~client_socket_prosumer();

    /**
     * @brief   Resolve and open a datagram endpoint for the derived client transport.
     */
    virtual return_t open(sockaddr_storage_t* sa, const char* address, uint16 port);
    /**
     * @brief   Connect a stream endpoint and start the producer/consumer path.
     */
    virtual return_t connect(const char* address, uint16 port, uint32 timeout);
    /**
     * @brief   Stop I/O workers, close the transport, and release queued buffers.
     */
    virtual return_t close();

    /**
     * @brief   Read the next queued application-data chunk.
     */
    virtual return_t read(char* ptr_data, size_t size_data, size_t* cbread);
    /**
     * @brief   Continue consuming queued data after read() reports more_data.
     */
    virtual return_t more(char* ptr_data, size_t size_data, size_t* cbread);
    /**
     * @brief   Send application bytes through the derived transport hook.
     */
    virtual return_t send(const char* ptr_data, size_t size_data, size_t* cbsent);

    /**
     * @brief   Receive a queued datagram and its source address.
     */
    virtual return_t recvfrom(char* ptr_data, size_t size_data, size_t* cbread, struct sockaddr* addr, socklen_t* addrlen);
    /**
     * @brief   Send a datagram to the supplied peer address.
     */
    virtual return_t sendto(const char* ptr_data, size_t size_data, size_t* cbsent, const struct sockaddr* addr, socklen_t addrlen);

    virtual socket_t get_socket() const;

   protected:
    client_socket_prosumer();

    virtual return_t do_consume(basic_stream& stream, sockaddr_storage_t& addr);
    virtual return_t do_handshake();
    virtual return_t do_read(char* ptr_data, size_t size_data, size_t* cbread, struct sockaddr* addr, socklen_t* addrlen);
    virtual return_t do_secure();
    virtual return_t do_shutdown();
    virtual return_t do_close();
    virtual return_t do_transport_disconnect();
    virtual return_t do_remote_transport_disconnect();
    bool is_remote_transport_closed() const;

    return_t start_consumer();
    return_t stop_consumer();

    static return_t producer_thread(void* param);
    return_t producer_routine(void* param);
    static return_t consumer_routine(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* user_context);
    return_t do_consumer_routine(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* user_context);
    return_t async_read();

   protected:
    std::atomic<bool> _remote_transport_closed;
    socket_t _fd;
    sockaddr_storage_t _sa;
    multiplexer_context_t* _mphandle;
    thread* _thread;

    // WIN32 IOCP key
    struct mplexer_key {
        netbuffer_t buffer;
        sockaddr_storage_t addr;
    };
    typedef struct mplexer_key mplexer_key_t;
    mplexer_key_t _mplexer_key;

    // queue
    void enqueue(socket_buffer_t& item, const char* buf, size_t size);

    critical_section _rlock;
    std::queue<socket_buffer_t> _rq;
    semaphore _rsem;
};

}  // namespace net
}  // namespace hotplace

#endif
