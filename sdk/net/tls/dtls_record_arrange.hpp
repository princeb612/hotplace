/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   dtls_record_arrange.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Per-peer DTLS datagram reorder queue keyed by peer address/cookie and
 *         record epoch/sequence number.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_DTLSRECORDARRANGE__
#define __HOTPLACE_SDK_NET_TLS_DTLSRECORDARRANGE__

#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/net/tls/types.hpp>
#include <queue>

namespace hotplace {
namespace net {

/**
 * @brief DTLS datagram reordering queue.
 * @details produce() stores received datagrams by peer and record sequence. consume()
 *          releases packets in sequence order when the next expected record is available;
 *          it does not merge records from different peers.
 * @desc
 *        RFC 6347 4.1.  Record Layer
 *          produce
 *            record epoch:0 seq:0
 *            record epoch:0 seq:2
 *            record epoch:0 seq:1
 *          consume
 *            record epoch:0 seq:0
 *            record epoch:0 seq:1
 *            record epoch:0 seq:2
 * @example
 *          tls_session session(session_type_t::dtls);
 *          auto& arrange = session.get_dtls_record_arrange();
 *          arrange.produce(addr, addrlen, dgram, dgramsize);
 *          arrange.consume(addr, addrlen, epoch, seq, packet);  // reorder
 */
class HOTPLACE_NET_API dtls_record_arrange {
    friend class tls_session;

   public:
    dtls_record_arrange();
    ~dtls_record_arrange();

    /**
     * @brief Parse and queue a received DTLS datagram for the specified peer.
     * @param[in] addr - (const sockaddr*)
     * @param[in] addrlen - (socklen_t)
     * @param[in] stream - (const byte_t*)
     * @param[in] size - (size_t)
     */
    return_t produce(const sockaddr* addr, socklen_t addrlen, const byte_t* stream, size_t size);
    /**
     * @brief Retrieve the next in-order datagram for the specified peer.
     * @param[in] addr - (const sockaddr*)
     * @param[in] addrlen - (socklen_t)
     * @param[out] bin - (binary_t&)
     */
    return_t consume(const sockaddr* addr, socklen_t addrlen, binary_t& bin);
    /**
     * @brief Retrieve the next in-order datagram and return its epoch and sequence number.
     * @param[in] addr - (const sockaddr*)
     * @param[in] addrlen - (socklen_t)
     * @param[out] epoch - (uint16&)
     * @param[out] seq - (uint64&)
     * @param[out] bin - (binary_t&)
     */
    return_t consume(const sockaddr* addr, socklen_t addrlen, uint16& epoch, uint64& seq, binary_t& bin);

    /**
     * @brief Pack a DTLS epoch and 48-bit sequence number into one 64-bit key.
     * @param[in] epoch - (uint16)
     * @param[in] seq - (uint64)
     * @return uint16 || uint48
     */
    static uint64 make_epoch_seq(uint16 epoch, uint64 seq);
    /**
     * @brief Unpack a 64-bit epoch/sequence key into its components.
     * @param[in] key - (uint64) uint16 || uint48
     * @param[out] epoch - (uint16&)
     * @param[in] seq - (uint64&)
     */
    static void get_epoch_seq(uint64 key, uint16& epoch, uint64& seq);

   protected:
    void set_session(tls_session* session);
    tls_session* get_session() const;

   private:
    tls_session* _session;

    critical_section _lock;
    struct per_cookie_t {
        sockaddr_storage_t addr;
        uint16 epoch;
        uint64 seq;
        std::map<uint64, binary_t> packets;  // re-order

        per_cookie_t() : epoch(0), seq(0) { memset(&addr, 0, sizeof(addr)); }
    };
    std::map<binary_t, per_cookie_t> _pool;  // group by cookie
};

}  // namespace net
}  // namespace hotplace

#endif
