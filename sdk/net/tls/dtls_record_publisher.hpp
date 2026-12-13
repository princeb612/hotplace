/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   dtls_record_publisher.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   DTLS record fragmentation and datagram publication coordinator, including
 *         fragment sizing, segment sizing, PMTU estimates, and batch transport callbacks.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_DTLSRECORDPUBLISHER__
#define __HOTPLACE_SDK_NET_TLS_DTLSRECORDPUBLISHER__

#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshakes.hpp>
#include <hotplace/sdk/net/tls/types.hpp>
#include <queue>
#include <type_traits>
#include <utility>

namespace hotplace {
namespace net {

/** Options controlling how handshake messages are grouped into DTLS records. */
enum dtls_record_publisher_flag_t : uint32 {
    // tls_record_handshake contains multiple handshakes if possible
    // if not set tls_record_handshake .. single handshake
    dtls_record_publisher_multi_handshakes = (1 << 0),
};

/**
 * @brief DTLS record fragmenter and publisher.
 * @details Splits oversized handshake records into DTLS handshake fragments, composes
 *          datagram-sized record batches, and passes serialized datagrams to the supplied
 *          transport callback. Fragment size, segment size, and PMTU estimate are separate
 *          inputs; the PMTU estimate is not automatically converted to a segment target.
 * @example
 *          tls_session session_client(session_type_t::dtls);
 *          session_server.get_dtls_record_publisher().set_flags(dtls_record_publisher_multi_handshakes);
 *          session_client.get_dtls_record_publisher().set_fragment_size(1024);
 *
 *          // construct SH, CERT, SKE, SHD
 *          tls_record_handshake record(session);
 *          record
 *              .add(tls_handshake_type_t::server_hello, session,
 *                   [&](tls_handshake* hs) -> return_t {
 *                       auto handshake = (tls_handshake_server_hello*)hs;
 *
 *                       handshake->set_cipher_suite(server_cs);
 *
 *                       handshake->get_extensions()
 *                           .add(tls_extension_type_t::encrypt_then_mac, dir, handshake)
 *                           .add(tls_extension_type_t::renegotiation_info, dir, handshake)
 *                           .add(tls_extension_type_t::ec_point_formats, dir, handshake,
 *                                [](tls_extension* extension) -> return_t {
 *                                    (*(tls_extension_ec_point_formats*)extension).add("uncompressed");
 *                                    return errorcode_t::success;
 *                                })
 *                           .add(tls_extension_type_t::supported_groups, dir, handshake,  //
 *                                [](tls_extension* extension) -> return_t {
 *                                    (*(tls_extension_supported_groups*)extension).add("x25519");
 *                                    return errorcode_t::success;
 *                                });
 *
 *                       return errorcode_t::success;
 *                   })
 *              .add(tls_handshake_type_t::certificate, session)
 *              .add(tls_handshake_type_t::server_key_exchange, session)
 *              .add(tls_handshake_type_t::server_hello_done, session);
 *
 *          // fragmentation
 *          ret = record.get_session()->get_dtls_record_publisher().publish(record, dir, func);
 */
class HOTPLACE_NET_API dtls_record_publisher {
    friend class tls_session;

   public:
    dtls_record_publisher();
    /**
     * DTLS 1.2
     *  RTL_FIELD_SIZE(tls_content_t, dtls) + sizeof(dtls_handshake_t) + fragment
     */
    /** @brief Set the maximum handshake fragment body size. */
    void set_fragment_size(uint16 size);
    /** @brief Return the configured handshake fragment body size. */
    uint16 get_fragment_size() const;

    /**
     * @comments
     *      not the exact boundary size
     *      cf. quic_packet_publisher::set_payload_size
     */
    /** @brief Set the target maximum serialized datagram segment size. */
    void set_segment_size(uint16 size);
    /** @brief Return the current maximum segment size. */
    uint16 get_max_size() const;

    /**
     * @brief IP-layer PMTU estimate in bytes supplied by the underlying transport; zero means unknown.
     * The estimate is not converted automatically into the datagram segment target.
     */
    void set_pmtu_estimate(size_t size);
    size_t get_pmtu_estimate() const;

    /**
     * @brief Calculate the DTLS record expansion for one record.
     * @param[in] dir - (tls_direction_t) Sending direction.
     * @param[in] plaintext_size - (size_t) Record content size before DTLS 1.3 inner content-type encoding.
     * @param[out] expansion - (size_t&) Receives the bytes added by DTLS framing and record protection.
     * @remarks Excludes IP/UDP headers. DTLS 1.3 uses a conservative two-byte sequence header
     *          estimate; connection IDs are not currently emitted by this implementation.
     */
    return_t get_record_expansion(tls_direction_t dir, size_t plaintext_size, size_t& expansion) const;

    /**
     * @brief publish
     * @param[in] record - (tls_record*)
     * @param[in] dir - (tls_direction_t)
     * @param[in] func - (std::function<void (tls_session*, binary_t&)>)
     */
    /** @brief Fragment and append serialized datagrams to the caller's container. */
    return_t publish(tls_record* record, tls_direction_t dir, std::list<binary_t>& container);
    /** @brief Publish one record through a void-returning datagram callback. */
    return_t publish(tls_record* record, tls_direction_t dir, std::function<void(tls_session*, binary_t&)> func);
    /** @brief Publish a record batch through a void-returning datagram callback. */
    return_t publish(tls_records* records, tls_direction_t dir, std::function<void(tls_session*, binary_t&)> func);
    /** @brief Publish one record and propagate the datagram callback's result. */
    return_t publish(tls_record* record, tls_direction_t dir, std::function<return_t(tls_session*, binary_t&)> func);
    /** @brief Publish a record batch and propagate the datagram callback's result. */
    return_t publish(tls_records* records, tls_direction_t dir, std::function<return_t(tls_session*, binary_t&)> func);
    template <typename F>
    auto publish(tls_record* record, tls_direction_t dir, F&& func) ->
        typename std::enable_if<std::is_same<decltype(func(std::declval<tls_session*>(), std::declval<binary_t&>())), return_t>::value, return_t>::type {
        return publish(record, dir, std::function<return_t(tls_session*, binary_t&)>(std::forward<F>(func)));
    }
    template <typename F>
    auto publish(tls_records* records, tls_direction_t dir, F&& func) ->
        typename std::enable_if<std::is_same<decltype(func(std::declval<tls_session*>(), std::declval<binary_t&>())), return_t>::value, return_t>::type {
        return publish(records, dir, std::function<return_t(tls_session*, binary_t&)>(std::forward<F>(func)));
    }

    void set_flags(uint32 flags);
    uint32 get_flags() const;

   protected:
    void set_session(tls_session* session);
    tls_session* get_session() const;

   private:
    tls_session* _session;
    uint16 _fragment_size;
    uint16 _segment_size;
    size_t _pmtu_estimate;
    uint32 _flags;
};

}  // namespace net
}  // namespace hotplace

#endif
