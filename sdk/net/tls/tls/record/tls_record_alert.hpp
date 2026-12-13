/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_record_alert.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *          TLS alert records for warning and fatal alert messages. Supports plaintext
 *          alerts before protection is active and protected TLS 1.2/DTLS or TLS 1.3
 *          alerts carried as the inner content of an application_data record.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_RECORD_TLSRECORDALERT__
#define __HOTPLACE_SDK_NET_TLS_TLS_RECORD_TLSRECORDALERT__

#include <functional>
#include <hotplace/sdk/net/tls/tls/record/tls_record.hpp>

namespace hotplace {
namespace net {

/**
 * @brief TLS alert content record.
 * @details Encodes or decodes the two-octet Alert structure (level and description),
 *          updates close-notify state, and retires the session when a fatal alert is
 *          received. The builder may wrap TLS 1.3 protected alerts in application_data.
 */
class HOTPLACE_NET_API tls_record_alert : public tls_record {
   public:
    /** Construct an alert record whose level and description can be set later. */
    tls_record_alert(tls_session* session);
    /** Construct an alert record with the level and description already selected. */
    tls_record_alert(tls_session* session, tls_alertlevel_t level, tls_alertdesc_t desc);
    virtual ~tls_record_alert();

    /** Copy the alert fields from another alert record and release the supplied record. */
    virtual void operator<<(tls_record* record);

    /** Decode one Alert pair directly from plaintext bytes, advancing `pos` by two. */
    virtual return_t read_plaintext(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);

    /** Set the alert level and description to be serialized. */
    tls_record_alert& set(tls_alertlevel_t level, tls_alertdesc_t desc);
    /** Return the alert level. */
    tls_alertlevel_t get_level() const;
    /** Return the alert description. */
    tls_alertdesc_t get_desc() const;

   protected:
    /** Restore the completed TLS 1.2 handshake state after an accepted renegotiation refusal. */
    virtual return_t do_postprocess(tls_direction_t dir);
    /** Read the alert body, decrypting it first when directional protection is active. */
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    /** Serialize the alert level and description octets. */
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);
    /** Alerts use the active record protection when the session direction is protected. */
    virtual bool apply_protection() const;

    /** Update close-notify state when the decoded alert is close_notify. */
    void check_status(tls_direction_t dir);

   private:
    tls_alertlevel_t _level;
    tls_alertdesc_t _desc;
};

/**
 * @brief Serialize queued alerts and submit them to the transport.
 * @details Drains the alerts queued for `inbound_dir`, builds alert records in
 *          `outbound_dir`, and invokes `sender` once with the combined wire bytes.
 *          An empty alert queue is a successful no-op.
 * @param[in] session - (tls_session*) Session containing the queued alerts.
 * @param[in] inbound_dir - (tls_direction_t) Direction whose alert queue is drained.
 * @param[in] outbound_dir - (tls_direction_t) Direction used to serialize the alert records.
 * @param[in] sender - (std::function<return_t(binary_t&)>) Transport callback receiving the serialized bytes.
 */
HOTPLACE_NET_API return_t tls_flush_alerts(tls_session* session, tls_direction_t inbound_dir, tls_direction_t outbound_dir, std::function<return_t(binary_t&)> sender);

}  // namespace net
}  // namespace hotplace

#endif
