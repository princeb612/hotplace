/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_record_application_data.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *          TLS application_data record handling. For TLS 1.3, the outer application_data
 *          record carries TLSInnerPlaintext (content, inner content type, and zero padding),
 *          including protected handshake and alert messages as well as application data.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_RECORD_TLSRECORDAPPLICATIONDATA__
#define __HOTPLACE_SDK_NET_TLS_TLS_RECORD_TLSRECORDAPPLICATIONDATA__

#include <hotplace/sdk/base/nostd/binary.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshakes.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_records.hpp>

namespace hotplace {
namespace net {

/**
 * @brief TLS application_data record and TLS 1.3 protected inner-content container.
 * @details Holds application bytes and, when composing TLS 1.3 protected records,
 *          nested handshake messages or records. The implementation also handles
 *          TLSInnerPlaintext content-type/padding processing, fragmented handshake
 *          messages, rejected 0-RTT records, post-handshake authentication sequencing,
 *          and the record-boundary/key-transition rules for KeyUpdate.
 * @example
 *          tls_record_application_data record(session, "ping");
 *          record.write(from_client, wire);
 */
class HOTPLACE_NET_API tls_record_application_data : public tls_record {
   public:
    /** Construct an empty application_data record. */
    tls_record_application_data(tls_session* session);
    /** Construct an application_data record initialized from a string. */
    tls_record_application_data(tls_session* session, const std::string& data);
    /** Construct an application_data record initialized from a byte vector. */
    tls_record_application_data(tls_session* session, const binary_t& data);
    /** Construct an application_data record initialized from a byte range. */
    tls_record_application_data(tls_session* session, const byte_t* data, size_t size);
    virtual ~tls_record_application_data();

    /** Access handshake messages to be encapsulated in the protected inner plaintext. */
    tls_handshakes& get_handshakes();
    /** Access nested records to be serialized as protected inner content. */
    tls_records& get_records();
    /** Replace the application payload with the supplied byte vector. */
    void set_binary(const binary_t bin);
    /** Replace the application payload with `size` bytes beginning at `data`. */
    void set_binary(const byte_t* data, size_t size);
    /** Return the decoded or configured application payload. */
    const binary_t& get_binary() const;

    /** Append a nested record or handshake to the corresponding inner-content collection. */
    virtual void operator<<(tls_record* record);
    /** Append a handshake message to the inner handshake collection. */
    virtual void operator<<(tls_handshake* handshake);
    /** Create and append a nested record to the protected inner content. */
    virtual tls_record& add(tls_content_type_t type, tls_session* session, std::function<return_t(tls_record*)> func = nullptr, bool upref = false);
    /** Create and append an inner handshake message. */
    virtual tls_record& add(tls_handshake_type_t type, tls_session* session, std::function<return_t(tls_handshake*)> func = nullptr, bool upref = false);

   protected:
    /** Enforce the TLS 1.2 application-data sequence-number reserve before record processing. */
    virtual return_t do_preprocess(tls_direction_t dir);
    /** Decrypt and interpret TLSInnerPlaintext or copy a TLS 1.2 application payload. */
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    /** Apply any completed TLS 1.3 KeyUpdate transition after the record operation. */
    virtual return_t do_postprocess(tls_direction_t dir);
    /** Serialize nested content or application bytes into the record plaintext. */
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);
    /** Construct the TLS 1.3 inner plaintext and apply the negotiated protection. */
    virtual return_t do_write_header(tls_direction_t dir, binary_t& bin, const binary_t& body);
    /** Application-data records participate in the active record protection. */
    virtual bool apply_protection() const;

    /** Extract application bytes from an inner plaintext, optionally removing its content-type octet. */
    return_t get_application_data(binary_t& message, bool untag);

   private:
    tls_handshakes _handshakes;
    tls_records _records;
    binary_t _bin;
    bool _key_update_transition_pending;
    bool _key_update_response_requested;
    bool _key_update_received;
    bool _key_update_request_sent;
    bool _key_update_material_prepared;
    binary_t _key_update_next_traffic_secret;
    binary_t _key_update_next_key;
    binary_t _key_update_next_iv;
};

}  // namespace net
}  // namespace hotplace

#endif
