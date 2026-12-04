/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   dtls13_ciphertext.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *          DTLS 1.3 protected records using the unified-header format from RFC 9147.
 *          The record carries an encrypted inner content type, a truncated and masked
 *          record number, and optional connection-ID and length fields.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_RECORD_DTLS13CIPHERTEXT__
#define __HOTPLACE_SDK_NET_TLS_TLS_RECORD_DTLS13CIPHERTEXT__

#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/base/system/types.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshakes.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_records.hpp>

namespace hotplace {
namespace net {

/**
 * @brief DTLS 1.3 unified-header ciphertext record.
 * @details Encodes or decodes the compact DTLS 1.3 record header, unmasks the truncated
 *          record number, and authenticates/decrypts the ciphertext. It parses supported
 *          inner alert, handshake, and ACK content, recognizes the application_data inner
 *          content type, and can compose handshake messages or nested records.
 */
class HOTPLACE_NET_API dtls13_ciphertext : public tls_record {
   public:
    /** Construct a unified-header record for the specified inner content type. */
    dtls13_ciphertext(tls_content_type_t type, tls_session* session);
    virtual ~dtls13_ciphertext();

    /** Access handshake messages to be carried as the inner content. */
    tls_handshakes& get_handshakes();
    /** Access nested records to be serialized as the inner content. */
    tls_records& get_records();

    /** Append a nested record or handshake to the corresponding inner-content collection. */
    virtual void operator<<(tls_record* record);
    virtual void operator<<(tls_handshake* handshake);
    /** Create and append a nested record, optionally initialized by `func`. */
    virtual tls_record& add(tls_content_type_t type, tls_session* session, std::function<return_t(tls_record*)> func = nullptr, bool upref = false);
    /** Create and append an inner handshake message, optionally initialized by `func`. */
    virtual tls_record& add(tls_handshake_type_t type, tls_session* session, std::function<return_t(tls_handshake*)> func = nullptr, bool upref = false);

   protected:
    /** Parse the DTLS 1.3 unified header and record the encoded sequence/sample offsets. */
    virtual return_t do_read_header(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    /** Unmask the record number, authenticate/decrypt the fragment, and parse inner content. */
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    /** Encrypt the inner plaintext and serialize the unified header with a masked sequence. */
    virtual return_t do_write_header(tls_direction_t dir, binary_t& bin, const binary_t& body);
    /** Serialize queued handshakes or nested records and append the inner content type. */
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    binary_t _cid;
    uint16 _sequence;
    uint8 _sequence_len;
    size_t _offset_encdata;
    tls_handshakes _handshakes;
    tls_records _records;
};

}  // namespace net
}  // namespace hotplace

#endif
