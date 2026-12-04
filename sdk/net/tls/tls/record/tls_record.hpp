/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_record.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *          Common TLS/DTLS record lifecycle and wire-format handling. Provides the
 *          shared record header, directional protection, bounded parsing/serialization,
 *          session association, and subclass hooks for content-specific processing.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_RECORD_TLSRECORD__
#define __HOTPLACE_SDK_NET_TLS_TLS_RECORD_TLSRECORD__

#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/base/system/types.hpp>
#include <hotplace/sdk/net/tls/tls/tls.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Base class for one TLS or DTLS record.
 * @details Owns a reference to its session and provides the common read/write pipeline:
 *          preprocessing, header parsing or content serialization, optional record
 *          protection, and postprocessing. Subclasses supply the record-specific body
 *          behavior and decide whether the body uses the negotiated protection state.
 *          Record operations are serialized by the session's per-direction protection lock.
 */
class HOTPLACE_NET_API tls_record {
    friend class tls_record_application_data;
    friend class dtls13_ciphertext;

   public:
    virtual ~tls_record();

    /** Parse one record from `stream`, using and updating the caller's stream offset. */
    virtual return_t read(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    /** Serialize this record and append its wire representation to `bin`. */
    virtual return_t write(tls_direction_t dir, binary_t& bin);

    /** Return the session retained by this record. The pointer is borrowed. */
    tls_session* get_session() const;

    /** Return the outer content type represented by this record. */
    tls_content_type_t get_type() const;
    /** Return the legacy record-layer version selected for serialization. */
    tls_version_t get_legacy_version() const;
    /** Return the negotiated protocol version associated with the session. */
    tls_version_t get_tls_version() const;
    /** Set the negotiated protocol version in the associated session's protection state. */
    void set_tls_version(tls_version_t version);

    /** True when the parsed outer record header uses the DTLS format. */
    bool is_dtls() const;
    /** Return the DTLS epoch parsed from or assigned to this record. */
    uint16 get_key_epoch() const;
    /** Return the 48-bit DTLS record sequence number. */
    uint64 get_dtls_record_seq() const;

    /** Transfer a record pointer to this operator; the base implementation releases it. */
    virtual void operator<<(tls_record* record);
    /** Transfer a handshake pointer to this operator; the base implementation releases it. */
    virtual void operator<<(tls_handshake* handshake);
    /** Append an existing handshake message when supported by the concrete record. */
    virtual tls_record& add(tls_handshake* handshake);
    /** Create and append a nested record when supported by the concrete record. */
    virtual tls_record& add(tls_content_type_t type, tls_session* session, std::function<return_t(tls_record*)> func = nullptr, bool upref = false);
    /** Create and append a handshake message when supported by the concrete record. */
    virtual tls_record& add(tls_handshake_type_t type, tls_session* session, std::function<return_t(tls_handshake*)> func = nullptr, bool upref = false);

    /** Acquire another reference to this record. */
    void addref();
    /** Release one reference; destroys the record when the shared count reaches zero. */
    void release();

    /** Set record-processing flags, including DTLS sequence-control options. */
    void set_flags(uint32 flags);
    /** Return the current record-processing flags. */
    uint32 get_flags() const;

   protected:
    /** Construct a record of `type` and retain `session`. */
    tls_record(tls_content_type_t type, tls_session* session);

    /** Hook executed before parsing or serializing the record body. */
    virtual return_t do_preprocess(tls_direction_t dir);
    /** Hook executed after a successful record operation, including scheduled session work. */
    virtual return_t do_postprocess(tls_direction_t dir);
    /** Parse the TLS or DTLS outer record header and record its body bounds. */
    virtual return_t do_read_header(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    /** Parse the content-specific record body. */
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    /** Enforce the peer-advertised record_size_limit against decrypted plaintext. */
    return_t validate_record_size_limit(tls_direction_t dir, size_t plaintext_size);
    /** Apply record protection when required, then serialize the outer record header. */
    virtual return_t do_write_header(tls_direction_t dir, binary_t& bin, const binary_t& body);
    /** Serialize the legacy TLS/DTLS record header and append the supplied body. */
    return_t do_write_header_internal(tls_direction_t dir, binary_t& bin, const binary_t& body);
    /** Serialize the content-specific record body before outer framing/protection. */
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);
    /** Whether this record type participates in the session's active record protection. */
    virtual bool apply_protection() const;

    /** Return the full serialized or parsed record size, including the outer header. */
    size_t get_record_size() const;
    /** Return the byte range occupied by the outer record header. */
    const range_t& get_header_range() const;
    /** Return the encoded record-body length. */
    uint16 get_body_size() const;
    /** Return the offset at which the record header begins. */
    size_t offsetof_header() const;
    /** Return the offset at which the record body begins. */
    size_t offsetof_body() const;

    /** Advance the DTLS epoch/sequence state after a successfully written record. */
    void change_epoch_seq(tls_direction_t dir);

   private:
    tls_content_type_t _content_type;
    bool _cond_dtls;
    uint16 _dtls_epoch;
    uint64 _dtls_record_seq;  // uint48_t
    uint16 _bodysize;
    uint32 _flags;

    tls_session* _session;
    range_t _range;

    t_shared_reference<tls_record> _shared;
};

}  // namespace net
}  // namespace hotplace

#endif
