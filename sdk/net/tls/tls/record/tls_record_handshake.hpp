/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_record_handshake.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *          TLS Handshake content records. Handles handshake-message framing, TLS 1.2
 *          record protection, and TLS 1.3 plaintext-versus-protected message phase rules.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_RECORD_TLSRECORDHANDSHAKE__
#define __HOTPLACE_SDK_NET_TLS_TLS_RECORD_TLSRECORDHANDSHAKE__

#include <hotplace/sdk/net/tls/tls/handshake/tls_handshakes.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record.hpp>

namespace hotplace {
namespace net {

/**
 * @brief TLS Handshake content record.
 * @details Owns an ordered collection of handshake messages and delegates their parsing
 *          and serialization to `tls_handshakes`. For TLS 1.3, plaintext Handshake records
 *          are phase-checked and limited to the permitted ClientHello/ServerHello messages;
 *          protected handshake traffic is carried through application_data records.
 */
class HOTPLACE_NET_API tls_record_handshake : public tls_record {
   public:
    /** Construct a Handshake record associated with `session`. */
    tls_record_handshake(tls_session* session);
    virtual ~tls_record_handshake();

    /** Access the ordered handshake messages carried by this record. */
    tls_handshakes& get_handshakes();

    /** Append a handshake message to this record. */
    virtual void operator<<(tls_handshake* handshake);
    /** Append an existing handshake message and return this record for chaining. */
    virtual tls_record& add(tls_handshake* handshake);
    /** Create and append a handshake message of `type`, optionally initialized by `func`. */
    virtual tls_record& add(tls_handshake_type_t type, tls_session* session, std::function<return_t(tls_handshake*)> func = nullptr, bool upref = false);

   protected:
    /** Prepare directional handshake/protection state before processing the body. */
    virtual return_t do_preprocess(tls_direction_t dir);
    /** Parse plaintext or decrypt and parse the contained handshake messages. */
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    /** Validate the TLS 1.3 plaintext phase and serialize the handshake messages. */
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);
    /** Handshake records use protection when the selected session direction requires it. */
    virtual bool apply_protection() const;

   private:
    tls_handshakes _handshakes;
};

}  // namespace net
}  // namespace hotplace

#endif
