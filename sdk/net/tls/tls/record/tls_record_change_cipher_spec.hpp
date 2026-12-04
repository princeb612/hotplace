/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_record_change_cipher_spec.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *          ChangeCipherSpec record handling. In TLS 1.2 the record activates the
 *          sender's pending read/write protection state; in TLS 1.3 it is a compatibility
 *          record and does not change keys or record sequence numbers.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_RECORD_TLSRECORDCHANGECIPHERSPEC__
#define __HOTPLACE_SDK_NET_TLS_TLS_RECORD_TLSRECORDCHANGECIPHERSPEC__

#include <hotplace/sdk/net/tls/tls/record/tls_record.hpp>

namespace hotplace {
namespace net {

/**
 * @brief TLS/DTLS ChangeCipherSpec record.
 * @details Validates the protocol phase and performs the TLS 1.2 directional key-state
 *          transition after a valid CCS. TLS 1.3 compatibility CCS is accepted only in
 *          its permitted handshake phase and leaves protection state unchanged.
 * @example
 *          binary_t packet;
 *          tls_record_change_cipher_spec record(session);
 *          record.write(from_client, packet);  // C -> S change_cipher_spec
 */
class HOTPLACE_NET_API tls_record_change_cipher_spec : public tls_record {
   public:
    /** Construct a ChangeCipherSpec record associated with `session`. */
    tls_record_change_cipher_spec(tls_session* session);
    virtual ~tls_record_change_cipher_spec();

   protected:
    /** Activate TLS 1.2 directional protection; TLS 1.3 compatibility CCS leaves it unchanged. */
    virtual return_t do_postprocess(tls_direction_t dir);
    /** Validate and consume the one-octet ChangeCipherSpec body. */
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    /** Serialize the ChangeCipherSpec value. */
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);
    /** CCS is serialized without the newly activated protection. */
    virtual bool apply_protection() const;
};

}  // namespace net
}  // namespace hotplace

#endif
