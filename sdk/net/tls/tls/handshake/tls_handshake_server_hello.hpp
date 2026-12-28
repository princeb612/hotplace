/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_server_hello.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS/DTLS ServerHello handshake-message codec for selecting negotiated
 *         protocol parameters and representing HelloRetryRequest.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKESERVERHELLO__
#define __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKESERVERHELLO__

#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>

namespace hotplace {
namespace net {

/**
 * @brief ServerHello handshake message and negotiated parameter selection.
 *
 * Carries the server random, echoed legacy session ID, selected cipher suite,
 * legacy version field, and response extensions. For TLS 1.3, the supported
 * version and key share are negotiated through extensions; a HelloRetryRequest
 * is represented using the ServerHello message type with its special random.
 * @remarks
 *          RFC 5246 7.4.1.3.  Server Hello
 *          struct {
 *              ProtocolVersion server_version;
 *              Random random;
 *              SessionID session_id;
 *              CipherSuite cipher_suite;
 *              CompressionMethod compression_method;
 *              select (extensions_present) {
 *                  case false:
 *                      struct {};
 *                  case true:
 *                      Extension extensions<0..2^16-1>;
 *              };
 *          } ServerHello;
 * @example
 *          // Certificate selection and Certificate messages are handled separately.
 *          tls_record_handshake record(session);
 *          auto handshake = new tls_handshake_server_hello(session);
 *          openssl_prng prng;
 *          binary_t random, session_id, packet;
 *
 *          prng.random(random, 32);
 *          handshake->set_random(random);
 *
 *          // TLS 1.3 echoes the legacy_session_id from the client's ClientHello.
 *          session_id = client_hello->get_session_id();
 *          handshake->set_session_id(session_id);
 *
 *          handshake->set_cipher_suite("TLS_AES_128_GCM_SHA256");
 *
 *          auto supported_version = new tls_extension_server_supported_versions(handshake);
 *          supported_version->set(tls1_3);
 *          handshake->get_extensions().add(supported_version);
 *
 *          auto key_share = new tls_extension_server_key_share(handshake);
 *          key_share->add_keyshare();
 *          handshake->get_extensions().add(key_share);
 *
 *          record.get_handshakes().add(handshake);
 *          record.write(from_server, packet);
 */
class HOTPLACE_NET_API tls_handshake_server_hello : public tls_handshake {
   public:
    tls_handshake_server_hello(tls_session* session);
    virtual ~tls_handshake_server_hello();

    /** @brief Set the legacy ServerHello version field. */
    void set_version(tls_version_t version);
    /** @brief Set the 32-byte ServerHello random (or the HRR fixed random). */
    void set_random(const binary_t& value);
    /** @brief Set the legacy session identifier echoed by the server. */
    void set_session_id(const binary_t& value);
    tls_version_t get_version();
    const binary_t& get_random();
    bool is_hello_retry_request() const;
    const binary_t& get_session_id();
    uint16 get_cipher_suite();
    /** @brief Select the negotiated cipher suite by its registry value. */
    return_t set_cipher_suite(uint16 cs);
    /** @brief Select the negotiated cipher suite by its IANA or OpenSSL name. */
    return_t set_cipher_suite(const char* cs);
    uint8 get_compression_method();
    virtual void run_scheduled(tls_direction_t dir);

   protected:
    virtual return_t do_preprocess(tls_direction_t dir, tls_io_operation_t opdir);
    virtual return_t do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size);
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    tls_version_t _version;
    binary_t _random;  // 32 bytes
    binary_t _session_id;
    uint8 _compression_method;
    tls_version_t _original_tls_version;
    uint16 _original_cipher_suite;
    uint64 _original_session_tls_version;
    bool _server_hello_state_snapshot;
};

}  // namespace net
}  // namespace hotplace

#endif
