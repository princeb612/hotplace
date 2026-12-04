/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_server_hello.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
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
 *          // load certificate(s) before the server_hello
 *          // cf. TLS 1.2 ciphersuite TLS_ECDHE_RSA_... possible
 *          load_certificate("rsa.crt", "rsa.key", nullptr);
 *          // cf. TLS 1.2 ciphersuite TLS_ECDHE_RCDSA_... possible
 *          load_certificate("ecdsa.crt", "ecdsa.key", nullptr);
 *
 *          tls_record_handshake record(session);
 *          auto handshake = new tls_handshake_server_hello(session);
 *          openssl_prng prng;
 *
 *          prng.random(random, 32);
 *          handshake->set_random(random);
 *
 *          prng.random(session_id, 32);
 *          handshake->set_session_id(session_id);
 *
 *          handshake->set_cipher_suite("TLS_AES_128_GCM_SHA256");
 *
 *          auto supported_version = new tls_extension_server_supported_versions(session);
 *          supported_version->set(tls1_3);
 *          handshake->get_extensions().add(supported_version);
 *
 *          auto key_share = new tls_extension_server_key_share(session);
 *          key_share->add_keyshare();
 *          handshake->get_extensions().add(key_share);
 *
 *          record.get_handshakes().add(handshake);
 */
class HOTPLACE_NET_API tls_handshake_server_hello : public tls_handshake {
   public:
    tls_handshake_server_hello(tls_session* session);
    virtual ~tls_handshake_server_hello();

    void set_version(tls_version_t version);
    void set_random(const binary_t& value);
    void set_session_id(const binary_t& value);
    tls_version_t get_version();
    const binary_t& get_random();
    const binary_t& get_session_id();
    uint16 get_cipher_suite();
    return_t set_cipher_suite(uint16 cs);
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
