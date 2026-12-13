/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_client_hello.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS ClientHello message codec and client capability-offer model.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKECLIENTHELLO__
#define __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKECLIENTHELLO__

#include <hotplace/sdk/base/nostd/binary.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>

namespace hotplace {
namespace net {

/**
 * @brief ClientHello handshake message and client capability offer.
 *
 * Carries the client random, legacy session ID, cipher-suite and compression
 * offers, cookie, and extension vector. Its processing also establishes
 * negotiation inputs used by later messages, including TLS-version selection,
 * key shares, PSK identities, and TLS 1.2 secure-renegotiation state.
 * @remarks
 *          RFC 5246 7.4.1.2.  Client Hello
 *          struct {
 *              ProtocolVersion client_version;
 *              Random random;
 *              SessionID session_id;
 *              CipherSuite cipher_suites<2..2^16-2>;
 *              CompressionMethod compression_methods<1..2^8-1>;
 *              select (extensions_present) {
 *                  case false:
 *                      struct {};
 *                  case true:
 *                      Extension extensions<0..2^16-1>;
 *              };
 *          } ClientHello;
 * @example
 *          binary_t packet;
 *          tls_record_handshake record(session);
 *          auto handshake = new tls_handshake_client_hello(session);
 *          openssl_prng prng;
 *          binary_t random, session_id;
 *
 *          prng.random(random, 32);
 *          handshake->set_random(random);
 *
 *          prng.random(session_id, 32);
 *          handshake->set_session_id(session_id);
 *
 *          handshake->add_ciphersuites("TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256");
 *
 *          auto supported_groups = new tls_extension_supported_groups(handshake);
 *          (*supported_groups).add("x25519").add("secp256r1");
 *          handshake->get_extensions().add(supported_groups);
 *
 *          auto signature_algorithms = new tls_extension_signature_algorithms(handshake);
 *          (*signature_algorithms).add("ecdsa_secp256r1_sha256").add("ed25519");
 *          handshake->get_extensions().add(signature_algorithms);
 *
 *          auto supported_versions = new tls_extension_client_supported_versions(handshake);
 *          (*supported_versions).add(tls1_3);
 *          handshake->get_extensions().add(supported_versions);
 *
 *          auto key_share = new tls_extension_client_key_share(handshake);
 *          key_share->add("x25519");
 *          handshake->get_extensions().add(key_share);
 *
 *          record.get_handshakes().add(handshake);
 *          record.write(from_client, packet);
 */
class HOTPLACE_NET_API tls_handshake_client_hello : public tls_handshake {
   public:
    tls_handshake_client_hello(tls_session* session);
    virtual ~tls_handshake_client_hello();

    /** @brief Set the 32-byte ClientHello random. */
    void set_random(const binary_t& value);
    /** @brief Set the legacy session identifier carried by ClientHello. */
    void set_session_id(const binary_t& value);
    /** @brief Set the cookie used by applicable DTLS/HelloVerifyRequest flows. */
    void set_cookie(const binary_t& cookie);
    const binary_t& get_random();
    const binary_t& get_session_id();
    const binary_t& get_cookie();
    const std::vector<uint16>& get_cipher_suites();
    const std::vector<uint8>& get_compression_methods();

    /** @brief Add cipher suites from a colon-separated OpenSSL/IANA cipher-suite list. */
    return_t add_ciphersuites(const char* ciphersuites);
    /** @brief Add one cipher suite by its 16-bit registry identifier. */
    return_t add_ciphersuite(uint16 suite);

    tls_handshake_client_hello& operator<<(const std::string& ciphersuites);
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
    binary_t _cookie;
    std::vector<uint16> _cipher_suites;
    std::vector<uint8> _compression_methods;
    bool _reject_renegotiation;
};

}  // namespace net
}  // namespace hotplace

#endif
