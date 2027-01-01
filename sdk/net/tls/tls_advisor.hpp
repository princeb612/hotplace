/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_advisor.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *          TLS/DTLS/QUIC protocol metadata, name lookup, and local negotiation policy.
 *          The advisor lazily loads protocol registries and the configured default offers.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLSADVISOR__
#define __HOTPLACE_SDK_NET_TLS_TLSADVISOR__

#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/base/system/types.hpp>
#include <hotplace/sdk/crypto/basic/crypto_key.hpp>
#include <hotplace/sdk/crypto/basic/types.hpp>
#include <hotplace/sdk/net/tls/tls/types.hpp>
#include <hotplace/sdk/net/tls/types.hpp>
#include <memory>
#include <set>

namespace hotplace {
namespace net {

enum class tls_group_policy_t : uint8 {
    unrestricted,
    restricted,
    deny_all,
};

/**
 * @brief Declare a compile-time table of protocol numeric values and display names.
 * @details Each resource has a value field and a descriptive name. The declaration
 *          exposes the table and its element count; define_tls_variable() and
 *          define_tls_sizeof_variable() provide the corresponding definitions.
 *
 * declare_tls_resource(cipher_suite_code, uint16);
 * define_tls_variable(cipher_suite_code) = {
 *   // ...
 * };
 *
 *
 * struct tls_cipher_suite_code_t {
 *     uint16 code;
 *     const char* desc;
 * };
 * extern const tls_cipher_suite_code_t tls_cipher_suite_codes[];
 * extern const size_t sizeof_tls_cipher_suite_codes;
 *
 * const tls_cipher_suite_code_t tls_cipher_suite_codes[] = {
 *     // ...
 * };
 * const size_t sizeof_tls_cipher_suite_codes = RTL_NUMBER_OF(tls_cipher_suite_codes);
 */
#define declare_tls_resource(name, code_type)    \
    struct tls_##name##_t {                      \
        code_type code;                          \
        const char* desc;                        \
    };                                           \
    extern const tls_##name##_t tls_##name##s[]; \
    extern const size_t sizeof_tls_##name##s;
#define define_tls_variable(name) const tls_##name##_t tls_##name##s[]
#define define_tls_sizeof_variable(name) const size_t sizeof_tls_##name##s = RTL_NUMBER_OF(tls_##name##s)

// https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml
declare_tls_resource(alert_code, tls_alertdesc_t);
declare_tls_resource(alert_level_code, tls_alertlevel_t);
declare_tls_resource(client_cert_type_code, uint8);
declare_tls_resource(content_type_code, tls_content_type_t);
declare_tls_resource(ec_curve_type_code, uint8);
declare_tls_resource(ec_point_format_code, uint8);
declare_tls_resource(handshake_type_code, tls_handshake_type_t);
declare_tls_resource(hash_alg_code, uint8);
declare_tls_resource(kdf_id_code, uint16);
declare_tls_resource(psk_keyexchange_code, uint8);
declare_tls_resource(sig_alg_code, uint8);

// https://www.iana.org/assignments/tls-extensiontype-values/tls-extensiontype-values.xhtml
declare_tls_resource(compression_alg_code, uint16);
declare_tls_resource(cert_status_type_code, uint8);
declare_tls_resource(cert_type_code, uint8);
declare_tls_resource(extension_type_code, tls_extension_type_t);

// https://www.iana.org/assignments/quic/quic.xhtml
// declare_tls_resource(quic_trans_param_code, quic_paramt_t);
declare_tls_resource(quic_trans_param_code, uint64);
declare_tls_resource(quic_frame_type_code, uint64);
declare_tls_resource(quic_trans_error_code, uint64);

// https://www.iana.org/assignments/aead-parameters/aead-parameters.xhtml
declare_tls_resource(aead_alg_code, uint16);

// etc.
declare_tls_resource(session_status_code, uint32);
declare_tls_resource(secret_code, tls_secret_t);
declare_tls_resource(quic_stream_id_code, uint8);  // quic_stream_id_t
declare_tls_resource(protection_space_code, protection_space_t);

enum tls_version_hint_flag_t : uint8 {
    flag_kindof_tls = (1 << 0),
};
/**
 * @brief Maps a wire protocol version to its specification family and support metadata.
 * @details `spec` identifies the TLS version semantics used for related DTLS versions;
 *          `support` and `flags` describe local implementation support and classification.
 */
struct tls_version_hint_t {
    tls_version_t code;
    /**
     * The DTLS protocol is based on the Transport Layer Security (TLS) protocol and provides equivalent security guarantees.
     * Datagram semantics of the underlying transport are preserved by the DTLS protocol.
     *
     *  tls1_3  -> tls1_3
     *  dtls1_3 -> tls1_3
     */
    tls_version_t spec;
    uint8 support;
    uint8 flags;
    const char* name;
};
extern const tls_version_hint_t tls_version_hint[];
extern const size_t sizeof_tls_version_hint;

/**
 * @brief   Metadata describing one TLS cipher suite.
 * @details The record combines the IANA and OpenSSL names with the protocol version,
 *          key-exchange and authentication families, cipher scheme, and MAC/hash.
 *          `flags` indicates whether the suite is recommended or retained for support,
 *          legacy, or diagnostic purposes.
 *
 *
 * @remarks
 *          cs_std, cs_ossl https://docs.openssl.org/1.1.1/man1/ciphers/
 *
 *          tls_flag_secure | tls_flag_support  recommended
 *          tls_flag_support                    legacy or debugging purpose
 */
struct HOTPLACE_NET_API tls_cipher_suite_t {
    uint16 code;                // 0xc023
    tls_version_t spec;         // tls1_2 (specfication i.e. TLS 1.2, TLS 1.3)
    uint8 flags;                // tls_resource_flag_t
    const char* name_iana;      // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256
    const char* name_ossl;      // ECDHE-ECDSA-AES128-SHA256
    keyexchange_t keyexchange;  // keyexchange_t::ecdhe
    auth_t auth;                // auth_ecdsa
    crypto_scheme_t scheme;     //
    hash_algorithm_t mac;       // sha2_256
};
extern HOTPLACE_NET_API const tls_cipher_suite_t tls_cipher_suites[];
extern HOTPLACE_NET_API const size_t sizeof_tls_cipher_suites;
/** Return the MAC/hash algorithm associated with a cipher-suite metadata entry. */
HOTPLACE_NET_API hash_algorithm_t algof_mac(const tls_cipher_suite_t* info);

declare_tls_resource(quic_packet_type_code, uint8);

class tls_session;
class protection_context;
struct tls13_server_signature_identity_t;
struct tls13_client_signature_identity_t;

/**
 * @brief Server authentication identity selected for a TLS 1.2 handshake.
 * @details Carries the signature scheme, public-key type, private key, and certificate
 *          that must be used together for the selected server identity.
 */
struct tls_signature_identity_t {
    tls_sigscheme_t scheme = tls_sigscheme_t::unknown;
    crypto_kty_t key_type = kty_unknown;
    const EVP_PKEY* private_key = nullptr;
    const X509* certificate = nullptr;
};

/**
 * @brief   Singleton advisor for TLS, DTLS, and QUIC protocol metadata.
 * @details Lazily loads the protocol parameter tables and exposes lookups, name/value
 *          conversions, cipher-suite and group policy, and ALPN negotiation helpers.
 *          Returned metadata pointers refer to the advisor's static/resource tables.
 */
class HOTPLACE_NET_API tls_advisor {
   public:
    /** @return The initialized process-wide advisor instance. */
    static tls_advisor* get_instance();
    ~tls_advisor();

    /** Look up the support and specification metadata for a protocol version. */
    const tls_version_hint_t* hintof_tls_version(tls_version_t code);
    /** Look up a cipher suite by its 16-bit IANA code; returns null when unknown. */
    const tls_cipher_suite_t* hintof_cipher_suite(uint16 code);
    /** Look up a cipher suite by its IANA or OpenSSL name; returns null when unknown. */
    const tls_cipher_suite_t* hintof_cipher_suite(const std::string& name);
    const hint_cipher_t* hintof_cipher(uint16 code);
    const hint_blockcipher_t* hintof_blockcipher(uint16 code);
    /** Invoke `fn` for each cipher-suite entry marked as supported. */
    void enum_cipher_suites(std::function<void(const tls_cipher_suite_t*)> fn);
    bool is_kindof_cbc(uint16 code);
    const hint_digest_t* hintof_digest(uint16 code);
    hash_algorithm_t algof_hash(uint16 code);

    // Name/value conversion helpers for TLS registry entries.
    // https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml
    std::string nameof_tls_alert_level(tls_alertlevel_t code);
    std::string nameof_tls_alert_desc(tls_alertdesc_t code);
    std::string nameof_tls_cipher_suite(uint16 code);
    uint16 valueof_cipher_suite(const std::string& ciphersuite);
    std::string nameof_tls_record(tls_content_type_t type);  // record->get_type()
    std::string nameof_ec_curve_type(uint8 code);            // "named_curve"
    std::string nameof_ec_point_format(uint8 code);          // "uncompressed"
    uint8 valueof_ec_point_format(const std::string& name);
    std::string nameof_tls_handshake(tls_handshake_type_t type);  // handshake->get_type()
    std::string nameof_kdf_id(uint16 type);                       // "HKDF_SHA256", "HKDF_SHA384"
    std::string nameof_psk_key_exchange_mode(uint8 code);         // "psk_ke", "psk_dhe_ke"
    uint8 valueof_psk_key_exchange_mode(const std::string& name);
    std::string nameof_group(tls_group_t code);
    tls_group_t valueof_group(const std::string& name);

    // TLS extension and compression parameter name/value conversions.
    // https://www.iana.org/assignments/tls-extensiontype-values/tls-extensiontype-values.xhtml
    std::string nameof_compression_alg(uint16 code);  // "zlib", "brotli", "zstd"
    uint16 valueof_compression_alg(const std::string& name);
    std::string nameof_tls_extension(tls_extension_type_t code);  // extension->get_type()
    std::string nameof_cert_status_type(uint8 code);

    // https://www.iana.org/assignments/quic/quic.xhtml
    std::string nameof_quic_param(uint64 code);
    std::string nameof_quic_frame(uint64 code);
    std::string nameof_quic_error(uint64 code);

    // https://www.iana.org/assignments/aead-parameters/aead-parameters.xhtml
    std::string nameof_aead_alg(uint16 code);

    // etc

    std::string nameof_tls_version(tls_version_t code);
    std::string nameof_compression_method(uint8 code);  // "null", "deflate"
    std::string nameof_sni_nametype(uint16 code);
    std::string nameof_quic_packet(uint8 code);
    std::string nameof_secret(tls_secret_t secret);
    std::string nameof_quic_streamid_type(uint64 streamid);
    std::string nameof_protection_space(protection_space_t code);

    /** Version-family predicates account for the TLS/DTLS version mapping. */
    bool is_kindof_tls1_3(tls_version_t ver);
    bool is_kindof_tls1_2(tls_version_t ver);
    bool is_kindof_tls(tls_version_t ver);
    bool is_kindof_dtls(tls_version_t ver);
    /**
     * tlsadvisor->is_kindof(tls_version_t::tls1_2, tls_version_t::dtls1_2);
     * tlsadvisor->is_kindof(tls_version_t::tls1_3, tls_version_t::dtls1_3);
     */
    bool is_kindof(tls_version_t lhs, tls_version_t rhs);

    bool is_specof_tls1_3_or_later(tls_version_t ver);
    bool is_specof_tls1_2_or_later(tls_version_t ver);

    std::string nameof_tls_flow(tls_flow_t flow);

    std::string nameof_session_status(uint32 status);
    void enum_session_status_string(uint32 status, std::function<void(const char*)> func);
    /**
     * nameof_direction(from_client);     // "client"
     * nameof_direction(from_client, 1);  // "client->server"
     * nameof_direction(from_client, 2);  // "client-initiated (uni-directional)"
     * nameof_direction(from_server);     // "server"
     * nameof_direction(from_server, 1);  // "server->client"
     * nameof_direction(from_server, 2);  // "server-initiated (uni-directional)"
     */
    std::string nameof_direction(tls_direction_t dir, uint32 flag = 0);

    /** Access the advisor's certificate/key collection. */
    crypto_key& get_certs();

    /** Look up a session-associated private key or certificate by its key identifier. */
    const EVP_PKEY* get_key(tls_session* session, const char* kid);
    const X509* get_cert(tls_session* session, const char* kid);
    tls_sigscheme_t get_default_tls12_signature_scheme(uint16 cipher_suite);
    bool is_deprecated_tls12_signature_scheme(tls_sigscheme_t scheme);
    return_t select_tls12_server_signature_identity(tls_session* session, tls_signature_identity_t& identity);
    /** Select and pin one TLS 1.3 server identity matching the peer's offered SignatureSchemes. */
    return_t select_tls13_server_signature_identity(tls_session* session, std::shared_ptr<const tls13_server_signature_identity_t>& identity);
    /** Select and pin a TLS 1.3 client identity matching the received CertificateRequest policy. */
    return_t select_tls13_client_signature_identity(tls_session* session, std::shared_ptr<const tls13_client_signature_identity_t>& identity);
    /** Select a TLS 1.3 client identity against one request-scoped PHA policy context. */
    return_t select_tls13_client_signature_identity(tls_session* session, protection_context& context,
                                                    std::shared_ptr<const tls13_client_signature_identity_t>& identity);

    /**
     * @brief Configure the locally enabled TLS cipher-suite list.
     * @remarks This mutates shared advisor policy and is not thread-safe.
     */
    return_t set_ciphersuites(const char* ciphersuites);
    return_t set_default_ciphersuites();
    bool test_ciphersuite(uint16 ciphersuite);
    /** Return true for the RFC 10015 §5.4 Table 4 RSA and RSA_PSK cipher suites. */
    bool is_rfc10015_rsa_cipher_suite(uint16 ciphersuite);
    bool is_rfc10015_static_ecdh_cipher_suite(uint16 ciphersuite);

    /**
     * @brief Configure the locally enabled ALPN protocol list.
     * @remarks This mutates shared advisor policy and is not thread-safe.
     */
    return_t enable_alpn(const char* prot);
    return_t negotiate_alpn(tls_handshake* handshake, const byte_t* alpn, size_t size, bool require_match = false);

    /**
     * @brief Configure the locally enabled TLS key-exchange group list.
     * @details This updates only the allow-list and does not change the policy.
     *          Every supplied name must identify a locally supported group. An empty
     *          list clears the allow-list and is valid only when policy is not restricted.
     * @remarks This mutates the shared advisor singleton; the list affects all Trial TLS sessions.
     */
    return_t set_tls_groups(const char* groups);
    /**
     * @brief Select the explicit local TLS key-exchange group policy.
     * @details restricted requires a non-empty validated allow-list. unrestricted and
     *          deny_all clear the configured list. The policy is advisor-wide, not per-session.
     */
    return_t set_tls_group_policy(tls_group_policy_t policy);
    /** Restore unrestricted policy and clear the configured group list. */
    return_t set_default_tls_groups();
    /** Test whether a group is permitted by the advisor's current group policy. */
    bool test_tls_group(tls_group_t group);

   protected:
    tls_advisor();
    void load_resource();
    void load_tls_parameters();
    void load_tls_extensiontype_values();
    void load_tls_quic();
    void load_tls_aead_parameters();

    void load_tls_version();
    void load_etc();

   private:
    static tls_advisor _instance;
    critical_section _lock;

    // https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml
    std::map<tls_alertlevel_t, const tls_alert_level_code_t*> _alert_level_codes;
    std::map<tls_alertdesc_t, const tls_alert_code_t*> _alert_codes;
    std::map<uint16, const tls_cipher_suite_t*> _cipher_suite_codes;
    std::map<std::string, const tls_cipher_suite_t*> _cipher_suite_names;
    std::map<uint8, const tls_client_cert_type_code_t*> _client_cert_type_codes;
    std::map<tls_content_type_t, const tls_content_type_code_t*> _content_type_codes;
    std::map<uint8, const tls_ec_curve_type_code_t*> _ec_curve_type_codes;
    std::map<uint8, const tls_ec_point_format_code_t*> _ec_point_format_codes;
    std::map<std::string, const tls_ec_point_format_code_t*> _ec_point_format_names;
    std::map<tls_handshake_type_t, const tls_handshake_type_code_t*> _handshake_type_codes;
    std::map<uint16, const tls_kdf_id_code_t*> _kdf_id_codes;
    std::map<uint8, const tls_psk_keyexchange_code_t*> _psk_keyexchange_codes;
    std::map<std::string, const tls_psk_keyexchange_code_t*> _psk_keyexchange_names;

    // https://www.iana.org/assignments/tls-extensiontype-values/tls-extensiontype-values.xhtml
    std::map<uint16, const tls_compression_alg_code_t*> _compression_alg_codes;
    std::map<std::string, const tls_compression_alg_code_t*> _compression_alg_names;
    std::map<tls_extension_type_t, const tls_extension_type_code_t*> _extension_type_codes;
    std::map<uint8, const tls_cert_status_type_code_t*> _cert_status_type_codes;

    // https://www.iana.org/assignments/quic/quic.xhtml
    std::map<uint64, const tls_quic_trans_param_code_t*> _quic_trans_param_codes;
    std::map<uint64, const tls_quic_frame_type_code_t*> _quic_frame_type_codes;
    std::map<uint64, const tls_quic_trans_error_code_t*> _quic_trans_error_codes;

    // https://www.iana.org/assignments/aead-parameters/aead-parameters.xhtml
    std::map<uint16, const tls_aead_alg_code_t*> _aead_alg_codes;

    //
    std::map<tls_version_t, const tls_version_hint_t*> _tls_version;
    std::map<uint8, std::string> _cert_status_types;
    std::map<uint8, const tls_quic_packet_type_code_t*> _quic_packet_type_codes;
    std::map<tls_secret_t, const tls_secret_code_t*> _secret_codes;
    std::map<uint8, const tls_quic_stream_id_code_t*> _quic_stream_id_codes;  // quic_stream_id_t
    std::map<protection_space_t, const tls_protection_space_code_t*> _protection_space_codes;
    std::map<uint32, const tls_session_status_code_t*> _session_status_codes;

    std::set<uint16> _ciphersuites;
    std::set<tls_group_t> _groups;
    tls_group_policy_t _group_policy = tls_group_policy_t::unrestricted;
    binary_t _prot;

    bool _load;
    crypto_key _certs;  // certificates
};

}  // namespace net
}  // namespace hotplace

#endif
