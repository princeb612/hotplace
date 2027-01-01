/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_session.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *          Per-connection TLS/DTLS session state, directional record state, handshake
 *          scheduling, alerts, resumption-ticket stores, and post-handshake authentication.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLSSESSION__
#define __HOTPLACE_SDK_NET_TLS_TLSSESSION__

#include <atomic>
#include <hotplace/sdk/base/nostd/keyvalue.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/base/system/semaphore.hpp>
#include <hotplace/sdk/base/system/types.hpp>
#include <hotplace/sdk/crypto/basic/crypto_key.hpp>
#include <hotplace/sdk/crypto/basic/types.hpp>
#include <hotplace/sdk/net/basic/trial/secure_prosumer.hpp>
#include <hotplace/sdk/net/basic/types.hpp>
#include <hotplace/sdk/net/tls/tls/types.hpp>
#include <hotplace/sdk/net/tls/tls_protection.hpp>
#include <hotplace/sdk/net/tls/types.hpp>
#include <map>
#include <memory>
#include <queue>
#include <vector>

namespace hotplace {
namespace net {

/**
 * @brief Owning TLS 1.3 client identity selected for one main-handshake CertificateRequest.
 * @details The pinned key and leaf certificate are reused by Certificate and
 *          CertificateVerify; the ordered certificate chain is retained with the identity.
 */
struct tls13_client_signature_identity_t {
    tls_sigscheme_t scheme = tls_sigscheme_t::unknown;
    crypto_kty_t key_type = kty_unknown;
    uint32 key_nid = 0;
    std::shared_ptr<const EVP_PKEY> private_key;
    std::shared_ptr<const X509> certificate;
    std::vector<std::shared_ptr<const X509>> certificate_chain;
};

/**
 * @brief Owning TLS 1.3 server identity selected for one connection handshake.
 * @details The pinned key and leaf certificate are reused by Certificate and
 *          CertificateVerify; the ordered certificate chain is retained with the identity.
 */
struct tls13_server_signature_identity_t {
    tls_sigscheme_t scheme = tls_sigscheme_t::unknown;
    crypto_kty_t key_type = kty_unknown;
    uint32 key_nid = 0;
    std::shared_ptr<const EVP_PKEY> private_key;
    std::shared_ptr<const X509> certificate;
    std::vector<std::shared_ptr<const X509>> certificate_chain;
};

/**
 * @brief Cached TLS 1.3 resumption ticket and its associated PSK metadata.
 * @details The identity is sent by the client; the nonce and PSK are used to derive
 *          the resumption PSK. SNI, ALPN, version, cipher suite, lifetime, and early-data
 *          allowance bind the ticket to the connection parameters under which it was issued.
 */
struct tls13_resumption_ticket {
    binary_t identity;
    binary_t server_name;  // SNI associated with this cached PSK
    binary_t alpn;         // negotiated ALPN associated with this cached PSK
    binary_t nonce;
    binary_t psk;
    uint32 lifetime;
    uint32 age_add;
    uint64 timestamp;
    uint16 version;
    uint16 cipher_suite;
    uint32 max_early_data_size;

    tls13_resumption_ticket() : lifetime(0), age_add(0), timestamp(0), version(0), cipher_suite(0), max_early_data_size(0) {}
};

/**
 * @brief Common synchronized operations for version-specific resumption-ticket stores.
 * @details The concrete stores retain distinct ticket types and public APIs while sharing
 *          identity replacement, snapshot, lookup, removal, and locking behavior.
 */
class HOTPLACE_NET_API tls_resumption_ticket_store_base {
   protected:
    template <typename ticket_t>
    void store_ticket(std::vector<ticket_t>& tickets, const ticket_t& ticket) {
        critical_section_guard guard(_lock);
        bool replaced = false;
        for (auto& active : tickets) {
            if (active.identity == ticket.identity) {
                active = ticket;
                replaced = true;
                break;
            }
        }
        if (false == replaced) {
            tickets.emplace_back(ticket);
        }
    }

    template <typename ticket_t>
    std::vector<ticket_t> get_tickets(const std::vector<ticket_t>& tickets) {
        critical_section_guard guard(_lock);
        return tickets;
    }

    template <typename ticket_t>
    bool find_ticket(const std::vector<ticket_t>& tickets, const binary_t& identity, ticket_t& ticket) {
        critical_section_guard guard(_lock);
        bool found = false;
        for (const auto& entry : tickets) {
            if (entry.identity == identity) {
                ticket = entry;
                found = true;
                break;
            }
        }
        return found;
    }

    template <typename ticket_t>
    void remove_ticket(std::vector<ticket_t>& tickets, const binary_t& identity) {
        critical_section_guard guard(_lock);
        for (auto it = tickets.begin(); it != tickets.end();) {
            if (it->identity == identity) {
                it = tickets.erase(it);
            } else {
                ++it;
            }
        }
    }

    critical_section _lock;
};

/**
 * @brief Thread-safe shared in-memory store for TLS 1.3 resumption tickets.
 * @details Server sessions accepted by the same listener can share this store.
 */
class HOTPLACE_NET_API tls13_resumption_ticket_store : private tls_resumption_ticket_store_base {
   public:
    ~tls13_resumption_ticket_store();
    void store(const tls13_resumption_ticket& ticket);
    std::vector<tls13_resumption_ticket> get();
    bool find(const binary_t& identity, tls13_resumption_ticket& ticket);
    void remove(const binary_t& identity);

   private:
    std::vector<tls13_resumption_ticket> _tickets;
};

/**
 * @brief Application-provisioned TLS 1.3 external PSK.
 * @details Unlike a resumption ticket, an external PSK has no ticket age or nonce.
 *          The hash is associated with the PSK by the application and defaults to SHA-256.
 *          Optional server_name and alpn fields constrain the peer context; server_name is
 *          the exact SNI host_name bytes and alpn contains one length-prefixed ProtocolName.
 *          The store enforces the RFC 9257 Section 6 minimum of 128 bits (16 bytes) for external PSKs; this size floor does not itself guarantee sufficient entropy or
 * secure provisioning.
 */
struct tls_external_psk {
    binary_t identity;
    binary_t psk;
    crypto::hash_algorithm_t hash;
    binary_t server_name;
    binary_t alpn;

    tls_external_psk() : hash(crypto::hash_algorithm_t::sha2_256) {}
};

/** RFC 9258 TLS KDF Identifiers registry values supported by the importer. */
enum class tls_psk_importer_kdf_t : uint16 {
    hkdf_sha256 = 0x0001,
    hkdf_sha384 = 0x0002,
};

/**
 * @brief Imported PSK result ready for TLS 1.3 / DTLS 1.3 PSK use.
 * @details identity is the serialized RFC 9258 ImportedIdentity and is sent
 *          in cleartext in ClientHello. psk is the diversified IPSK.
 *          target_hash belongs to target_kdf and is distinct from the EPSK hash.
 * @note The caller owns the result and must securely erase psk after its final use.
 */
struct tls_imported_psk {
    binary_t identity;
    binary_t psk;
    tls_version_t target_protocol;
    tls_psk_importer_kdf_t target_kdf;
    crypto::hash_algorithm_t target_hash;
    binary_t server_name;
    binary_t alpn;

    tls_imported_psk() : target_protocol(tls_version_t::unknown), target_kdf(tls_psk_importer_kdf_t::hkdf_sha256), target_hash(crypto::hash_algorithm_t::sha2_256) {}
};

/**
 * @brief RFC 9258 external PSK importer.
 * @details The caller supplies the ImportedIdentity context, including the
 *          EPSK derivation context and channel binding required by RFC 9258.
 *          The base EPSK is used only as importer input; only the derived IPSK
 *          is returned.
 */
class HOTPLACE_NET_API tls_psk_importer {
   public:
    static return_t derive(const tls_external_psk& epsk, const binary_t& context, tls_version_t target_protocol, tls_psk_importer_kdf_t target_kdf,
                           tls_imported_psk& imported);
};

/** One PSK identity actually emitted in ClientHello, retaining its credential type. */
struct tls13_offered_psk {
    bool external;
    bool imported;
    tls13_resumption_ticket ticket;
    tls_external_psk external_psk;
    tls_imported_psk imported_psk;

    tls13_offered_psk() : external(false), imported(false) {}
};

/**
 * @brief Thread-safe shared in-memory store for application-provisioned TLS 1.3 external PSKs.
 * @details Kept separate from NewSessionTicket-backed resumption state.
 */
class HOTPLACE_NET_API tls_external_psk_store {
   public:
    ~tls_external_psk_store();
    /** Validate and add/replace a PSK (identity 1..65535 bytes, PSK >=16 bytes, SHA-256/SHA-384). */
    return_t store(const tls_external_psk& psk);
    std::vector<tls_external_psk> get();
    bool find(const binary_t& identity, tls_external_psk& psk);
    void remove(const binary_t& identity);

   private:
    critical_section _lock;
    std::vector<tls_external_psk> _psks;
};

/**
 * @brief Thread-safe store for RFC 9258 imported PSKs.
 * @details Keys are indexed by the serialized ImportedIdentity. This store is
 *          deliberately separate from ordinary external PSKs and resumption tickets.
 */
class HOTPLACE_NET_API tls_imported_psk_store {
   public:
    ~tls_imported_psk_store();
    /** Validate target metadata and store the derived IPSK, replacing the same identity. */
    return_t store(const tls_imported_psk& psk);
    /** Return owned copies; callers must securely erase copied PSKs. */
    std::vector<tls_imported_psk> get();
    /** Copy a matching imported PSK; caller must securely erase the copied PSK. */
    bool find(const binary_t& identity, tls_imported_psk& psk);
    void remove(const binary_t& identity);

   private:
    critical_section _lock;
    std::vector<tls_imported_psk> _psks;
};

/**
 * @brief Cached TLS 1.2 RFC 5077 SessionTicket state.
 * @details The opaque ticket identity maps to the master secret and negotiated
 *          connection properties, including EMS and Encrypt-then-MAC state. Active
 *          and pending entries are kept separate from the TLS 1.3 PSK cache.
 */
struct tls12_resumption_ticket {
    binary_t identity;
    binary_t master_secret;
    binary_t server_name;
    binary_t alpn;
    uint32 lifetime;
    uint64 timestamp;
    uint16 version;
    uint16 cipher_suite;
    bool extended_master_secret;
    bool encrypt_then_mac;

    tls12_resumption_ticket() : lifetime(0), timestamp(0), version(0), cipher_suite(0), extended_master_secret(false), encrypt_then_mac(false) {}
};

/**
 * @brief Thread-safe shared store for TLS 1.2 RFC 5077 resumption tickets.
 * @details TLS 1.2 ticket state is kept separate from the TLS 1.3 PSK ticket cache.
 */
class HOTPLACE_NET_API tls12_resumption_ticket_store : private tls_resumption_ticket_store_base {
   public:
    void store(const tls12_resumption_ticket& ticket);
    std::vector<tls12_resumption_ticket> get();
    bool find(const binary_t& identity, tls12_resumption_ticket& ticket);
    void remove(const binary_t& identity);

   private:
    std::vector<tls12_resumption_ticket> _tickets;
};

/** Transport/protocol family represented by a `tls_session`. */
enum session_type_t {
    tls = 1,    // TLS session
    dtls = 2,   // DTLS session
    quic = 3,   // QUIC
    quic2 = 4,  // QUIC Version 2
};

/** Options controlling how queued session alerts are read. */
enum session_alert_flag_t : uint8 {
    session_alert_peek = (1 << 0),
};

/**
 * @brief Per-direction numeric keys stored in `tls_session::session_info`.
 * @details Values cover DTLS counters, ticket metadata, early-data accounting,
 *          renegotiation activation, and TLS 1.3 traffic-key usage/generation state.
 * @example
 *          tls_session session;
 *          session.get_session_info(from_client).get_keyvalue().set(key, value);
 */
enum sessioninfo_conf_t : uint8 {
    // uint64, session->get_session_info(dir).get_keyvalue()
    session_dtls_epoch = 1,                     // record epoch
    session_dtls_seq = 2,                       // record sequence
    session_dtls_message_seq = 3,               // handshake sequence
    session_ticket_lifetime = 4,                // RFC 8446 4.6.1. uint32
    session_ticket_age_add = 5,                 // RFC 8446 4.6.1. uint32
    session_ticket_timestamp = 6,               // RFC 8446 4.2.11. see obfuscated_ticket_age
    session_key_share_group = 7,                // key share group (tls_extension_key_share)
    session_hrr = 8,                            // HRR (tls_extension_key_share case pubkeylen == 0)
    session_hrr_key_share_group_only = 27,      // Current ServerHello key_share uses the HRR selected_group-only wire shape
    session_record_size_limit = 9,              // RFC 8449: receive limit advertised by this endpoint
    session_tls13_key_usage_bytes = 10,         // RFC 9846 5.5: plaintext encrypted with the current directional traffic key
    session_early_data_limit = 11,              // RFC 8446 4.2.10: selected ticket's max_early_data_size
    session_early_data_received = 12,           // RFC 8446 4.2.10: client early-data bytes received on this connection
    session_early_data_offered = 13,            // RFC 8446 4.2.10: early_data was present in ClientHello
    session_early_data_finished = 14,           // Client early-data phase ended (EndOfEarlyData or client Finished)
    session_early_data_accepted = 15,           // RFC 8446: server accepted early data in EncryptedExtensions
    session_early_data_sent = 16,               // RFC 8446: client early-data bytes sent on this connection
    session_early_data_discard_limit = 17,      // RFC 8446: server rejection-skip byte limit
    session_early_data_discarded = 18,          // RFC 8446: rejected early-data ciphertext bytes skipped
    session_early_data_offered_initial = 19,    // RFC 9846: ClientHello1 offered early_data; retain through HRR
    session_ticket_max_early_data_size = 20,    // RFC 8446: max_early_data_size from the legacy latest-ticket view
    session_early_data_discarded_records = 21,  // Local limit: rejected early-data TLS records skipped
    session_ticket_pending = 22,                // RFC 5077: a received ticket awaits authenticated server Finished
    session_ticket_pending_lifetime = 23,       // RFC 5077: pending ticket lifetime_hint
    session_ticket_pending_timestamp = 24,      // Local receipt time for the pending TLS 1.2 ticket
    session_tls12_renegotiation_ccs = 25,       // RFC 5746: this direction activated renegotiation keys at CCS
    session_tls13_key_update_generation = 26,   // RFC 9846: active application traffic-key generation for this wire direction
};

// RFC 9846 §4.7.3: sending KeyUpdate MUST NOT advance beyond this generation.
constexpr uint64 tls13_key_update_generation_limit = (static_cast<uint64>(1) << 48) - 1;
/**
 * @brief Session-wide configuration and negotiated-state keys.
 * @details Configuration keys are supplied by the application; status keys are
 *          populated by handshake processing; debug keys support targeted tests.
 */
enum session_conf_t : uint16 {
    // uint16, session->get_keyvalue()
    // config
    session_conf_enable_encrypt_then_mac = 0x1001,        // TLS 1.2 EtM
    session_conf_enforce_key_share_group = 0x1002,        // TLS 1.3 key share group
    session_conf_enable_tls12_renegotiation = 0x1003,     // TLS 1.2 renegotiation
    session_conf_enable_extended_master_secret = 0x1004,  // extended master secret
    session_conf_enable_post_handshake_auth = 0x1005,     // TLS 1.3 client post-handshake authentication offer
    session_conf_replay_pcap = 0x1006,                    // Parse captured handshakes without local ephemeral private keys
    session_conf_enable_cert_with_extern_psk = 0x1007,    // RFC 9973: opt in to the TLS 1.3 external-PSK certificate-authentication profile
    session_conf_lightweight_session = 0x1008,            // Retain only secrets required after the handshake
    session_conf_no_strict_alpn = 0x1009,                 // Do not fail the handshake when no ALPN protocol can be selected
    // status
    session_tls_version = 0x2001,                                              // TLS version
    session_encrypt_then_mac = 0x2002,                                         // TLS 1.2 EtM
    session_handshake_finished = 0x2003,                                       // if finished HRR->0-RTT else HRR->1-RTT
    session_extended_master_secret = 0x2004,                                   // PRF("extended master secret", transcript_hash)
    session_client_post_handshake_auth = 0x2006,                               // RFC 9846 4.7.2: ClientHello offer for post-handshake authentication
    session_client_psk_identity_count = 0x2007,                                // RFC 8446 4.2.11: identities offered in the latest ClientHello
    session_client_psk_modes_present = 0x2008,                                 // RFC 8446 4.2.9: psk_key_exchange_modes extension was offered
    session_client_psk_modes = 0x2009,                                         // RFC 8446 4.2.9: bit mask of offered PSK key exchange modes
    session_client_psk_hash = 0x200A,                                          // TLS 1.3: hash of the first offered PSK identity for selected_identity validation
    session_server_psk_selected_identity = 0x200B,                             // RFC 8446 4.2.11: identity selected by the server
    session_server_psk_cipher_suite = 0x200C,                                  // TLS 1.3: cipher suite whose hash is associated with the selected PSK
    session_server_psk_ticket_cipher_suite = session_server_psk_cipher_suite,  // compatibility alias for ticket-backed PSK callers
    session_server_psk_key_exchange_mode = 0x200D,                             // RFC 8446 4.2.9: selected psk_ke (0) or psk_dhe_ke (1) mode
    session_client_session_ticket_offered = 0x200E,                            // RFC 5077: SessionTicket extension was offered in ClientHello
    session_client_session_ticket_offer_observed = 0x200F,                     // RFC 5077: ClientHello offer state was observed
    session_tls1_2_ticket_candidate = 0x2010,                                  // RFC 5077: locally validated ticket candidate
    session_tls1_2_ticket_resumed = 0x2011,                                    // RFC 5077: abbreviated handshake selected
    session_tls1_2_ticket_cipher_suite = 0x2012,                               // Cipher suite bound to the candidate ticket
    session_tls1_2_ticket_identity_present = 0x2013,                           // ClientHello carried a non-empty ticket identity
    session_tls1_2_ticket_ems = 0x2014,                                        // EMS state bound to the cached TLS 1.2 ticket
    session_tls1_2_ticket_etm = 0x2015,                                        // EtM state bound to the cached TLS 1.2 ticket
    session_tls1_2_ticket_acknowledged = 0x2016,                               // ServerHello acknowledged ticket issuance
    session_client_session_ticket_offer_enabled = 0x2017,                      // Client is prepared to receive TLS 1.2 tickets
    session_tls12_secure_renegotiation_offered = 0x2018,                       // RFC 5746: initial ClientHello signaled secure renegotiation
    session_tls12_secure_renegotiation = 0x2019,                               // RFC 5746: secure renegotiation was established
    session_server_psk_is_resumption = 0x201A,                                 // TLS 1.3: selected server PSK came from a resumption ticket
    session_client_cipher_suites_offer_observed = 0x201B,                      // ClientHello cipher_suites vector was processed
    session_tls13_main_handshake_certificate_request = 0x201C,                 // TLS 1.3 main-handshake CertificateRequest was exchanged
    session_client_cert_with_extern_psk_offered = 0x201D,                      // RFC 9973: type-33 ClientHello offer, retained across HRR
    session_client_cert_with_extern_psk_negotiated = 0x201E,                   // RFC 9973: validated final ServerHello acknowledgement and external-PSK/DHE selection
    session_tls13_main_handshake_client_certificate_present = 0x201F,          // TLS 1.3: main-handshake client Certificate was non-empty
    session_tls12_status_request_acknowledged = 0x2020,                        // RFC 6066: TLS 1.2 OCSP status_request acknowledged in ServerHello
    session_tls12_status_response_received = 0x2021,                           // RFC 6066: CertificateStatus received and application-validated
    session_tls12_status_response_pending = 0x2022,                            // RFC 6066: CertificateStatus is permitted only immediately after Certificate
    // debug
    session_debug_deprecated_ciphersuite = 0x3001,        // to test unsupported cipher suite
    session_debug_unsupported_signature_scheme = 0x3002,  // exact SignatureScheme value to test unsupported scheme handling
};

/** Selects the limited state copied when creating a fresh session with duplicate(). */
enum class tls_session_copy_t {
    resumption = 1,
};

/**
 * @brief Connection-scoped state shared by the TLS, DTLS, and QUIC processing layers.
 * @details A session owns directional handshake/record state, protection material,
 *          alert queues, pending handshake and extension work, resumption-ticket state,
 *          and TLS 1.3 post-handshake authentication context. Reference counting is
 *          exposed through addref()/release(); sessions are not copyable or movable.
 */
class HOTPLACE_NET_API tls_session {
    friend class tls_protection;

   public:
    /** Construct a default TLS session. */
    tls_session();
    /**
     * @brief Create a fresh connection session with state copied for the requested purpose.
     * @details This is not a full session clone. The caller owns the returned object and
     *          must release it when finished.
     */
    tls_session* duplicate(tls_session_copy_t type) const;
    tls_session(const tls_session& other) = delete;
    tls_session(tls_session&& other) = delete;
    ~tls_session();
    /** Construct a session for the specified TLS, DTLS, or QUIC protocol family. */
    tls_session(session_type_t type);

    tls_session& operator=(const tls_session& other) = delete;
    tls_session& operator=(tls_session&& other) = delete;

    tls_protection& get_tls_protection();
    /** Return the owning client identity selected for the TLS 1.3 main handshake. */
    std::shared_ptr<const tls13_client_signature_identity_t> get_tls13_client_signature_identity() const;
    /** Publish the selected client identity shared by Certificate and CertificateVerify. */
    void set_tls13_client_signature_identity(std::shared_ptr<const tls13_client_signature_identity_t> identity);
    /** Clear only the selected client identity; configured credentials remain registered. */
    void clear_tls13_client_signature_identity();
    /** Return the client identity pinned to one pending TLS 1.3 PHA request context. */
    std::shared_ptr<const tls13_client_signature_identity_t> get_tls13_pha_client_signature_identity(const binary_t& context);
    /** Publish one PHA identity without replacing an identity already pinned for that request. */
    void set_tls13_pha_client_signature_identity(const binary_t& context, std::shared_ptr<const tls13_client_signature_identity_t> identity);
    /** Return the identity pinned to the currently active PHA Certificate response. */
    std::shared_ptr<const tls13_client_signature_identity_t> get_pha_certificate_response_client_signature_identity();
    /** Retain the peer's TLS 1.3 Certificate entries in wire order (empty clears the identity). */
    void set_tls13_peer_certificate_chain(tls_direction_t dir, const std::vector<binary_t>& chain);
    /** Return an owned snapshot of the peer's TLS 1.3 Certificate entries in wire order. */
    std::vector<binary_t> get_tls13_peer_certificate_chain(tls_direction_t dir) const;
    /** Clear peer certificate identities for both handshake directions. */
    void clear_tls13_peer_certificate_chains();
    /**
     * @brief Configure the stapled OCSP response sent with this session's server certificate.
     * @details The application supplies a complete DER-encoded OCSPResponse. An empty
     *          value clears the configured response. Freshness and certificate matching
     *          remain the responsibility of the response provider.
     */
    return_t set_local_ocsp_response(const binary_t& response);
    /** Return an owned snapshot of the locally configured OCSP response. */
    binary_t get_local_ocsp_response() const;
    /** Retain the peer's opaque DER-encoded OCSP response for application inspection. */
    void set_peer_ocsp_response(const binary_t& response);
    /** Return an owned snapshot of the peer's stapled OCSP response. */
    binary_t get_peer_ocsp_response() const;
    /**
     * @brief Register the application's OCSP response validator.
     * @details The callback must validate signature, responder trust, certificate binding,
     *          freshness, and the application's revocation policy.
     */
    void set_peer_ocsp_response_validator(std::function<return_t(tls_session*, const binary_t&)> validator);
    /** Return whether an application OCSP response validator is registered. */
    bool has_peer_ocsp_response_validator() const;
    /** Invoke the registered validator; returns not_supported when none is registered. */
    return_t validate_peer_ocsp_response();

    /** Return the owning server identity selected for this TLS 1.3 handshake. */
    std::shared_ptr<const tls13_server_signature_identity_t> get_tls13_server_signature_identity() const;
    /** Publish the first selected identity shared by TLS 1.3 Certificate and CertificateVerify. */
    void set_tls13_server_signature_identity(std::shared_ptr<const tls13_server_signature_identity_t> identity);
    /** Clear only the selected identity; configured credentials remain registered. */
    void clear_tls13_server_signature_identity();
    dtls_record_publisher& get_dtls_record_publisher();
    dtls_record_arrange& get_dtls_record_arrange();
    quic_session& get_quic_session();
    quic_packet_publisher& get_quic_packet_publisher();

    void set_type(session_type_t type);
    session_type_t get_type() const;
    /** Generate a fresh nonce for a TLS 1.3 NewSessionTicket. */
    return_t generate_ticket_nonce(binary_t& nonce);
    void store_resumption_ticket(const tls13_resumption_ticket& ticket);
    /**
     * @brief Return an independently owned snapshot of cached TLS 1.3 tickets.
     * @note The returned tickets contain PSK copies. The caller owns those copies
     *       and must securely erase them after their final use.
     */
    std::vector<tls13_resumption_ticket> get_resumption_tickets() const;
    /** Stage a TLS 1.3 ticket received before the local Client Finished. */
    void stage_tls13_resumption_ticket(const tls13_resumption_ticket& ticket);
    /**
     * @brief Return independently owned copies of pending TLS 1.3 tickets.
     * @note The caller owns and must securely erase the returned PSK copies.
     */
    std::vector<tls13_resumption_ticket> get_pending_tls13_resumption_tickets() const;
    void discard_all_pending_tls13_resumption_tickets();
    /**
     * @brief Copy a matching cached ticket into the caller-provided object.
     * @note On success, the caller owns the copied PSK and must securely erase it
     *       after its final use.
     */
    bool find_resumption_ticket(const binary_t& identity, tls13_resumption_ticket& ticket);
    void remove_resumption_ticket(const binary_t& identity);
    /** Configure the shared store used for server-side TLS 1.3 ticket lookup. */
    void set_tls13_resumption_ticket_store(const std::shared_ptr<tls13_resumption_ticket_store>& store);
    /** Provision an application-managed TLS 1.3 external PSK in this session's store. */
    return_t store_external_psk(const tls_external_psk& psk);
    /**
     * @brief Return independently owned copies of configured external PSKs.
     * @note The caller owns and must securely erase the returned PSK copies.
     */
    std::vector<tls_external_psk> get_external_psks() const;
    /**
     * @brief Copy a matching external PSK into the caller-provided object.
     * @note On success, the caller owns the copied PSK and must securely erase it
     *       after its final use.
     */
    bool find_external_psk(const binary_t& identity, tls_external_psk& psk);
    void remove_external_psk(const binary_t& identity);
    /** Configure the shared store used for server-side TLS 1.3 external PSK lookup. */
    void set_tls13_external_psk_store(const std::shared_ptr<tls_external_psk_store>& store);
    /** Provision a derived RFC 9258 imported PSK in this session's separate store. */
    return_t store_imported_psk(const tls_imported_psk& psk);
    /** Return owned imported-PSK copies; the caller must securely erase each PSK. */
    std::vector<tls_imported_psk> get_imported_psks() const;
    /** Copy a matching imported PSK; the caller must securely erase the returned PSK. */
    bool find_imported_psk(const binary_t& identity, tls_imported_psk& psk);
    void remove_imported_psk(const binary_t& identity);
    /** Configure the shared store used for imported-PSK lookup across sessions. */
    void set_imported_psk_store(const std::shared_ptr<tls_imported_psk_store>& store);
    /** Configure the shared store used for server-side TLS 1.2 SessionTicket lookup. */
    void set_tls1_2_resumption_ticket_store(const std::shared_ptr<tls12_resumption_ticket_store>& store);
    void stage_tls1_2_resumption_ticket(const tls12_resumption_ticket& ticket);
    bool confirm_tls1_2_resumption_ticket(const binary_t& identity);
    void discard_tls12_pending_resumption_ticket(const binary_t& identity);
    void discard_all_pending_tls1_2_resumption_tickets();
    std::vector<tls12_resumption_ticket> get_tls1_2_resumption_tickets();
    std::vector<tls12_resumption_ticket> get_pending_tls1_2_resumption_tickets();
    bool find_tls1_2_resumption_ticket(const binary_t& identity, tls12_resumption_ticket& ticket);
    void remove_tls1_2_resumption_ticket(const binary_t& identity);
    void set_offered_resumption_tickets(const std::vector<tls13_resumption_ticket>& tickets);
    /** Return an owned snapshot; the caller must securely erase copied ticket PSKs. */
    std::vector<tls13_resumption_ticket> get_offered_resumption_tickets();
    /** Snapshot the exact external PSKs emitted in the current ClientHello identity order. */
    void set_offered_external_psks(const std::vector<tls_external_psk>& psks);
    /** Return an owned snapshot; the caller must securely erase copied external PSKs. */
    std::vector<tls_external_psk> get_offered_external_psks();
    /** Snapshot all emitted TLS 1.3 PSK identities in their exact wire order. */
    void set_offered_psks(const std::vector<tls13_offered_psk>& psks);
    /** Return an owned snapshot; the caller must securely erase both PSK fields in each entry. */
    std::vector<tls13_offered_psk> get_offered_psks();
    void set_early_data_ticket(const tls13_resumption_ticket& ticket);
    /** Return an owned ticket copy; the caller must securely erase its PSK after final use. */
    tls13_resumption_ticket get_early_data_ticket();
    void clear_early_data_ticket();
    /**
     * @brief Configure the maximum ciphertext bytes to skip while rejecting 0-RTT.
     * The default is 1 MiB; set this on the server before parsing ClientHello.
     * Zero disables rejected-record skipping. The independent 64-record and
     * TLSCiphertext per-record limits still apply.
     */
    void set_early_data_discard_limit(uint64 limit);
    uint64 get_early_data_discard_limit() const;
    void set_client_server_name(const binary_t& server_name);
    binary_t get_client_server_name();

    /** Set one handshake-status bit and notify waiters/hooks when the status changes. */
    return_t update_session_status(session_status_t status);
    /** Set one or more handshake-status bits and notify waiters/hooks when the status changes. */
    return_t update_session_statuses(uint32 statuses);
    void clear_session_status(uint32 status);
    /** Reset handshake status and discard state that belongs to the unfinished handshake. */
    void reset_session_status();
    void restore_session_after_renegotiation_refusal();
    uint32 get_session_status() const;
    /** Compact lightweight-session secrets after a complete protected TLS record boundary. */
    void compact_secrets_at_record_boundary();

    /** Mark the connection terminal and wake status waiters after an unrecoverable failure. */
    void mark_terminal();
    bool is_terminal() const;
    /**
     * @brief Wait until the requested handshake-status bits are set or the session terminates.
     * @param[in] status - (uint32) Handshake-status bit mask to observe.
     * @param[in] msec - (unsigned) Maximum wait duration in milliseconds.
     * @param[in] waitall - (bool) If true, all requested bits must be set; otherwise any one is sufficient.
     * @return `success` when the condition is met, `disconnect` when terminal, or a wait/mismatch error.
     */
    return_t wait_change_session_status(uint32 status, unsigned msec, bool waitall = true);
    /**
     * @brief Notify once when a status wait reaches the configured elapsed-time threshold.
     * @param[in] notify_msec - (unsigned) Threshold in milliseconds; zero disables notification.
     * @param[in] func - Callback receiving the session, requested status mask, and elapsed milliseconds.
     * @remarks The callback runs on the waiting thread in Debug builds only; notification does not end or extend the wait.
     *          Release builds retain the API but ignore this configuration.
     */
    void set_hook_wait_change_session_status(unsigned notify_msec, std::function<void(tls_session*, uint32, unsigned)> func);
    void set_hook_change_session_status(std::function<return_t(tls_session*, uint32)> func);
    void set_hook_param(void* param);
    void* get_hook_param();

    t_key_value<uint16, uint16>& get_keyvalue();

    struct alert {
        tls_alertlevel_t level;
        tls_alertdesc_t desc;
        alert(tls_alertlevel_t l, tls_alertdesc_t d) : level(l), desc(d) {}
    };

    /**
     * @brief State associated with one wire direction of a session.
     * @details Holds the handshake cursor, record-number spaces, active protection
     *          state, queued alerts, handshake fragments, and KeyUpdate obligations.
     */
    class HOTPLACE_NET_API session_info {
       public:
        /** Construct an empty directional state. */
        session_info();

        /** Get or set the most recently processed handshake message type for this direction. */
        void set_status(tls_handshake_type_t type);
        tls_handshake_type_t get_status() const;

        uint64 get_recordno(protection_space_t space = protection_space_t::tls) const;
        void inc_recordno(protection_space_t space = protection_space_t::tls);
        void reset_recordno(protection_space_t space = protection_space_t::tls);
        void set_recordno(uint64 recordno, protection_space_t space = protection_space_t::tls);  // for test vector

        /** Mark this direction as using record protection; query or clear that state below. */
        void begin_protection();
        bool apply_protection() const;
        void reset_protection();

        // TLS 1.2 keeps the active cipher suite per direction across renegotiation.
        void set_active_cipher_suite(uint16 ciphersuite);
        uint16 get_active_cipher_suite() const;

        /** Queue an alert for this direction. */
        void push_alert(tls_alertlevel_t level, tls_alertdesc_t desc);
        /** Visit queued alerts; the queue is cleared unless `session_alert_peek` is set. */
        void get_alert(std::function<void(tls_alertlevel_t, tls_alertdesc_t)> func, uint8 flags = 0);
        bool has_alert(tls_alertlevel_t level = tls_alertlevel_t::fatal);

        t_key_value<uint8, uint64>& get_keyvalue();
        binary_t get_handshake_fragment();
        void set_handshake_fragment(const binary_t& fragment);
        void clear_handshake_fragment();

        /** Record the obligation to send a response to a peer KeyUpdate request. */
        void request_key_update_response();
        /** True while that response is pending or its send is in progress. */
        bool has_pending_key_update_response();
        bool take_pending_key_update_response();
        void complete_key_update_response();
        void restore_key_update_response();
        void clear_key_update_response();

        /** Record that this endpoint requested a peer KeyUpdate response. */
        void mark_key_update_request_outstanding();
        /** True until a subsequent peer KeyUpdate satisfies this endpoint's request. */
        bool has_outstanding_key_update_request();
        void clear_key_update_request();

       private:
        std::atomic<tls_handshake_type_t> _hstype;
        bool _protection;
        uint16 _active_cipher_suite;  // zero until this direction switches at CCS
        // RFC 9000 12.3.  Packet Numbers
        std::map<protection_space_t, uint64> _recordno_spaces;

        critical_section _info_lock;
        std::list<alert> _alerts;
        binary_t _handshake_fragment;
        uint8 _key_update_response_state = 0;  // bit 0: pending, bit 1: response send in progress
        bool _key_update_request_outstanding = false;
        t_key_value<uint8, uint64> _kv;  // sessioninfo_conf_t
    };

    /** Register a unique TLS 1.3 CertificateRequest context; optionally mark it pending. */
    bool register_certificate_request_context(const binary_t& context, bool pending = false);
    std::vector<binary_t> get_pending_certificate_request_contexts();
    bool has_pending_certificate_request_context(const binary_t& context);
    /** Complete and retire a pending CertificateRequest context and its signature policy. */
    bool complete_pending_certificate_request_context(const binary_t& context);
    bool set_certificate_request_signature_algorithms(const binary_t& context, const std::vector<tls_sigscheme_t>& algorithms);
    bool get_certificate_request_signature_algorithms(const binary_t& context, std::vector<tls_sigscheme_t>& algorithms);
    bool get_pha_certificate_response_signature_algorithms(std::vector<tls_sigscheme_t>& algorithms);
    bool set_certificate_request_certificate_signature_algorithms(const binary_t& context, const std::vector<tls_sigscheme_t>& algorithms);
    bool get_certificate_request_certificate_signature_algorithms(const binary_t& context, std::vector<tls_sigscheme_t>& algorithms);
    bool get_pha_certificate_response_certificate_signature_algorithms(std::vector<tls_sigscheme_t>& algorithms);
    /** Begin tracking the expected client response sequence for one PHA request context. */
    void set_pha_certificate_response(const binary_t& context, bool certificate_present);
    bool is_pha_certificate_response_active();
    bool pha_certificate_response_has_certificate();
    void mark_pha_certificate_response_certificate();
    void mark_pha_certificate_response_certificate_verified();
    bool pha_certificate_response_certificate_verified();
    /** Check whether `type` is the next permitted message in the active PHA response sequence. */
    bool is_expected_pha_certificate_response_message(tls_handshake_type_t type);
    bool mark_pha_certificate_response_finished();
    /** Clear registered/pending CertificateRequest contexts and active PHA response state. */
    void reset_certificate_request_contexts();

    session_info& get_session_info(tls_direction_t dir);
    uint64 get_recordno(tls_direction_t dir, protection_space_t space = protection_space_t::tls);
    void inc_recordno(tls_direction_t dir, protection_space_t space = protection_space_t::tls);
    void reset_recordno(tls_direction_t dir, protection_space_t space = protection_space_t::tls);

    /*
     * set test vector
     */
    void set_recordno(tls_direction_t dir, uint64 recno, protection_space_t space = protection_space_t::tls);

    void addref();
    void release();

    /** Queue a handshake message for later serialization in the selected direction. */
    void schedule(tls_handshake* handshake);
    void run_scheduled(tls_direction_t dir);

    // Queue extensions for later inclusion; transfer rebinds their non-owning parent to the output handshake.
    void schedule_extension(tls_extension* extension);
    void select_into_scheduled_extension(tls_extensions* extensions, tls_handshake* handshake = nullptr);
    void select_into_scheduled_extension(tls_extensions* extensions, tls_extension_type_t type, tls_handshake* handshake = nullptr);
    void clear_scheduled_extensions();

    /**
     * @brief Queue and retrieve alerts independently for each wire direction.
     * @details Producers enqueue alerts after record or handshake processing detects a
     *          condition. The transport/composer layer consumes them to serialize alert
     *          records; `session_alert_peek` permits inspection without clearing the queue.
     *
     * If no common cryptographic parameters can be negotiated,
     * the server MUST abort the handshake with an appropriate alert.
     *
     * produce
     *      ret = protection.decrypt(session, dir, stream, declen, recpos, plaintext);
     *      if (errorcode_t::success != ret) {
     *         session->push_alert(warn, decrypt_error);
     *         // ...
     *      }
     * consume
     *      binanry_t bin;
     *      auto lambda = [&](tls_alertlevel_t level, tls_alertdesc_t desc) -> void {
     *          tls_record_application_data record(session);
     *          record.get_records().add(new tls_record_alert(session, level, desc));
     *          record.write(dir, bin);
     *      };
     *      session->get_alert(dir, lambda);
     *       // tcpsession->send(bin.data(), bin.size());
     */
    void push_alert(tls_direction_t dir, tls_alertlevel_t level, tls_alertdesc_t desc);
    void get_alert(tls_direction_t dir, std::function<void(tls_alertlevel_t, tls_alertdesc_t)> func, uint8 flags = 0);
    bool has_alert(tls_direction_t dir, tls_alertlevel_t level = tls_alertlevel_t::fatal);

    tls_composer* get_tls_composer();
    secure_prosumer* get_secure_prosumer();

    /** Lock that serializes TLS record I/O with receive-side handshake composition. */
    critical_section& get_tls_io_lock();
    /** Lock that serializes application sends while a reserve-triggered renegotiation waits. */
    critical_section& get_application_send_lock();

   private:
    void discard_pending_handshake_state();

    mutable critical_section _lock;  // const snapshot accessors synchronize without copying the lock
    critical_section _tls_io_lock;
    critical_section _application_send_lock;
    t_shared_reference<tls_session> _shared;

    std::map<tls_direction_t, session_info> _direction;
    mutable critical_section _tls13_client_identity_lock;
    std::shared_ptr<const tls13_client_signature_identity_t> _tls13_client_identity;
    mutable critical_section _tls13_server_identity_lock;
    std::shared_ptr<const tls13_server_signature_identity_t> _tls13_server_identity;
    mutable critical_section _ocsp_response_lock;
    binary_t _local_ocsp_response;
    binary_t _peer_ocsp_response;
    std::function<return_t(tls_session*, const binary_t&)> _peer_ocsp_response_validator;
    mutable critical_section _tls13_peer_certificate_chain_lock;
    std::map<tls_direction_t, std::vector<binary_t>> _tls13_peer_certificate_chains;
    critical_section _certificate_request_context_lock;
    std::vector<binary_t> _certificate_request_contexts;
    std::vector<binary_t> _pending_certificate_request_contexts;
    std::map<binary_t, std::vector<tls_sigscheme_t>> _certificate_request_signature_algorithms;
    std::map<binary_t, std::vector<tls_sigscheme_t>> _certificate_request_certificate_signature_algorithms;
    std::map<binary_t, std::shared_ptr<const tls13_client_signature_identity_t>> _tls13_pha_client_identities;
    binary_t _pha_certificate_response_context;
    bool _pha_certificate_response_active = false;
    bool _pha_certificate_response_has_certificate = false;
    bool _pha_certificate_response_certificate_seen = false;
    bool _pha_certificate_response_certificate_verified = false;
    bool _pha_certificate_response_sequence_complete = false;
    std::queue<tls_handshake*> _handshake_que;
    std::list<tls_extension*> _extension_list;
    tls_protection _tls_protection;
    session_type_t _type;
    std::atomic<uint32> _status;
    std::atomic<bool> _terminal;
    std::shared_ptr<tls_external_psk_store> _tls13_external_psk_store;
    std::shared_ptr<tls_imported_psk_store> _imported_psk_store;
    std::shared_ptr<tls13_resumption_ticket_store> _tls13_ticket_store;
    std::shared_ptr<tls12_resumption_ticket_store> _tls12_ticket_store;
    std::vector<tls12_resumption_ticket> _pending_tls12_resumption_tickets;
    std::vector<tls13_resumption_ticket> _pending_tls13_resumption_tickets;
    std::vector<tls13_resumption_ticket> _offered_resumption_tickets;
    std::vector<tls_external_psk> _offered_external_psks;
    std::vector<tls13_offered_psk> _offered_psks;
    tls13_resumption_ticket _early_data_ticket;
    uint64 _early_data_discard_limit = 1024 * 1024;
    binary_t _client_server_name;
    semaphore _sem;  // _status related

    t_key_value<uint16, uint16> _kv;  // session_conf_t

    std::function<return_t(tls_session*, uint32)> _change_status_hook;
    unsigned _wait_status_notify_msec = 0;
    std::function<void(tls_session*, uint32, unsigned)> _wait_status_hook;
    void* _hook_param;

    /**
     * session_type_t::dtls
     * unnecessary if session_type is TLS
     */
    critical_section _dtls_lock;
    tls_composer* _composer;
    dtls_record_publisher* _dtls_record_publisher;
    dtls_record_arrange* _dtls_record_arrange;
    quic_session* _quic_session;
    critical_section _quic_lock;
    secure_prosumer _prosumer;
};

}  // namespace net
}  // namespace hotplace

#endif
