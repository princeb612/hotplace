/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_pre_shared_key.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 *      RFC 4279 Pre-Shared Key Ciphersuites for Transport Layer Security (TLS)
 *      RFC 4785 Pre-Shared Key (PSK) Ciphersuites with NULL Encryption for Transport Layer Security (TLS)
 *      RFC 5487 Pre-Shared Key Cipher Suites for TLS with SHA-256/384 and AES Galois Counter Mode
 *      RFC 5489 ECDHE_PSK Cipher Suites for Transport Layer Security (TLS)
 *
 *      RFC 8446 4.2.9.  Pre-Shared Key Exchange Modes (psk_ke)
 *      RFC 8446 4.2.10.  Early Data Indication
 *      RFC 8446 4.2.11.  Pre-Shared Key Extension
 *
 *      struct {
 *          opaque identity<1..2^16-1>;
 *          uint32 obfuscated_ticket_age;
 *      } PskIdentity;
 *
 *      opaque PskBinderEntry<32..255>;
 *
 *      struct {
 *          PskIdentity identities<7..2^16-1>;
 *          PskBinderEntry binders<33..2^16-1>;
 *      } OfferedPsks;
 *
 *      struct {
 *          select (Handshake.msg_type) {
 *              case client_hello: OfferedPsks;
 *              case server_hello: uint16 selected_identity;
 *          };
 *      } PreSharedKeyExtension;
 *
 *      RFC 9257 Guidance for External Pre-Shared Key (PSK) Usage in TLS
 *
 *      RFC 8446 4.2.11.  Pre-Shared Key Extension
 *
 *          obfuscated_ticket_age
 *          For identities established externally, an obfuscated_ticket_age of 0 SHOULD be used, and servers MUST ignore the value.
 *
 *          For externally established PSKs, the Hash algorithm MUST be set when the PSK is established or default to SHA-256 if no such algorithm is defined.
 *
 *          Prior to accepting PSK key establishment, the server MUST validate the corresponding binder value.
 *          If this value is not present or does not validate, the server MUST abort the handshake.
 *
 *          Clients MUST verify that the server's selected_identity is within the range supplied by the client, that the server selected a cipher suite
 *          indicating a Hash associated with the PSK, and that a server "key_share" extension is present if required by the ClientHello
 *          "psk_key_exchange_modes" extension.
 *          If these values are not consistent, the client MUST abort the handshake with an "illegal_parameter" alert.
 *
 *          If the server supplies an "early_data" extension, the client MUST verify that the server's selected_identity is 0.
 *          If any other value is returned, the client MUST abort the handshake with an "illegal_parameter" alert.
 *
 *          The "pre_shared_key" extension MUST be the last extension in the ClientHello (this facilitates implementation as described below).
 *          Servers MUST check that it is the last extension and otherwise fail the handshake with an "illegal_parameter" alert.
 *
 * Revision History
 * Date         Name                Description
 */

#include <algorithm>
#include <chrono>
#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/crypto/advisor/crypto_advisor.hpp>
#include <hotplace/sdk/crypto/basic/transcript_hash.hpp>
#include <hotplace/sdk/io/basic/payload.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_alpn.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_pre_shared_key.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_sni.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake_client_hello.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_protection.hpp>
#include <hotplace/sdk/net/tls/tls_secret_buffer_guard.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

constexpr char constexpr_psk_identities_len[] = "psk identities len";
constexpr char constexpr_psk_identity_len[] = "psk identity len";
constexpr char constexpr_psk_identity[] = "psk identity";
constexpr char constexpr_obfuscated_ticket_age[] = "obfuscated ticket age";
constexpr char constexpr_psk_binders_len[] = "psk binders len";
constexpr char constexpr_psk_binder_len[] = "psk binder len";
constexpr char constexpr_psk_binder[] = "psk binder";
constexpr char constexpr_selected_identity[] = "selected identity";

tls_extension_psk::tls_extension_psk(tls_handshake* handshake) : tls_extension(tls_extension_type_t::pre_shared_key, handshake) {}

tls_extension_psk::~tls_extension_psk() {}

tls_extension_client_psk::tls_extension_client_psk(tls_handshake* handshake)
    : tls_extension_psk(handshake),
      _psk_identities_len(0),
      _obfuscated_ticket_age(0),
      _psk_binders_len(0),
      _binder_list_offset(0),
      _identity_count(0),
      _suppressed(false) {}

tls_extension_client_psk::~tls_extension_client_psk() {
    // Binder calculation retains a private copy of each offered PSK until the
    // enclosing ClientHello is destroyed. Clear those copies for every session
    // mode, including non-lightweight sessions.
    for (auto& psk : _binder_psks) {
        hotplace::detail::secure_clear_tls_buffer(psk);
    }
}

void tls_extension_client_psk::retire_expired_tickets() {
    if (_expired_ticket_identities.empty()) {
        return;
    }

    auto session = get_handshake()->get_session();
    const bool lightweight = 0 != session->get_keyvalue().get(session_conf_lightweight_session);
    auto& protection = session->get_tls_protection();
    auto& secrets = protection.get_secrets();
    auto& kv = session->get_session_info(from_server).get_keyvalue();
    bool legacy_ticket_expired = false;
    for (const auto& expired_identity : _expired_ticket_identities) {
        legacy_ticket_expired = legacy_ticket_expired || (_expired_legacy_ticket_identity == expired_identity);
        session->remove_resumption_ticket(expired_identity);
    }
    if (legacy_ticket_expired) {
        auto remaining_tickets = session->get_resumption_tickets();
        hotplace::detail::tls_secret_buffer_guard remaining_ticket_buffers(lightweight);
        remaining_ticket_buffers.watch_range(remaining_tickets, [](tls13_resumption_ticket& ticket) -> binary_t& { return ticket.psk; });
        if (remaining_tickets.empty()) {
            secrets.assign(tls_secret_t::new_session_ticket, binary_t());
            kv.set(session_ticket_lifetime, 0);
            kv.set(session_ticket_age_add, 0);
            kv.set(session_ticket_timestamp, 0);
        } else {
            const auto& latest_ticket = remaining_tickets.back();
            secrets.assign(tls_secret_t::new_session_ticket, latest_ticket.identity);
            kv.set(session_ticket_lifetime, latest_ticket.lifetime);
            kv.set(session_ticket_age_add, latest_ticket.age_add);
            kv.set(session_ticket_timestamp, latest_ticket.timestamp);
        }
    }
    _expired_ticket_identities.clear();
    _expired_legacy_ticket_identity.clear();
}

void tls_extension_client_psk::set_suppressed(bool suppressed) { _suppressed = suppressed; }

bool tls_extension_client_psk::is_suppressed() const { return _suppressed; }

return_t tls_extension_client_psk::do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    _expired_ticket_identities.clear();
    _expired_legacy_ticket_identity.clear();
    __try2 {
        auto session = get_handshake()->get_session();
        const bool lightweight = 0 != session->get_keyvalue().get(session_conf_lightweight_session);
        auto& protection = session->get_tls_protection();
        // Passive capture has no authoritative local PSK store. Keep the wire-shape checks below,
        // but do not resolve local ticket/external identities or authenticate their binders.
        const bool replay_pcap = (0 != session->get_keyvalue().get(session_conf_replay_pcap));

        auto& secrets = protection.get_secrets();
        session->get_keyvalue().set(session_server_psk_selected_identity, 0xffff);
        session->get_keyvalue().set(session_server_psk_cipher_suite, 0);
        session->get_keyvalue().set(session_server_psk_ticket_cipher_suite, 0);
        session->get_keyvalue().set(session_server_psk_is_resumption, 0);
        auto& server_ticket_state = session->get_session_info(from_server).get_keyvalue();
        bool after_hrr = (tls_flow_t::hello_retry_request == protection.get_flow());
        uint64 early_data_offered = ((false == after_hrr) && (nullptr != get_handshake()->get_extensions().get(tls_extension_type_t::early_data))) ? 1 : 0;
        server_ticket_state.set(session_early_data_limit, 0);
        server_ticket_state.set(session_early_data_received, 0);
        if (false == after_hrr) {
            server_ticket_state.set(session_early_data_offered_initial, early_data_offered);
            server_ticket_state.set(session_early_data_discard_limit, 0);
            server_ticket_state.set(session_early_data_discarded, 0);
        }
        server_ticket_state.set(session_early_data_finished, 0);
        server_ticket_state.set(session_early_data_accepted, 0);
        server_ticket_state.set(session_early_data_offered, early_data_offered);

        // OfferedPsks contains two parallel vectors. Parse every entry and
        // retain the binder corresponding to the first identity we recognize.
        // Do not let a malformed later entry escape validation merely because
        // an earlier identity matched.
        struct psk_identity_entry {
            binary_t identity;
            uint32 obfuscated_ticket_age;
        };
        std::vector<psk_identity_entry> identities;
        std::vector<binary_t> binders;

        const size_t limit = endpos_extension();
        if ((nullptr == stream) || (pos > limit) || (limit > size)) {
            ret = errorcode_t::bad_format;
            __leave2;
        }

        uint16 identities_length = 0;
        {
            payload pl;
            pl << new payload_member(uint16(0), true, constexpr_psk_identities_len);
            ret = pl.read(stream, limit, pos);
            if (errorcode_t::success != ret) {
                ret = errorcode_t::bad_format;
                __leave2;
            }
            identities_length = pl.t_value_of<uint16>(constexpr_psk_identities_len);
            if ((identities_length < 7) || (identities_length > limit - pos)) {
                ret = errorcode_t::bad_format;
                __leave2;
            }
        }

        const size_t identities_end = pos + identities_length;
        while (pos < identities_end) {
            psk_identity_entry entry;
            uint16 identity_length = 0;
            {
                payload pl;
                pl << new payload_member(uint16(0), true, constexpr_psk_identity_len) << new payload_member(binary_t(), constexpr_psk_identity)
                   << new payload_member(uint32(0), true, constexpr_obfuscated_ticket_age);
                pl.set_reference_value(constexpr_psk_identity, constexpr_psk_identity_len);
                ret = pl.read(stream, identities_end, pos);
                if (errorcode_t::success != ret) {
                    ret = errorcode_t::bad_format;
                    break;
                }
                identity_length = pl.t_value_of<uint16>(constexpr_psk_identity_len);
                if (0 == identity_length) {
                    ret = errorcode_t::bad_format;
                    break;
                }
                pl.get_binary(constexpr_psk_identity, entry.identity);
                entry.obfuscated_ticket_age = pl.t_value_of<uint32>(constexpr_obfuscated_ticket_age);
            }
            identities.emplace_back(std::move(entry));
        }
        if (errorcode_t::success != ret) {
            __leave2;
        }
        if (pos != identities_end) {
            ret = errorcode_t::bad_format;
            __leave2;
        }

        uint16 binders_length = 0;
        {
            payload pl;
            pl << new payload_member(uint16(0), true, constexpr_psk_binders_len);
            ret = pl.read(stream, limit, pos);
            if (errorcode_t::success != ret) {
                ret = errorcode_t::bad_format;
                __leave2;
            }
            binders_length = pl.t_value_of<uint16>(constexpr_psk_binders_len);
            if ((binders_length < 33) || (binders_length > limit - pos)) {
                ret = errorcode_t::bad_format;
                __leave2;
            }
        }

        const size_t binders_end = pos + binders_length;
        while (pos < binders_end) {
            uint8 binder_length = 0;
            binary_t binder;
            {
                payload pl;
                pl << new payload_member(uint8(0), constexpr_psk_binder_len) << new payload_member(binary_t(), constexpr_psk_binder);
                pl.set_reference_value(constexpr_psk_binder, constexpr_psk_binder_len);
                ret = pl.read(stream, binders_end, pos);
                if (errorcode_t::success != ret) {
                    ret = errorcode_t::bad_format;
                    break;
                }
                binder_length = pl.t_value_of<uint8>(constexpr_psk_binder_len);
                if (binder_length < 32) {
                    ret = errorcode_t::bad_format;
                    break;
                }
                pl.get_binary(constexpr_psk_binder, binder);
            }
            binders.emplace_back(std::move(binder));
        }
        if (errorcode_t::success != ret) {
            __leave2;
        }
        if ((pos != binders_end) || (pos != limit) || (identities.size() != binders.size())) {
            ret = errorcode_t::bad_format;
            __leave2;
        }

        uint16 psk_identities_len = identities_length;
        uint16 psk_binders_len = binders_length;
        size_t selected_index = identities.size();
        uint32 obfuscated_ticket_age = 0;
        uint32 ticket_age = 0;
        uint32 selected_ticket_age_add = 0;
        uint32 selected_ticket_lifetime = 0;
        binary_t psk_identity;
        binary_t psk_binder;
        tls13_resumption_ticket selected_ticket;
        bool selected_ticket_from_store = false;
        bool selected_external_psk = false;
        tls_external_psk selected_external_record;
        bool selected_imported_psk = false;
        tls_imported_psk selected_imported_record;
        hotplace::detail::tls_secret_buffer_guard selected_psk_buffers(lightweight);
        hotplace::detail::tls_secret_buffer_guard selected_imported_psk_buffers(true);
        selected_psk_buffers.watch(selected_ticket.psk);
        selected_psk_buffers.watch(selected_external_record.psk);
        selected_psk_buffers.watch(selected_imported_record.psk);
        selected_imported_psk_buffers.watch(selected_imported_record.psk);
        uint16 selected_external_cipher_suite = 0;
        uint16 selected_imported_cipher_suite = 0;
        const binary_t& legacy_ticket = secrets.get(tls_secret_t::new_session_ticket);
        auto& kv = session->get_session_info(from_server).get_keyvalue();
        uint32 legacy_ticket_lifetime = t_narrow_cast(kv.get(session_ticket_lifetime));
        uint32 legacy_ticket_age_add = t_narrow_cast(kv.get(session_ticket_age_add));
        constexpr uint32 max_ticket_lifetime = 7 * 24 * 60 * 60;
        bool ticket_identity_offered = false;
        std::vector<binary_t> expired_ticket_identities;
        auto cached_tickets = session->get_resumption_tickets();
        hotplace::detail::tls_secret_buffer_guard cached_ticket_buffers(lightweight);
        cached_ticket_buffers.watch_range(cached_tickets, [](tls13_resumption_ticket& ticket) -> binary_t& { return ticket.psk; });
        // Expire the server's cached records independently of the identities
        // present in this ClientHello. After HRR, the client may have removed
        // hash-incompatible identities from ClientHello2, so those tickets
        // would otherwise never be visited by the selection loop below.
        uint64 ticket_check_now_ms =
            static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
        if (false == replay_pcap) {
            for (const auto& candidate : cached_tickets) {
                uint32 bounded_lifetime = (candidate.lifetime > max_ticket_lifetime) ? max_ticket_lifetime : candidate.lifetime;
                uint64 lifetime_ms = static_cast<uint64>(bounded_lifetime) * 1000;
                bool ticket_timestamp_valid = (0 != candidate.timestamp) && (candidate.timestamp <= ticket_check_now_ms);
                uint64 server_ticket_age = ticket_timestamp_valid ? ticket_check_now_ms - candidate.timestamp : 0;
                if ((false == ticket_timestamp_valid) || (0 == bounded_lifetime) || (server_ticket_age > lifetime_ms)) {
                    expired_ticket_identities.emplace_back(candidate.identity);
                }
            }
        }
        // The compatibility singleton has no cache record to visit above.
        // Retire it on the same identity-independent schedule, even when
        // ClientHello omits that identity or offers only an unrelated PSK.
        if ((false == replay_pcap) && cached_tickets.empty() && (false == legacy_ticket.empty())) {
            uint32 bounded_lifetime = (legacy_ticket_lifetime > max_ticket_lifetime) ? max_ticket_lifetime : legacy_ticket_lifetime;
            uint64 lifetime_ms = static_cast<uint64>(bounded_lifetime) * 1000;
            uint64 legacy_timestamp = kv.get(session_ticket_timestamp);
            bool legacy_timestamp_valid = (0 != legacy_timestamp) && (legacy_timestamp <= ticket_check_now_ms);
            uint64 legacy_ticket_age = legacy_timestamp_valid ? ticket_check_now_ms - legacy_timestamp : 0;
            if ((false == legacy_timestamp_valid) || (0 == bounded_lifetime) || (legacy_ticket_age > lifetime_ms)) {
                expired_ticket_identities.emplace_back(legacy_ticket);
            }
        }
        // RFC 9973 Section 4: a ClientHello carrying cert_with_extern_psk
        // MUST use external PSKs only. A server-known resumption identity is
        // therefore a protocol violation, even if the corresponding ticket
        // would otherwise be expired or unusable for this handshake.
        bool cert_with_extern_psk_offered = (nullptr != get_handshake()->get_extensions().get(tls_extension_type_t::cert_with_extern_psk));
        if ((false == replay_pcap) && cert_with_extern_psk_offered) {
            bool resumption_identity_offered = false;
            for (const auto& identity : identities) {
                for (const auto& ticket : cached_tickets) {
                    if (identity.identity == ticket.identity) {
                        resumption_identity_offered = true;
                        break;
                    }
                }
                if (resumption_identity_offered || ((false == legacy_ticket.empty()) && (identity.identity == legacy_ticket))) {
                    resumption_identity_offered = true;
                    break;
                }
            }
            if (resumption_identity_offered) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2;
            }
        }

        // Rejected-record skipping has its own ciphertext budget. Do not
        // substitute max_early_data_size here: that ticket field limits
        // plaintext application data and excludes record overhead/padding.
        server_ticket_state.set(session_early_data_discard_limit, session->get_early_data_discard_limit());
        // ClientHello2 carries pre_shared_key but not early_data. Preserve the
        // connection-wide rejected-record count accumulated while handling
        // ClientHello1's in-flight 0-RTT records.
        if (false == after_hrr) {
            server_ticket_state.set(session_early_data_discarded_records, 0);
        }

        // Search the offered identities in client preference order. Each
        // identity is paired with its own age metadata and independently
        // derived PSK; do not consult the most recently received ticket when
        // a different cached identity was offered.
        if (false == replay_pcap) {
            for (size_t i = 0; i < identities.size() && selected_index == identities.size(); ++i) {
                if ((false == cached_tickets.empty())) {
                    for (const auto& candidate : cached_tickets) {
                        if (identities[i].identity != candidate.identity) {
                            continue;
                        }
                        ticket_identity_offered = true;
                        if (std::find(expired_ticket_identities.begin(), expired_ticket_identities.end(), candidate.identity) != expired_ticket_identities.end()) {
                            continue;
                        }
                        // Validate the ticket's original suite metadata before
                        // selecting it. The binder hash comes from that suite, not
                        // from the server's not-yet-negotiated cipher suite.
                        const tls_cipher_suite_t* candidate_suite = tls_advisor::get_instance()->hintof_cipher_suite(candidate.cipher_suite);
                        const hint_digest_t* candidate_hash =
                            (candidate_suite && (tls1_3 == candidate_suite->spec)) ? crypto_advisor::get_instance()->hintof_digest(candidate_suite->mac) : nullptr;
                        if ((nullptr == candidate_hash) || (candidate.psk.size() != candidate_hash->digest_size) || (candidate.psk.size() != binders[i].size())) {
                            continue;
                        }
                        // RFC 8446 4.1.2: after HRR, the selected cipher suite is
                        // fixed. A PSK whose hash differs from that suite cannot
                        // be selected for ClientHello2, even if its binder is
                        // otherwise valid under the ticket's original suite.
                        if (tls_flow_t::hello_retry_request == protection.get_flow()) {
                            const tls_cipher_suite_t* retry_suite = tls_advisor::get_instance()->hintof_cipher_suite(protection.get_cipher_suite());
                            if ((nullptr == retry_suite) || (tls1_3 != retry_suite->spec) || (retry_suite->mac != candidate_suite->mac)) {
                                continue;
                            }
                        }
                        uint32 candidate_age = identities[i].obfuscated_ticket_age - candidate.age_add;
                        selected_index = i;
                        obfuscated_ticket_age = identities[i].obfuscated_ticket_age;
                        ticket_age = candidate_age;
                        selected_ticket_age_add = candidate.age_add;
                        selected_ticket_lifetime = (candidate.lifetime > max_ticket_lifetime) ? max_ticket_lifetime : candidate.lifetime;
                        selected_ticket = candidate;
                        selected_ticket_from_store = true;
                        psk_identity = identities[i].identity;
                        psk_binder = binders[i];
                        break;
                    }
                } else if ((false == legacy_ticket.empty())) {
                    if (identities[i].identity != legacy_ticket) {
                        continue;
                    }
                    // The identity belongs to the legacy singleton ticket even
                    // when HRR later makes its PSK hash-incompatible. Track that
                    // match so the rejected legacy identity and its metadata are
                    // retired together with the PSK below.
                    ticket_identity_offered = true;
                    // The legacy singleton ticket does not retain its original
                    // cipher-suite identifier. During HRR, its PSK and binder
                    // lengths still provide a safe compatibility check against
                    // the already-selected suite hash; do not select a ticket
                    // whose digest length cannot match that hash.
                    if (tls_flow_t::hello_retry_request == protection.get_flow()) {
                        const tls_cipher_suite_t* retry_suite = tls_advisor::get_instance()->hintof_cipher_suite(protection.get_cipher_suite());
                        const hint_digest_t* retry_hash =
                            (retry_suite && (tls1_3 == retry_suite->spec)) ? crypto_advisor::get_instance()->hintof_digest(retry_suite->mac) : nullptr;
                        const binary_t& legacy_psk = secrets.get(tls_secret_t::resumption_early);
                        if ((nullptr == retry_hash) || (legacy_psk.size() != retry_hash->digest_size) || (binders[i].size() != retry_hash->digest_size)) {
                            continue;
                        }
                    }
                    uint32 bounded_lifetime = (legacy_ticket_lifetime > max_ticket_lifetime) ? max_ticket_lifetime : legacy_ticket_lifetime;
                    uint64 lifetime_ms = static_cast<uint64>(bounded_lifetime) * 1000;
                    uint32 candidate_age = identities[i].obfuscated_ticket_age - legacy_ticket_age_add;
                    uint64 legacy_timestamp = kv.get(session_ticket_timestamp);
                    uint64 now_ms =
                        static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
                    bool legacy_timestamp_valid = (0 != legacy_timestamp) && (legacy_timestamp <= now_ms);
                    uint64 server_ticket_age = legacy_timestamp_valid ? now_ms - legacy_timestamp : 0;
                    if ((false == legacy_timestamp_valid) || (0 == bounded_lifetime) || (server_ticket_age > lifetime_ms)) {
                        continue;
                    }
                    selected_index = i;
                    obfuscated_ticket_age = identities[i].obfuscated_ticket_age;
                    ticket_age = candidate_age;
                    selected_ticket_age_add = legacy_ticket_age_add;
                    selected_ticket_lifetime = bounded_lifetime;
                    psk_identity = identities[i].identity;
                    psk_binder = binders[i];
                    break;
                }
            }
        }

        const bool imported_protocol_supported = (session_type_t::tls == session->get_type()) || (session_type_t::dtls == session->get_type());
        const tls_version_t imported_target_protocol = (session_type_t::dtls == session->get_type()) ? tls_version_t::dtls1_3 : tls_version_t::tls1_3;

        // Resolve ordinary external and imported identities in wire order alongside tickets.
        // Ordinary external identities retain ticket-path precedence during candidate lookup;
        // imported/non-imported collisions are disambiguated by their binder labels.
        if ((false == replay_pcap) && (false == identities.empty())) {
            auto client_hello = static_cast<tls_handshake_client_hello*>(get_handshake());
            auto sni = static_cast<tls_extension_sni*>(get_handshake()->get_extensions().get(tls_extension_type_t::server_name));
            auto alpn = static_cast<tls_extension_alpn*>(get_handshake()->get_extensions().get(tls_extension_type_t::application_layer_protocol_negotiation));
            const binary_t offered_server_name = (sni && (0 == sni->get_nametype())) ? sni->get_hostname() : binary_t();
            const binary_t offered_alpn = alpn ? alpn->get_protocols() : binary_t();

            auto external_alpn_scope_matches = [&](const binary_t& scope) -> bool {
                if (scope.empty()) {
                    return true;
                }
                if ((scope.size() < 2) || (static_cast<size_t>(scope[0]) + 1 != scope.size())) {
                    return false;
                }
                size_t alpn_pos = 0;
                bool valid = true;
                bool matched = false;
                while (alpn_pos < offered_alpn.size()) {
                    uint8 protocol_size = offered_alpn[alpn_pos++];
                    if ((0 == protocol_size) || (protocol_size > offered_alpn.size() - alpn_pos)) {
                        valid = false;
                        break;
                    }
                    if ((scope.size() == static_cast<size_t>(protocol_size) + 1) && std::equal(scope.begin() + 1, scope.end(), offered_alpn.begin() + alpn_pos)) {
                        matched = true;
                    }
                    alpn_pos += protocol_size;
                }
                return valid && matched;
            };

            auto external_cipher_suite = [&](crypto::hash_algorithm_t hash) -> const tls_cipher_suite_t* {
                if (after_hrr) {
                    // HRR has already fixed the cipher suite. ClientHello2
                    // cannot select another suite that merely shares its hash.
                    const tls_cipher_suite_t* retry_suite = tls_advisor::get_instance()->hintof_cipher_suite(protection.get_cipher_suite());
                    if ((nullptr == retry_suite) || (tls1_3 != retry_suite->spec) || (retry_suite->mac != hash)) {
                        return nullptr;
                    }
                    return retry_suite;
                }
                if (nullptr == client_hello) {
                    return nullptr;
                }
                for (uint16 offered_code : client_hello->get_cipher_suites()) {
                    const tls_cipher_suite_t* offered_suite = tls_advisor::get_instance()->hintof_cipher_suite(offered_code);
                    if ((nullptr == offered_suite) || (tls1_3 != offered_suite->spec) || (offered_suite->mac != hash)) {
                        continue;
                    }
                    bool locally_supported = (0 != (tls_flag_support & offered_suite->flags));
                    if ((false == locally_supported) && (0 == session->get_keyvalue().get(session_debug_deprecated_ciphersuite))) {
                        continue;
                    }
                    // Match the server's configured cipher-suite policy as well
                    // as its compiled capabilities. The selected metadata must
                    // identify a suite that protection_context::select_from()
                    // can actually negotiate.
                    if (false == tls_advisor::get_instance()->test_ciphersuite(offered_code)) {
                        continue;
                    }
                    return offered_suite;
                }
                return nullptr;
            };

            // Search every externally provisioned identity in the client's offered order.
            // The client retains matching per-identity hash and PSK metadata to validate
            // whichever identity the server selects in ServerHello.
            for (size_t i = 0; i < identities.size() && i < selected_index; ++i) {
                bool ticket_identity_collision = false;
                for (const auto& ticket : cached_tickets) {
                    if (identities[i].identity == ticket.identity) {
                        ticket_identity_collision = true;
                        break;
                    }
                }
                if ((false == ticket_identity_collision) && cached_tickets.empty() && (identities[i].identity == legacy_ticket)) {
                    ticket_identity_collision = true;
                }
                if (ticket_identity_collision) {
                    continue;
                }

                tls_external_psk candidate;
                hotplace::detail::tls_secret_buffer_guard candidate_psk_buffers(true);
                candidate_psk_buffers.watch(candidate.psk);
                if (false == session->find_external_psk(identities[i].identity, candidate)) {
                    continue;
                }
                if ((candidate.identity != identities[i].identity) || candidate.identity.empty() || (candidate.identity.size() > 0xffff) || (candidate.psk.size() < 16) ||
                    ((false == candidate.server_name.empty()) && (candidate.server_name != offered_server_name)) ||
                    (false == external_alpn_scope_matches(candidate.alpn))) {
                    continue;
                }

                const hint_digest_t* external_hash = crypto_advisor::get_instance()->hintof_digest(candidate.hash);
                const tls_cipher_suite_t* external_suite = external_hash ? external_cipher_suite(candidate.hash) : nullptr;
                if ((nullptr == external_hash) || (0 == external_hash->digest_size) || (nullptr == external_suite)) {
#if defined DEBUG
                    if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
                        const char* reason = (nullptr == external_hash) || (0 == external_hash->digest_size)
                                                 ? "external PSK hash is unsupported"
                                                 : "no offered TLS 1.3 cipher suite matches external PSK hash";
                        uint16 fixed_suite = after_hrr ? protection.get_cipher_suite() : 0;
                        trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
                            dbs.println(
                                "decline PSK reason=%s identity_index=%u psk_hash=%u digest_size=%u "
                                "offered_cipher_suites=%u after_hrr=%u fixed_suite=0x%04x",
                                reason, static_cast<uint32>(i), static_cast<uint32>(candidate.hash),
                                (nullptr != external_hash) ? static_cast<uint32>(external_hash->digest_size) : 0,
                                static_cast<uint32>(client_hello ? client_hello->get_cipher_suites().size() : 0), static_cast<uint32>(after_hrr),
                                static_cast<uint32>(fixed_suite));
                        });
                    }
#endif
                    continue;
                }

                selected_index = i;
                selected_ticket_from_store = false;
                obfuscated_ticket_age = 0;
                ticket_age = 0;
                selected_ticket_age_add = 0;
                selected_ticket_lifetime = 0;
                psk_identity = identities[i].identity;
                psk_binder = binders[i];
                selected_external_psk = true;
                selected_external_record = std::move(candidate);
                selected_external_cipher_suite = external_suite->code;
                break;
            }

            // Imported identities are a separate credential class with the RFC 9258
            // target protocol and target KDF hash bound to the serialized identity.

            for (size_t i = 0; i < identities.size() && i < selected_index; ++i) {
                tls_imported_psk candidate;
                hotplace::detail::tls_secret_buffer_guard candidate_psk_buffers(true);
                candidate_psk_buffers.watch(candidate.psk);
                if (false == session->find_imported_psk(identities[i].identity, candidate)) {
                    continue;
                }
                if ((false == imported_protocol_supported) || (candidate.identity != identities[i].identity) || (candidate.target_protocol != imported_target_protocol) ||
                    candidate.identity.empty() || (candidate.identity.size() > 0xffff) || candidate.psk.empty() ||
                    ((false == candidate.server_name.empty()) && (candidate.server_name != offered_server_name)) ||
                    (false == external_alpn_scope_matches(candidate.alpn))) {
                    continue;
                }

                const hint_digest_t* imported_hash = crypto_advisor::get_instance()->hintof_digest(candidate.target_hash);
                const tls_cipher_suite_t* imported_suite = imported_hash ? external_cipher_suite(candidate.target_hash) : nullptr;
                if ((nullptr == imported_hash) || (0 == imported_hash->digest_size) || (candidate.psk.size() != imported_hash->digest_size) ||
                    (nullptr == imported_suite)) {
                    continue;
                }

                selected_index = i;
                selected_ticket_from_store = false;
                selected_external_psk = false;
                selected_imported_psk = true;
                obfuscated_ticket_age = 0;
                ticket_age = 0;
                selected_ticket_age_add = 0;
                selected_ticket_lifetime = 0;
                psk_identity = identities[i].identity;
                psk_binder = binders[i];
                selected_imported_record = std::move(candidate);
                selected_imported_cipher_suite = imported_suite->code;
                break;
            }
        }

        // Keep expired ticket metadata available until ClientHello postprocessing
        // validates ClientHello2's PSK identity ordering against ClientHello1.
        // The records are retired from the cache after that validation.
        _expired_ticket_identities = std::move(expired_ticket_identities);
        _expired_legacy_ticket_identity = secrets.get(tls_secret_t::new_session_ticket);

        bool psk_identity_matched = (selected_index < identities.size());
        bool binder_verified = false;
        if ((false == psk_identity_matched)) {
            // ClientHello2 must retain the HRR transcript even when the
            // server cannot resume the offered PSK.
            if (tls_flow_t::hello_retry_request != protection.get_flow()) {
                protection.set_flow(tls_flow_t::one_rtt);
                session->get_keyvalue().set(session_tls_version, 0);
            }
            secrets.erase_secure(tls_secret_t::resumption_early);
            auto remaining_tickets = session->get_resumption_tickets();
            hotplace::detail::tls_secret_buffer_guard remaining_ticket_buffers(lightweight);
            remaining_ticket_buffers.watch_range(remaining_tickets, [](tls13_resumption_ticket& ticket) -> binary_t& { return ticket.psk; });
            if (ticket_identity_offered && remaining_tickets.empty()) {
                secrets.assign(tls_secret_t::new_session_ticket, binary_t());
                secrets.erase_secure(tls_secret_t::resumption_early);
                kv.set(session_ticket_lifetime, 0);
                kv.set(session_ticket_age_add, 0);
                kv.set(session_ticket_timestamp, 0);
            }
#if defined DEBUG
            if (istraceable(trace_category_t::trace_category_net)) {
                trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_extension, [&](basic_stream& dbs) -> void {
                    dbs.println("   > ticket age %u ms", ticket_age);
                    dbs.println("   > ticket age add 0x%08x", selected_ticket_age_add);
                    dbs.println("   > ticket lifetime %u sec (effective %u sec)", selected_ticket_lifetime, selected_ticket_lifetime);
                    dbs.println("   > PSK usable false");
                    dbs.println("   > selected PSK identity %u", static_cast<uint32>(selected_index));
                });
            }
#endif
        } else {
#if defined DEBUG
            if (istraceable(trace_category_t::trace_category_net)) {
                trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_extension, [&](basic_stream& dbs) -> void {
                    dbs.println("   > ticket age %u ms", ticket_age);
                    dbs.println("   > ticket age add 0x%08x", selected_ticket_age_add);
                    dbs.println("   > ticket lifetime %u sec (effective %u sec)", selected_ticket_lifetime, selected_ticket_lifetime);
                    dbs.println("   > PSK usable true");
                    dbs.println("   > selected PSK identity %u", static_cast<uint32>(selected_index));
                });
            }
#endif
        }

        if (psk_identity_matched) {
            uint16 selected_psk_cipher_suite =
                selected_imported_psk ? selected_imported_cipher_suite
                                      : (selected_external_psk ? selected_external_cipher_suite
                                                               : (selected_ticket_from_store ? selected_ticket.cipher_suite : protection.get_cipher_suite()));
            if (0 == selected_psk_cipher_suite) {
                ret = errorcode_t::not_supported;
                __leave2;
            }
            session->get_keyvalue().set(session_server_psk_cipher_suite, selected_psk_cipher_suite);
            // Resolve the PSK's associated hash independently of the negotiated cipher suite.
            const tls_cipher_suite_t* selected_psk_suite = tls_advisor::get_instance()->hintof_cipher_suite(selected_psk_cipher_suite);
            if ((nullptr == selected_psk_suite) || (tls1_3 != selected_psk_suite->spec)) {
                ret = errorcode_t::not_supported;
                __leave2;
            }
            hash_algorithm_t selected_psk_hash = selected_psk_suite->mac;

            if (selected_ticket_from_store || selected_external_psk || selected_imported_psk) {
                binary_t selected_early_secret;
                hotplace::detail::tls_secret_buffer_guard selected_early_secret_buffers(lightweight);
                selected_early_secret_buffers.watch(selected_early_secret);
                const binary_t& selected_psk =
                    selected_imported_psk ? selected_imported_record.psk : (selected_external_psk ? selected_external_record.psk : selected_ticket.psk);
                ret = protection.calc_resumption_early_secret(selected_psk, selected_psk_hash, selected_early_secret);
                if (errorcode_t::success != ret) {
                    __leave2;
                }
                secrets.assign(tls_secret_t::resumption_early, std::move(selected_early_secret));
            }
            size_t content_header_size = protection.is_kindof_tls() ? RTL_FIELD_SIZE(tls_content_t, tls) : RTL_FIELD_SIZE(tls_content_t, dtls);
            auto advisor = crypto_advisor::get_instance();
            // The transcript hash ends immediately before the binders vector
            // length, independent of which identity's binder is selected.
            size_t binders_length_offset = limit - binders_length - sizeof(uint16);
            // Keep the legacy payload-relative offset convention: the absolute stream position is four bytes beyond the extension-body-relative position.
            size_t binder_hash_offset = binders_length_offset - 4;
            binary_t context_resumption_binder_hash;
            const hint_digest_t* hint_mac = advisor->hintof_digest(selected_psk_hash);
            if ((nullptr == hint_mac) || (psk_binder.size() != hint_mac->digest_size)) {
                // Defer rejection until the imported-identity collision fallback
                // has had a chance to validate the same wire identity with its
                // own target hash and binder length.
                ret = errorcode_t::bad_format;
            } else {
                ret = protection.calc_context_hash(session, selected_psk_hash, stream + content_header_size, binder_hash_offset - 1, context_resumption_binder_hash);
                if (errorcode_t::success == ret) {
                    ret = protection.calc_psk(session, selected_psk_hash, context_resumption_binder_hash, psk_binder, selected_external_psk, selected_imported_psk);
                }
            }
            if ((errorcode_t::success != ret) && (false == selected_imported_psk)) {
                // RFC 9258 explicitly permits an ImportedIdentity to collide with
                // an application-chosen non-imported identity. If the first local
                // credential class fails its binder, try the imported credential
                // with the same wire identity before rejecting the handshake.
                // The first candidate may have reached Early Secret derivation
                // before failing on a binder-length or transcript check. Retire
                // all of its provisional secret slots before the imported retry;
                // assigning the replacement through t_binaries is not a secure wipe.
                secrets.erase_secure_if([](tls_secret_t secret) -> bool {
                    switch (secret) {
                        case tls_secret_t::resumption_early:
                        case tls_secret_t::resumption_binder_hash:
                        case tls_secret_t::resumption_binder_key:
                        case tls_secret_t::resumption_finished_key:
                        case tls_secret_t::resumption_finished:
                            return true;
                        default:
                            return false;
                    }
                });
                tls_imported_psk imported_candidate;
                hotplace::detail::tls_secret_buffer_guard imported_candidate_buffers(true);
                imported_candidate_buffers.watch(imported_candidate.psk);
                if (session->find_imported_psk(psk_identity, imported_candidate)) {
                    const tls_version_t imported_target_protocol = (session_type_t::dtls == session->get_type()) ? tls_version_t::dtls1_3 : tls_version_t::tls1_3;
                    const hint_digest_t* imported_hash = crypto_advisor::get_instance()->hintof_digest(imported_candidate.target_hash);
                    auto client_hello = static_cast<tls_handshake_client_hello*>(get_handshake());
                    auto sni = static_cast<tls_extension_sni*>(get_handshake()->get_extensions().get(tls_extension_type_t::server_name));
                    const binary_t imported_offered_server_name = (sni && (0 == sni->get_nametype())) ? sni->get_hostname() : binary_t();
                    const bool imported_server_name_matches = imported_candidate.server_name.empty() || (imported_candidate.server_name == imported_offered_server_name);
                    const tls_cipher_suite_t* imported_suite = nullptr;
                    if (imported_protocol_supported && (imported_candidate.identity == psk_identity) &&
                        (imported_candidate.target_protocol == imported_target_protocol) && (nullptr != imported_hash) &&
                        (imported_candidate.psk.size() == imported_hash->digest_size) && (nullptr != client_hello) && imported_server_name_matches) {
                        if (after_hrr) {
                            const tls_cipher_suite_t* retry_suite = tls_advisor::get_instance()->hintof_cipher_suite(protection.get_cipher_suite());
                            if (retry_suite && (tls1_3 == retry_suite->spec) && (retry_suite->mac == imported_candidate.target_hash)) {
                                imported_suite = retry_suite;
                            }
                        } else {
                            for (uint16 offered_code : client_hello->get_cipher_suites()) {
                                const tls_cipher_suite_t* offered_suite = tls_advisor::get_instance()->hintof_cipher_suite(offered_code);
                                if ((nullptr == offered_suite) || (tls1_3 != offered_suite->spec) || (offered_suite->mac != imported_candidate.target_hash) ||
                                    ((0 == (tls_flag_support & offered_suite->flags)) && (0 == session->get_keyvalue().get(session_debug_deprecated_ciphersuite))) ||
                                    (false == tls_advisor::get_instance()->test_ciphersuite(offered_code))) {
                                    continue;
                                }
                                imported_suite = offered_suite;
                                break;
                            }
                        }
                    }

                    bool imported_alpn_matches = imported_candidate.alpn.empty();
                    if (false == imported_candidate.alpn.empty()) {
                        auto alpn = static_cast<tls_extension_alpn*>(get_handshake()->get_extensions().get(tls_extension_type_t::application_layer_protocol_negotiation));
                        const binary_t offered_alpn = alpn ? alpn->get_protocols() : binary_t();
                        size_t alpn_pos = 0;
                        bool valid_alpn = true;
                        while (alpn_pos < offered_alpn.size()) {
                            uint8 protocol_size = offered_alpn[alpn_pos++];
                            if ((0 == protocol_size) || (protocol_size > offered_alpn.size() - alpn_pos)) {
                                valid_alpn = false;
                                break;
                            }
                            if ((imported_candidate.alpn.size() == static_cast<size_t>(protocol_size) + 1) &&
                                std::equal(imported_candidate.alpn.begin() + 1, imported_candidate.alpn.end(), offered_alpn.begin() + alpn_pos)) {
                                imported_alpn_matches = true;
                                break;
                            }
                            alpn_pos += protocol_size;
                        }
                        imported_alpn_matches = imported_alpn_matches && valid_alpn;
                    }

                    if ((nullptr != imported_suite) && imported_alpn_matches) {
                        binary_t imported_early_secret;
                        hotplace::detail::tls_secret_buffer_guard imported_early_secret_buffers(true);
                        imported_early_secret_buffers.watch(imported_early_secret);
                        ret = protection.calc_resumption_early_secret(imported_candidate.psk, imported_candidate.target_hash, imported_early_secret);
                        if (errorcode_t::success == ret) {
                            secrets.assign(tls_secret_t::resumption_early, std::move(imported_early_secret));
                            binary_t imported_binder_hash;
                            ret = protection.calc_context_hash(session, imported_candidate.target_hash, stream + content_header_size, binder_hash_offset - 1,
                                                               imported_binder_hash);
                            if (errorcode_t::success == ret) {
                                ret = protection.calc_psk(session, imported_candidate.target_hash, imported_binder_hash, psk_binder, false, true);
                            }
                            if (errorcode_t::success == ret) {
                                selected_imported_psk = true;
                                selected_external_psk = false;
                                selected_ticket_from_store = false;
                                obfuscated_ticket_age = 0;
                                ticket_age = 0;
                                selected_ticket_age_add = 0;
                                selected_ticket_lifetime = 0;
                                selected_imported_record = std::move(imported_candidate);
                                selected_imported_cipher_suite = imported_suite->code;
                                selected_psk_cipher_suite = imported_suite->code;
                                selected_psk_suite = imported_suite;
                                selected_psk_hash = imported_candidate.target_hash;
                                session->get_keyvalue().set(session_server_psk_cipher_suite, imported_suite->code);
                            }
                        }
                    }
                }
            }
            if (errorcode_t::success != ret) {
                tls_alertdesc_t alert = ((selected_external_psk || selected_imported_psk) && cert_with_extern_psk_offered) ? tls_alertdesc_t::illegal_parameter
                                                                                                                           : tls_alertdesc_t::decrypt_error;
                // A failed binder must not leave provisional PSK key material or
                // selected-suite metadata available after the handshake reset.
                secrets.erase_secure_if([](tls_secret_t secret) -> bool {
                    switch (secret) {
                        case tls_secret_t::resumption_early:
                        case tls_secret_t::resumption_binder_hash:
                        case tls_secret_t::resumption_binder_key:
                        case tls_secret_t::resumption_finished_key:
                        case tls_secret_t::resumption_finished:
                            return true;
                        default:
                            return false;
                    }
                });
                session->get_keyvalue().set(session_server_psk_selected_identity, 0xffff);
                session->get_keyvalue().set(session_server_psk_cipher_suite, 0);
                session->get_keyvalue().set(session_server_psk_key_exchange_mode, 0xffff);
                session->get_keyvalue().set(session_server_psk_is_resumption, 0);
                session->push_alert(dir, tls_alertlevel_t::fatal, alert);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                __leave2;
            }
            binder_verified = true;
            // The selected PSK hash is known before cipher-suite negotiation.
            // Seed the ClientHello transcript with that hash so PSK handshakes
            // do not depend on a provisional connection cipher suite.
            auto transcript = protection.get_transcript_hash(selected_psk_hash);
            if (nullptr == transcript) {
                ret = errorcode_t::internal_error;
                __leave2_trace(ret);
            }
            transcript->release();
            // Keep authentication provenance separate from selected_identity,
            // which is only an index into the ClientHello identity vector.
            // External PSKs are not marked as ticket-backed resumption.
            session->get_keyvalue().set(session_server_psk_is_resumption, (selected_external_psk || selected_imported_psk) ? 0 : 1);
            session->get_keyvalue().set(session_server_psk_selected_identity, t_narrow_cast(selected_index));
            // RFC 8446 4.2.10: early data can only use the first offered PSK identity.
            // Tickets without an advertised allowance remain valid for 1-RTT resumption.
            constexpr uint64 early_data_age_tolerance_ms = 10000;
            uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
            uint64 selected_ticket_timestamp = selected_ticket_from_store ? selected_ticket.timestamp : kv.get(session_ticket_timestamp);
            bool ticket_timestamp_valid = (0 != selected_ticket_timestamp) && (selected_ticket_timestamp <= now_ms);
            uint64 server_ticket_age = ticket_timestamp_valid ? now_ms - selected_ticket_timestamp : 0;
            uint64 reported_age_delta = ticket_timestamp_valid ? ((server_ticket_age > ticket_age) ? (server_ticket_age - ticket_age) : (ticket_age - server_ticket_age))
                                                               : early_data_age_tolerance_ms + 1;
            bool early_data_age_valid = ticket_timestamp_valid && (reported_age_delta <= early_data_age_tolerance_ms);
            // ALPN is negotiated while parsing the ClientHello and queued for
            // EncryptedExtensions. Temporarily inspect that selected value,
            // then put the extension back in the scheduled list for serialization.
            binary_t negotiated_alpn;
            tls_extensions scheduled_extensions;
            session->select_into_scheduled_extension(&scheduled_extensions, tls_extension_type_t::application_layer_protocol_negotiation);
            auto scheduled_alpn = static_cast<tls_extension_alpn*>(scheduled_extensions.get(tls_extension_type_t::application_layer_protocol_negotiation));
            if (scheduled_alpn) {
                negotiated_alpn = scheduled_alpn->get_protocols();
                session->schedule_extension(scheduled_alpn);
            }
            // At ClientHello parsing time the server cipher suite may not
            // have been selected yet. Recognize the ticket's allowance here;
            // EncryptedExtensions performs the final suite/ALPN acceptance
            // check after ServerHello negotiation.
            bool early_data_ticket_metadata_match =
                selected_ticket_from_store && (selected_ticket.version == static_cast<uint16>(tls1_3)) && (selected_ticket.alpn == negotiated_alpn);
            bool early_data_acceptable = (tls_flow_t::hello_retry_request != protection.get_flow()) && (0 == selected_index) && selected_ticket_from_store &&
                                         (0 != server_ticket_state.get(session_early_data_offered)) && early_data_age_valid && early_data_ticket_metadata_match &&
                                         (0 != selected_ticket.max_early_data_size);
            // Keep the dedicated early-data ticket only when 0-RTT is actually
            // eligible. HRR still permits PSK resumption, but ClientHello2 cannot
            // carry early_data and must not retain the selected ticket for 0-RTT.
            if (early_data_acceptable) {
                session->set_early_data_ticket(selected_ticket);
            } else {
                session->clear_early_data_ticket();
            }
            server_ticket_state.set(session_early_data_limit, early_data_acceptable ? selected_ticket.max_early_data_size : 0);
            // ClientHello2 remains in the HRR transcript flow after its binder
            // has been verified; the final ServerHello selects the PSK.
            if (tls_flow_t::hello_retry_request != protection.get_flow()) {
                protection.set_flow(tls_flow_t::zero_rtt);
            }
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_extension, [&](basic_stream& dbs) -> void {
                dbs.println("   > %s 0x%04x(%i)", constexpr_psk_identities_len, psk_identities_len, psk_identities_len);
                dbs.println("   > %s 0x%04x(%i)", constexpr_psk_binders_len, psk_binders_len, psk_binders_len);
                dbs.println("   > PSK identities %u, binders %u", static_cast<uint32>(identities.size()), static_cast<uint32>(binders.size()));
                dbs.println("   > %s %s", constexpr_psk_binder, base16_encode(psk_binder).c_str());
                if (replay_pcap) {
                    dbs.println("   > PSK credential and binder validation skipped (PCAP replay)");
                } else {
                    dbs.println("   > PSK identity accepted %s", psk_identity_matched ? "true" : "false");
                    dbs.println("   > PSK binder verified %s", binder_verified ? "true" : "false");
                }
                dbs.println("   > TLS flow %i", static_cast<int>(protection.get_flow()));
            });
        }
#endif

        _psk_identities_len = psk_identities_len;
        _identity_count = t_narrow_cast(identities.size());
        _identities.clear();
        for (const auto& identity : identities) {
            _identities.emplace_back(identity.identity);
        }
        _psk_identity = std::move(psk_identity);
        _obfuscated_ticket_age = obfuscated_ticket_age;
        _psk_binders_len = psk_binders_len;
        _psk_binder = std::move(psk_binder);
    }
    __finally2 {
        // A failed PSK parse must not leave a ticket- or external-PSK-derived secret or
        // provisional selection available to a later handshake step.
        if ((errorcode_t::success != ret) && (errorcode_t::no_more != ret)) {
            auto session = get_handshake()->get_session();
            session->reset_session_status();
            auto& protection = session->get_tls_protection();
            auto& secrets = protection.get_secrets();
            auto& session_kv = session->get_keyvalue();
            session_kv.set(session_server_psk_selected_identity, 0xffff);
            session_kv.set(session_server_psk_key_exchange_mode, 0xffff);
            session_kv.set(session_server_psk_ticket_cipher_suite, 0);
            session_kv.set(session_server_psk_is_resumption, 0);
            secrets.erase_secure(tls_secret_t::resumption_early);
            secrets.erase_secure(tls_secret_t::resumption_binder_hash);
            secrets.erase_secure(tls_secret_t::resumption_binder_key);
            secrets.erase_secure(tls_secret_t::resumption_finished_key);
            secrets.erase_secure(tls_secret_t::resumption_finished);
            session->clear_early_data_ticket();
            auto& early_data_state = session->get_session_info(from_server).get_keyvalue();
            early_data_state.set(session_early_data_offered, 0);
            early_data_state.set(session_early_data_offered_initial, 0);
            early_data_state.set(session_early_data_limit, 0);
            early_data_state.set(session_early_data_accepted, 0);
            if ((tls_flow_t::zero_rtt == protection.get_flow()) || (tls_flow_t::hello_retry_request == protection.get_flow())) {
                protection.set_flow(tls_flow_t::one_rtt);
            }
            // ClientHello postprocessing will not run after an extension
            // parser failure, so retire any expired records discovered here.
            retire_expired_tickets();
        }
    }
    if (errorcode_t::bad_format == ret) {
        // RFC 8446: malformed handshake extension vectors are decoding
        // failures, not merely local parser errors. Terminate the handshake
        // with the corresponding fatal alert.
        auto session = get_handshake()->get_session();
        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
        session->reset_session_status();
    }
    return ret;
}

return_t tls_extension_client_psk::do_write_body(tls_direction_t dir, binary_t& bin) {
    // This extension object can be serialized more than once. Retire the
    // previous binder PSK copies before replacing their vector, including
    // when the next serialization exits early.
    for (auto& psk : _binder_psks) {
        hotplace::detail::secure_clear_tls_buffer(psk);
    }
    _binder_psks.clear();
    _binder_cipher_suites.clear();
    _binder_legacy_singleton_flags.clear();
    _binder_external_psk_flags.clear();
    _binder_imported_psk_flags.clear();
    _binder_list_offset = 0;
    _identity_count = 0;
    _identities.clear();
    _psk_identities_len = 0;
    _psk_identity.clear();
    _obfuscated_ticket_age = 0;
    _psk_binders_len = 0;
    _psk_binder.clear();

    return_t ret = errorcode_t::success;
    __try2 {
        if (from_client != dir) {
            ret = errorcode_t::bad_request;
            __leave2_trace(ret);
        }

        auto session = get_handshake()->get_session();
        const bool lightweight = 0 != session->get_keyvalue().get(session_conf_lightweight_session);
        auto& protection = session->get_tls_protection();
        auto& secrets = protection.get_secrets();
        const bool after_hrr = (tls_flow_t::hello_retry_request == protection.get_flow());
        std::vector<tls13_offered_psk> original_offered_psks = after_hrr ? session->get_offered_psks() : std::vector<tls13_offered_psk>();
        session->set_offered_external_psks(std::vector<tls_external_psk>());

        auto tlsadvisor = tls_advisor::get_instance();
        auto advisor = crypto_advisor::get_instance();

        constexpr uint32 max_ticket_lifetime = 7 * 24 * 60 * 60;
        uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
        binary_t identities;
        binary_t binders;
        std::vector<binary_t> binder_psks;
        std::vector<uint16> binder_cipher_suites;
        std::vector<uint8> binder_legacy_singleton_flags;
        std::vector<uint8> binder_external_psk_flags;
        std::vector<uint8> binder_imported_psk_flags;
        std::vector<binary_t> offered_identities;
        std::vector<tls13_resumption_ticket> offered_tickets;
        std::vector<tls_external_psk> offered_external_psks;
        std::vector<tls13_offered_psk> offered_psks;
        std::vector<tls13_resumption_ticket> tickets = session->get_resumption_tickets();
        hotplace::detail::tls_secret_buffer_guard psk_container_buffers(lightweight);
        psk_container_buffers.watch_range(original_offered_psks, [](tls13_offered_psk& offered) -> binary_t& { return offered.ticket.psk; });
        psk_container_buffers.watch_range(original_offered_psks, [](tls13_offered_psk& offered) -> binary_t& { return offered.external_psk.psk; });
        psk_container_buffers.watch_range(original_offered_psks, [](tls13_offered_psk& offered) -> binary_t& { return offered.imported_psk.psk; });
        hotplace::detail::tls_secret_buffer_guard binder_psk_buffers(true);
        binder_psk_buffers.watch_range(binder_psks, [](binary_t& psk) -> binary_t& { return psk; });
        psk_container_buffers.watch_range(offered_tickets, [](tls13_resumption_ticket& ticket) -> binary_t& { return ticket.psk; });
        psk_container_buffers.watch_range(offered_external_psks, [](tls_external_psk& psk) -> binary_t& { return psk.psk; });
        psk_container_buffers.watch_range(offered_psks, [](tls13_offered_psk& offered) -> binary_t& { return offered.ticket.psk; });
        psk_container_buffers.watch_range(offered_psks, [](tls13_offered_psk& offered) -> binary_t& { return offered.external_psk.psk; });
        psk_container_buffers.watch_range(offered_psks, [](tls13_offered_psk& offered) -> binary_t& { return offered.imported_psk.psk; });
        hotplace::detail::tls_secret_buffer_guard imported_offer_buffers(true);
        imported_offer_buffers.watch_range(original_offered_psks, [](tls13_offered_psk& offered) -> binary_t& { return offered.imported_psk.psk; });
        imported_offer_buffers.watch_range(offered_psks, [](tls13_offered_psk& offered) -> binary_t& { return offered.imported_psk.psk; });
        psk_container_buffers.watch_range(tickets, [](tls13_resumption_ticket& ticket) -> binary_t& { return ticket.psk; });
        const bool cert_with_extern_psk_offered = (nullptr != get_handshake()->get_extensions().get(tls_extension_type_t::cert_with_extern_psk));
        const bool offer_resumption_tickets = (false == cert_with_extern_psk_offered) && (false == tickets.empty());
        const binary_t current_server_name = session->get_client_server_name();
        auto external_psk_scope_matches = [&](const tls_external_psk& external_psk) -> bool {
            if ((false == external_psk.server_name.empty()) && (external_psk.server_name != current_server_name)) {
                return false;
            }
            if (external_psk.alpn.empty()) {
                return true;
            }
            if ((external_psk.alpn.size() < 2) || (static_cast<size_t>(external_psk.alpn[0]) + 1 != external_psk.alpn.size())) {
                return false;
            }
            auto alpn = static_cast<tls_extension_alpn*>(get_handshake()->get_extensions().get(tls_extension_type_t::application_layer_protocol_negotiation));
            const binary_t offered_alpn = alpn ? alpn->get_protocols() : binary_t();
            size_t alpn_pos = 0;
            while (alpn_pos < offered_alpn.size()) {
                uint8 protocol_size = offered_alpn[alpn_pos++];
                if ((0 == protocol_size) || (protocol_size > offered_alpn.size() - alpn_pos)) {
                    break;
                }
                if ((external_psk.alpn.size() == static_cast<size_t>(protocol_size) + 1) &&
                    std::equal(external_psk.alpn.begin() + 1, external_psk.alpn.end(), offered_alpn.begin() + alpn_pos)) {
                    return true;
                }
                alpn_pos += protocol_size;
            }
            return false;
        };
        auto external_psk_cipher_suite = [&](const tls_external_psk& external_psk) -> const tls_cipher_suite_t* {
            auto client_hello = static_cast<tls_handshake_client_hello*>(get_handshake());
            if (nullptr == client_hello) {
                return nullptr;
            }
            if (tls_flow_t::hello_retry_request == protection.get_flow()) {
                const tls_cipher_suite_t* retry_suite = tlsadvisor->hintof_cipher_suite(protection.get_cipher_suite());
                if ((nullptr == retry_suite) || (tls1_3 != retry_suite->spec) || (retry_suite->mac != external_psk.hash)) {
                    return nullptr;
                }
                const auto& offered_suites = client_hello->get_cipher_suites();
                return (offered_suites.end() != std::find(offered_suites.begin(), offered_suites.end(), retry_suite->code)) ? retry_suite : nullptr;
            }
            for (uint16 offered_code : client_hello->get_cipher_suites()) {
                const tls_cipher_suite_t* offered_suite = tlsadvisor->hintof_cipher_suite(offered_code);
                if (offered_suite && (tls1_3 == offered_suite->spec) && (offered_suite->mac == external_psk.hash)) {
                    return offered_suite;
                }
            }
            return nullptr;
        };

        const bool imported_protocol_supported = (session_type_t::tls == session->get_type()) || (session_type_t::dtls == session->get_type());
        const tls_version_t imported_target_protocol = (session_type_t::dtls == session->get_type()) ? tls_version_t::dtls1_3 : tls_version_t::tls1_3;
        auto imported_psk_cipher_suite = [&](const tls_imported_psk& imported_psk) -> const tls_cipher_suite_t* {
            tls_external_psk suite_hint;
            suite_hint.hash = imported_psk.target_hash;
            return external_psk_cipher_suite(suite_hint);
        };
        auto imported_psk_scope_matches = [&](const tls_imported_psk& imported_psk) -> bool {
            tls_external_psk scope_hint;
            scope_hint.server_name = imported_psk.server_name;
            scope_hint.alpn = imported_psk.alpn;
            return external_psk_scope_matches(scope_hint);
        };
        auto append_imported_psks = [&]() -> void {
            auto imported_psks = session->get_imported_psks();
            hotplace::detail::tls_secret_buffer_guard imported_psk_buffers(true);
            imported_psk_buffers.watch_range(imported_psks, [](tls_imported_psk& psk) -> binary_t& { return psk.psk; });
            for (const auto& imported_psk : imported_psks) {
                const hint_digest_t* imported_hash = advisor->hintof_digest(imported_psk.target_hash);
                const tls_cipher_suite_t* imported_suite = imported_psk_cipher_suite(imported_psk);
                if ((false == imported_protocol_supported) || (nullptr == imported_hash) || (0 == imported_hash->digest_size) || (imported_hash->digest_size > 255) ||
                    (imported_psk.target_protocol != imported_target_protocol) || (nullptr == imported_suite) || imported_psk.identity.empty() ||
                    (imported_psk.identity.size() > 0xffff) || (imported_psk.psk.size() != imported_hash->digest_size) ||
                    (false == imported_psk_scope_matches(imported_psk)) ||
                    (offered_identities.end() != std::find(offered_identities.begin(), offered_identities.end(), imported_psk.identity))) {
                    continue;
                }

                const size_t identity_entry_size = sizeof(uint16) + imported_psk.identity.size() + sizeof(uint32);
                const size_t binder_entry_size = sizeof(uint8) + imported_hash->digest_size;
                const size_t projected_identity_size = identities.size() + identity_entry_size;
                const size_t projected_binder_size = binders.size() + binder_entry_size;
                const size_t projected_extension_body_size = sizeof(uint16) + projected_identity_size + sizeof(uint16) + projected_binder_size;
                if ((projected_identity_size > 0xffff) || (projected_binder_size > 0xffff) || (projected_extension_body_size > 0xffff)) {
                    continue;
                }

                payload identity;
                identity << new payload_member(uint16(imported_psk.identity.size()), true, constexpr_psk_identity_len)
                         << new payload_member(imported_psk.identity, constexpr_psk_identity) << new payload_member(uint32(0), true, constexpr_obfuscated_ticket_age);
                identity.set_reference_value(constexpr_psk_identity, constexpr_psk_identity_len);
                identity.write(identities);
                offered_identities.emplace_back(imported_psk.identity);

                tls13_offered_psk offered_psk;
                hotplace::detail::tls_secret_buffer_guard offered_psk_buffers(true);
                offered_psk_buffers.watch(offered_psk.imported_psk.psk);
                offered_psk.imported = true;
                offered_psk.imported_psk = imported_psk;
                offered_psks.emplace_back(std::move(offered_psk));

                binders.push_back(t_narrow_cast(imported_hash->digest_size));
                binders.insert(binders.end(), imported_hash->digest_size, 0);
                binder_psks.emplace_back(imported_psk.psk);
                binder_cipher_suites.emplace_back(imported_suite->code);
                binder_legacy_singleton_flags.push_back(0);
                binder_external_psk_flags.push_back(0);
                binder_imported_psk_flags.push_back(1);
            }
        };

        const tls_cipher_suite_t* hint_tls_alg = nullptr;
        if (after_hrr && (false == original_offered_psks.empty())) {
            const tls_cipher_suite_t* retry_suite = tlsadvisor->hintof_cipher_suite(protection.get_cipher_suite());
            auto client_hello = static_cast<tls_handshake_client_hello*>(get_handshake());
            if ((nullptr == retry_suite) || (tls1_3 != retry_suite->spec) || (nullptr == client_hello) ||
                (client_hello->get_cipher_suites().end() ==
                 std::find(client_hello->get_cipher_suites().begin(), client_hello->get_cipher_suites().end(), retry_suite->code))) {
                ret = errorcode_t::not_supported;
                __leave2_trace(ret);
            }

            // Rebuild ClientHello2 strictly from ClientHello1's emitted PSK
            // snapshot. Do not consult mutable stores for identities or key
            // bytes: application provisioning may have changed during HRR.
            for (const auto& original_psk : original_offered_psks) {
                if (original_psk.external) {
                    const tls_external_psk& external_psk = original_psk.external_psk;
                    const hint_digest_t* external_hash = advisor->hintof_digest(external_psk.hash);
                    if ((nullptr == external_hash) || (0 == external_hash->digest_size) || (external_hash->digest_size > 255) ||
                        (external_psk.hash != retry_suite->mac) || external_psk.identity.empty() || (external_psk.identity.size() > 0xffff) ||
                        (external_psk.psk.size() < 16) || (false == external_psk_scope_matches(external_psk)) ||
                        (external_psk_cipher_suite(external_psk) != retry_suite) ||
                        (offered_identities.end() != std::find(offered_identities.begin(), offered_identities.end(), external_psk.identity))) {
                        continue;
                    }

                    const size_t identity_entry_size = sizeof(uint16) + external_psk.identity.size() + sizeof(uint32);
                    const size_t binder_entry_size = sizeof(uint8) + external_hash->digest_size;
                    const size_t projected_identity_size = identities.size() + identity_entry_size;
                    const size_t projected_binder_size = binders.size() + binder_entry_size;
                    const size_t projected_extension_body_size = sizeof(uint16) + projected_identity_size + sizeof(uint16) + projected_binder_size;
                    if ((projected_identity_size > 0xffff) || (projected_binder_size > 0xffff) || (projected_extension_body_size > 0xffff)) {
                        continue;
                    }

                    payload identity;
                    identity << new payload_member(uint16(external_psk.identity.size()), true, constexpr_psk_identity_len)
                             << new payload_member(external_psk.identity, constexpr_psk_identity) << new payload_member(uint32(0), true, constexpr_obfuscated_ticket_age);
                    identity.set_reference_value(constexpr_psk_identity, constexpr_psk_identity_len);
                    identity.write(identities);
                    offered_identities.emplace_back(external_psk.identity);
                    offered_external_psks.emplace_back(external_psk);
                    offered_psks.emplace_back(original_psk);

                    binders.push_back(t_narrow_cast(external_hash->digest_size));
                    binders.insert(binders.end(), external_hash->digest_size, 0);
                    binder_psks.emplace_back(external_psk.psk);
                    binder_cipher_suites.emplace_back(retry_suite->code);
                    binder_legacy_singleton_flags.emplace_back(0);
                    binder_external_psk_flags.emplace_back(1);
                    binder_imported_psk_flags.emplace_back(0);
                } else if (original_psk.imported) {
                    const tls_imported_psk& imported_psk = original_psk.imported_psk;
                    const hint_digest_t* imported_hash = advisor->hintof_digest(imported_psk.target_hash);
                    if ((false == imported_protocol_supported) || (nullptr == imported_hash) || (0 == imported_hash->digest_size) || (imported_hash->digest_size > 255) ||
                        (imported_psk.target_protocol != imported_target_protocol) || (imported_psk.target_hash != retry_suite->mac) || imported_psk.identity.empty() ||
                        (imported_psk.identity.size() > 0xffff) || (imported_psk.psk.size() != imported_hash->digest_size) ||
                        (false == imported_psk_scope_matches(imported_psk)) || (imported_psk_cipher_suite(imported_psk) != retry_suite) ||
                        (offered_identities.end() != std::find(offered_identities.begin(), offered_identities.end(), imported_psk.identity))) {
                        continue;
                    }

                    const size_t identity_entry_size = sizeof(uint16) + imported_psk.identity.size() + sizeof(uint32);
                    const size_t binder_entry_size = sizeof(uint8) + imported_hash->digest_size;
                    const size_t projected_identity_size = identities.size() + identity_entry_size;
                    const size_t projected_binder_size = binders.size() + binder_entry_size;
                    const size_t projected_extension_body_size = sizeof(uint16) + projected_identity_size + sizeof(uint16) + projected_binder_size;
                    if ((projected_identity_size > 0xffff) || (projected_binder_size > 0xffff) || (projected_extension_body_size > 0xffff)) {
                        continue;
                    }

                    payload identity;
                    identity << new payload_member(uint16(imported_psk.identity.size()), true, constexpr_psk_identity_len)
                             << new payload_member(imported_psk.identity, constexpr_psk_identity) << new payload_member(uint32(0), true, constexpr_obfuscated_ticket_age);
                    identity.set_reference_value(constexpr_psk_identity, constexpr_psk_identity_len);
                    identity.write(identities);
                    offered_identities.emplace_back(imported_psk.identity);
                    offered_psks.emplace_back(original_psk);

                    binders.push_back(t_narrow_cast(imported_hash->digest_size));
                    binders.insert(binders.end(), imported_hash->digest_size, 0);
                    binder_psks.emplace_back(imported_psk.psk);
                    binder_cipher_suites.emplace_back(retry_suite->code);
                    binder_legacy_singleton_flags.push_back(0);
                    binder_external_psk_flags.push_back(0);
                    binder_imported_psk_flags.push_back(1);
                } else {
                    const tls13_resumption_ticket& ticket = original_psk.ticket;
                    const tls_cipher_suite_t* ticket_suite = tlsadvisor->hintof_cipher_suite(ticket.cipher_suite);
                    const hint_digest_t* ticket_hash = (ticket_suite && (tls1_3 == ticket_suite->spec)) ? advisor->hintof_digest(ticket_suite->mac) : nullptr;
                    uint32 lifetime = (ticket.lifetime > max_ticket_lifetime) ? max_ticket_lifetime : ticket.lifetime;
                    uint64 lifetime_ms = static_cast<uint64>(lifetime) * 1000;
                    if ((nullptr == ticket_hash) || (0 == ticket_hash->digest_size) || (ticket_hash->digest_size > 255) || (ticket_suite->mac != retry_suite->mac) ||
                        (ticket.version != static_cast<uint16>(tls1_3)) || ticket.identity.empty() || (ticket.identity.size() > 0xffff) ||
                        (ticket.psk.size() != ticket_hash->digest_size) || (ticket.server_name != current_server_name) || (0 == lifetime) || (0 == ticket.timestamp) ||
                        (ticket.timestamp > now_ms) || (now_ms - ticket.timestamp > lifetime_ms) ||
                        (offered_identities.end() != std::find(offered_identities.begin(), offered_identities.end(), ticket.identity))) {
                        continue;
                    }

                    const size_t identity_entry_size = sizeof(uint16) + ticket.identity.size() + sizeof(uint32);
                    const size_t binder_entry_size = sizeof(uint8) + ticket_hash->digest_size;
                    const size_t projected_identity_size = identities.size() + identity_entry_size;
                    const size_t projected_binder_size = binders.size() + binder_entry_size;
                    const size_t projected_extension_body_size = sizeof(uint16) + projected_identity_size + sizeof(uint16) + projected_binder_size;
                    if ((projected_identity_size > 0xffff) || (projected_binder_size > 0xffff) || (projected_extension_body_size > 0xffff)) {
                        continue;
                    }

                    uint32 age = t_narrow_cast(now_ms - ticket.timestamp);
                    uint32 obfuscated_ticket_age = static_cast<uint32>(age + ticket.age_add);
                    payload identity;
                    identity << new payload_member(uint16(ticket.identity.size()), true, constexpr_psk_identity_len)
                             << new payload_member(ticket.identity, constexpr_psk_identity)
                             << new payload_member(obfuscated_ticket_age, true, constexpr_obfuscated_ticket_age);
                    identity.set_reference_value(constexpr_psk_identity, constexpr_psk_identity_len);
                    identity.write(identities);
                    offered_identities.emplace_back(ticket.identity);
                    offered_tickets.emplace_back(ticket);
                    offered_psks.emplace_back(original_psk);

                    binders.push_back(t_narrow_cast(ticket_hash->digest_size));
                    binders.insert(binders.end(), ticket_hash->digest_size, 0);
                    binder_psks.emplace_back(ticket.psk);
                    binder_cipher_suites.emplace_back(ticket.cipher_suite);
                    binder_legacy_singleton_flags.emplace_back(0);
                    binder_external_psk_flags.emplace_back(0);
                    binder_imported_psk_flags.emplace_back(0);
                }
            }
            if (binder_psks.empty()) {
                ret = errorcode_t::bad_request;
                __leave2_trace(ret);
            }
            hint_tls_alg = retry_suite;
        } else {
            // A resumption binder uses the hash of the cipher suite that
            // established its ticket, not an as-yet-unnegotiated suite on a new
            // client connection. The first usable ticket selects the provisional
            // suite for the early-data key schedule; each offered ticket retains
            // its own suite so its binder can use the corresponding hash.
            if (offer_resumption_tickets) {
                for (const auto& ticket : tickets) {
                    if (ticket.server_name != current_server_name) {
                        continue;
                    }
                    uint32 lifetime = (ticket.lifetime > max_ticket_lifetime) ? max_ticket_lifetime : ticket.lifetime;
                    uint64 lifetime_ms = static_cast<uint64>(lifetime) * 1000;
                    const tls_cipher_suite_t* ticket_suite = tlsadvisor->hintof_cipher_suite(ticket.cipher_suite);
                    const hint_digest_t* ticket_hash = (ticket_suite && (tls1_3 == ticket_suite->spec)) ? advisor->hintof_digest(ticket_suite->mac) : nullptr;
                    // RFC 8446 4.1.4: after HRR, the client SHOULD offer only PSKs
                    // whose hash matches the cipher suite selected by the server.
                    // Keep that exact suite for the final ServerHello; a ticket may
                    // have been established with another AEAD suite using the same
                    // hash, but it must not replace the HRR selection.
                    const tls_cipher_suite_t* provisional_suite = ticket_suite;
                    if (tls_flow_t::hello_retry_request == protection.get_flow()) {
                        const tls_cipher_suite_t* retry_suite = tlsadvisor->hintof_cipher_suite(protection.get_cipher_suite());
                        if ((nullptr == retry_suite) || (tls1_3 != retry_suite->spec) || (nullptr == ticket_suite) || (retry_suite->mac != ticket_suite->mac)) {
                            continue;
                        }
                        provisional_suite = retry_suite;
                    }
                    bool offered_hash_compatible = false;
                    auto client_hello = static_cast<tls_handshake_client_hello*>(get_handshake());
                    if (ticket_suite && client_hello) {
                        for (uint16 offered_code : client_hello->get_cipher_suites()) {
                            const tls_cipher_suite_t* offered_suite = tlsadvisor->hintof_cipher_suite(offered_code);
                            if (offered_suite && (tls1_3 == offered_suite->spec) && (offered_suite->mac == ticket_suite->mac)) {
                                offered_hash_compatible = true;
                                break;
                            }
                        }
                    }
                    const size_t minimum_psk_extension_size =
                        (nullptr != ticket_hash) ? (sizeof(uint16) * 3 + ticket.identity.size() + sizeof(uint32) + sizeof(uint8) + ticket_hash->digest_size) : 0;
                    if ((false == ticket.identity.empty()) && (ticket.identity.size() <= 0xffff) && (0 != lifetime) && (0 != ticket.timestamp) &&
                        (ticket.timestamp <= now_ms) && (now_ms - ticket.timestamp <= lifetime_ms) && (ticket.version == static_cast<uint16>(tls1_3)) && ticket_hash &&
                        offered_hash_compatible && (ticket.psk.size() == ticket_hash->digest_size) && (minimum_psk_extension_size <= 0xffff)) {
                        hint_tls_alg = provisional_suite;
                        break;
                    }
                }
            } else {
                const binary_t& legacy_identity = secrets.get(tls_secret_t::new_session_ticket);
                if ((false == cert_with_extern_psk_offered) && (false == legacy_identity.empty())) {
                    hint_tls_alg = tlsadvisor->hintof_cipher_suite(protection.get_cipher_suite());
                } else {
                    auto external_psks = session->get_external_psks();
                    hotplace::detail::tls_secret_buffer_guard external_psk_buffers(lightweight);
                    external_psk_buffers.watch_range(external_psks, [](tls_external_psk& psk) -> binary_t& { return psk.psk; });
                    for (const auto& external_psk : external_psks) {
                        const hint_digest_t* external_hash = advisor->hintof_digest(external_psk.hash);
                        if (external_hash && (false == external_psk.identity.empty()) && (external_psk.identity.size() <= 0xffff) && (external_psk.psk.size() >= 16) &&
                            external_psk_scope_matches(external_psk)) {
                            hint_tls_alg = external_psk_cipher_suite(external_psk);
                            if (nullptr != hint_tls_alg) {
                                break;
                            }
                        }
                    }
                }
                if (nullptr == hint_tls_alg) {
                    auto imported_psks = session->get_imported_psks();
                    hotplace::detail::tls_secret_buffer_guard imported_psk_buffers(true);
                    imported_psk_buffers.watch_range(imported_psks, [](tls_imported_psk& psk) -> binary_t& { return psk.psk; });
                    for (const auto& imported_psk : imported_psks) {
                        if (imported_protocol_supported && (imported_psk.target_protocol == imported_target_protocol) && imported_psk_scope_matches(imported_psk)) {
                            hint_tls_alg = imported_psk_cipher_suite(imported_psk);
                            if (nullptr != hint_tls_alg) {
                                break;
                            }
                        }
                    }
                }
                if (nullptr == hint_tls_alg) {
                    hint_tls_alg = tlsadvisor->hintof_cipher_suite(protection.get_cipher_suite());
                }
            }
            if (nullptr == hint_tls_alg) {
                ret = errorcode_t::not_supported;
                __leave2_trace(ret);
            }
            const hint_digest_t* hint_mac = advisor->hintof_digest(hint_tls_alg->mac);
            if (nullptr == hint_mac || 0 == hint_mac->digest_size || hint_mac->digest_size > 255) {
                ret = errorcode_t::not_supported;
                __leave2_trace(ret);
            }
            // Keep the selected PSK hash local; cipher-suite negotiation remains independent.

            if (offer_resumption_tickets) {
                for (const auto& ticket : tickets) {
                    if (ticket.server_name != current_server_name) {
                        continue;
                    }
                    uint32 lifetime = (ticket.lifetime > max_ticket_lifetime) ? max_ticket_lifetime : ticket.lifetime;
                    uint64 lifetime_ms = static_cast<uint64>(lifetime) * 1000;
                    const tls_cipher_suite_t* ticket_suite = tlsadvisor->hintof_cipher_suite(ticket.cipher_suite);
                    const hint_digest_t* ticket_hash = (ticket_suite && (tls1_3 == ticket_suite->spec)) ? advisor->hintof_digest(ticket_suite->mac) : nullptr;
                    // Keep ClientHello2's emitted identities aligned with the HRR-selected hash.
                    if (tls_flow_t::hello_retry_request == protection.get_flow()) {
                        const tls_cipher_suite_t* retry_suite = tlsadvisor->hintof_cipher_suite(protection.get_cipher_suite());
                        if ((nullptr == retry_suite) || (tls1_3 != retry_suite->spec) || (nullptr == ticket_suite) || (retry_suite->mac != ticket_suite->mac)) {
                            continue;
                        }
                    }
                    bool offered_hash_compatible = false;
                    auto client_hello = static_cast<tls_handshake_client_hello*>(get_handshake());
                    if (ticket_suite && client_hello) {
                        for (uint16 offered_code : client_hello->get_cipher_suites()) {
                            const tls_cipher_suite_t* offered_suite = tlsadvisor->hintof_cipher_suite(offered_code);
                            if (offered_suite && (tls1_3 == offered_suite->spec) && (offered_suite->mac == ticket_suite->mac)) {
                                offered_hash_compatible = true;
                                break;
                            }
                        }
                    }
                    if (ticket.identity.empty() || (ticket.identity.size() > 0xffff) || (0 == lifetime) || (0 == ticket.timestamp) || (ticket.timestamp > now_ms) ||
                        (now_ms - ticket.timestamp > lifetime_ms) || (ticket.version != static_cast<uint16>(tls1_3)) || (nullptr == ticket_hash) ||
                        (false == offered_hash_compatible) || (ticket.psk.size() != ticket_hash->digest_size)) {
                        continue;
                    }

                    // Keep each appended identity/binder pair within the complete
                    // pre_shared_key extension's 16-bit body-length limit. Later
                    // cached tickets may still fit even when an earlier one does not.
                    const size_t identity_entry_size = sizeof(uint16) + ticket.identity.size() + sizeof(uint32);
                    const size_t binder_entry_size = sizeof(uint8) + ticket_hash->digest_size;
                    const size_t projected_identity_size = identities.size() + identity_entry_size;
                    const size_t projected_binder_size = binders.size() + binder_entry_size;
                    const size_t projected_extension_body_size = sizeof(uint16) + projected_identity_size + sizeof(uint16) + projected_binder_size;
                    if ((projected_identity_size > 0xffff) || (projected_binder_size > 0xffff) || (projected_extension_body_size > 0xffff)) {
                        continue;
                    }

                    uint64 age_ms = now_ms - ticket.timestamp;
                    uint32 age = t_narrow_cast(age_ms);
                    uint32 obfuscated_ticket_age = static_cast<uint32>(age + ticket.age_add);
                    payload identity;
                    identity << new payload_member(uint16(ticket.identity.size()), true, constexpr_psk_identity_len)
                             << new payload_member(ticket.identity, constexpr_psk_identity)
                             << new payload_member(obfuscated_ticket_age, true, constexpr_obfuscated_ticket_age);
                    identity.set_reference_value(constexpr_psk_identity, constexpr_psk_identity_len);
                    identity.write(identities);
                    offered_identities.emplace_back(ticket.identity);

                    binders.push_back(t_narrow_cast(ticket_hash->digest_size));
                    binders.insert(binders.end(), ticket_hash->digest_size, 0);
                    binder_psks.emplace_back(ticket.psk);
                    binder_cipher_suites.emplace_back(ticket.cipher_suite);
                    binder_legacy_singleton_flags.emplace_back(0);
                    binder_external_psk_flags.emplace_back(0);
                    binder_imported_psk_flags.emplace_back(0);
                    offered_tickets.emplace_back(ticket);
                    tls13_offered_psk offered_psk;
                    hotplace::detail::tls_secret_buffer_guard offered_psk_buffers(lightweight);
                    offered_psk_buffers.watch(offered_psk.ticket.psk);
                    offered_psk_buffers.watch(offered_psk.external_psk.psk);
                    offered_psk.ticket = ticket;
                    offered_psks.emplace_back(std::move(offered_psk));
                }
                if (nullptr == hint_tls_alg) {
                    auto imported_psks = session->get_imported_psks();
                    hotplace::detail::tls_secret_buffer_guard imported_psk_buffers(true);
                    imported_psk_buffers.watch_range(imported_psks, [](tls_imported_psk& psk) -> binary_t& { return psk.psk; });
                    for (const auto& imported_psk : imported_psks) {
                        if (imported_protocol_supported && (imported_psk.target_protocol == imported_target_protocol) && imported_psk_scope_matches(imported_psk)) {
                            hint_tls_alg = imported_psk_cipher_suite(imported_psk);
                            if (nullptr != hint_tls_alg) {
                                break;
                            }
                        }
                    }
                }
                if (nullptr == hint_tls_alg) {
                    auto external_psks = session->get_external_psks();
                    hotplace::detail::tls_secret_buffer_guard external_psk_buffers(lightweight);
                    external_psk_buffers.watch_range(external_psks, [](tls_external_psk& psk) -> binary_t& { return psk.psk; });
                    for (const auto& external_psk : external_psks) {
                        const tls_cipher_suite_t* external_suite = external_psk_cipher_suite(external_psk);
                        if ((nullptr != external_suite) && external_psk_scope_matches(external_psk) && (false == external_psk.identity.empty()) &&
                            (external_psk.identity.size() <= 0xffff) && (external_psk.psk.size() >= 16)) {
                            hint_tls_alg = external_suite;
                            break;
                        }
                    }
                }
            } else {
                // Preserve the legacy singleton ticket compatibility path when it is provisioned.
                const binary_t& psk_identity = secrets.get(tls_secret_t::new_session_ticket);
                const binary_t& psk = secrets.get(tls_secret_t::resumption_early);
                auto& ticket_kv = session->get_session_info(from_server).get_keyvalue();
                uint32 lifetime = t_narrow_cast(ticket_kv.get(session_ticket_lifetime));
                lifetime = (lifetime > max_ticket_lifetime) ? max_ticket_lifetime : lifetime;
                uint64 lifetime_ms = static_cast<uint64>(lifetime) * 1000;
                uint64 timestamp = ticket_kv.get(session_ticket_timestamp);
                uint32 age_add = t_narrow_cast(ticket_kv.get(session_ticket_age_add));
                bool legacy_ticket_usable = (false == cert_with_extern_psk_offered) && current_server_name.empty() && (false == psk_identity.empty()) &&
                                            (psk_identity.size() <= 0xffff) && (false == psk.empty()) && (psk.size() == hint_mac->digest_size) && (0 != lifetime) &&
                                            (0 != timestamp) && (timestamp <= now_ms) && (now_ms - timestamp <= lifetime_ms);
                if (legacy_ticket_usable) {
                    const size_t legacy_identity_entry_size = sizeof(uint16) + psk_identity.size() + sizeof(uint32);
                    const size_t legacy_binder_entry_size = sizeof(uint8) + hint_mac->digest_size;
                    const size_t legacy_extension_body_size = sizeof(uint16) + legacy_identity_entry_size + sizeof(uint16) + legacy_binder_entry_size;
                    if (legacy_extension_body_size > 0xffff) {
                        ret = errorcode_t::bad_format;
                        __leave2_trace(ret);
                    }

                    uint32 age = t_narrow_cast(now_ms - timestamp);
                    uint32 obfuscated_ticket_age = age + age_add;
                    payload identity;
                    identity << new payload_member(uint16(psk_identity.size()), true, constexpr_psk_identity_len)
                             << new payload_member(psk_identity, constexpr_psk_identity)
                             << new payload_member(obfuscated_ticket_age, true, constexpr_obfuscated_ticket_age);
                    identity.set_reference_value(constexpr_psk_identity, constexpr_psk_identity_len);
                    identity.write(identities);
                    offered_identities.emplace_back(psk_identity);

                    binders.push_back(t_narrow_cast(hint_mac->digest_size));
                    binders.insert(binders.end(), hint_mac->digest_size, 0);
                    binder_psks.emplace_back(psk);
                    binder_cipher_suites.emplace_back(hint_tls_alg->code);
                    binder_legacy_singleton_flags.emplace_back(1);
                    binder_external_psk_flags.emplace_back(0);
                    binder_imported_psk_flags.emplace_back(0);
                } else if (after_hrr) {
                    // A legacy singleton offer has no typed snapshot. Never replace it
                    // with an external PSK provisioned after ClientHello1.
                    ret = errorcode_t::bad_request;
                    __leave2_trace(ret);
                } else {
                    // External PSKs have no ticket age: RFC 8446 specifies zero.
                    // This branch remains for legacy singleton-ticket compatibility;
                    // typed ticket/external/imported mixing uses the unified snapshot path above.
                    auto external_psks = session->get_external_psks();
                    hotplace::detail::tls_secret_buffer_guard external_psk_buffers(lightweight);
                    external_psk_buffers.watch_range(external_psks, [](tls_external_psk& psk) -> binary_t& { return psk.psk; });
                    for (const auto& external_psk : external_psks) {
                        const hint_digest_t* external_hash = advisor->hintof_digest(external_psk.hash);
                        const tls_cipher_suite_t* external_suite = external_psk_cipher_suite(external_psk);
                        if ((nullptr == external_hash) || (nullptr == external_suite) || (false == external_psk_scope_matches(external_psk)) ||
                            (external_psk.identity.empty()) ||
                            (offered_identities.end() != std::find(offered_identities.begin(), offered_identities.end(), external_psk.identity)) ||
                            (external_psk.identity.size() > 0xffff) || (external_psk.psk.size() < 16)) {
                            continue;
                        }

                        const size_t identity_entry_size = sizeof(uint16) + external_psk.identity.size() + sizeof(uint32);
                        const size_t binder_entry_size = sizeof(uint8) + external_hash->digest_size;
                        const size_t projected_identity_size = identities.size() + identity_entry_size;
                        const size_t projected_binder_size = binders.size() + binder_entry_size;
                        const size_t projected_extension_body_size = sizeof(uint16) + projected_identity_size + sizeof(uint16) + projected_binder_size;
                        if ((projected_identity_size > 0xffff) || (projected_binder_size > 0xffff) || (projected_extension_body_size > 0xffff)) {
                            continue;
                        }

                        payload identity;
                        identity << new payload_member(uint16(external_psk.identity.size()), true, constexpr_psk_identity_len)
                                 << new payload_member(external_psk.identity, constexpr_psk_identity)
                                 << new payload_member(uint32(0), true, constexpr_obfuscated_ticket_age);
                        identity.set_reference_value(constexpr_psk_identity, constexpr_psk_identity_len);
                        identity.write(identities);
                        offered_identities.emplace_back(external_psk.identity);
                        offered_external_psks.emplace_back(external_psk);
                        tls13_offered_psk offered_psk;
                        hotplace::detail::tls_secret_buffer_guard offered_psk_buffers(lightweight);
                        offered_psk_buffers.watch(offered_psk.ticket.psk);
                        offered_psk_buffers.watch(offered_psk.external_psk.psk);
                        offered_psk.external = true;
                        offered_psk.external_psk = external_psk;
                        offered_psks.emplace_back(std::move(offered_psk));

                        binders.push_back(t_narrow_cast(external_hash->digest_size));
                        binders.insert(binders.end(), external_hash->digest_size, 0);
                        binder_psks.emplace_back(external_psk.psk);
                        binder_cipher_suites.emplace_back(external_suite->code);
                        binder_legacy_singleton_flags.emplace_back(0);
                        binder_external_psk_flags.emplace_back(1);
                        binder_imported_psk_flags.emplace_back(0);
                    }
                }
            }
            if (offer_resumption_tickets) {
                // Keep cached tickets first in the existing client preference order,
                // then append eligible external and imported identities to the same wire vector.
                auto external_psks = session->get_external_psks();
                hotplace::detail::tls_secret_buffer_guard external_psk_buffers(lightweight);
                external_psk_buffers.watch_range(external_psks, [](tls_external_psk& psk) -> binary_t& { return psk.psk; });
                for (const auto& external_psk : external_psks) {
                    const hint_digest_t* external_hash = advisor->hintof_digest(external_psk.hash);
                    const tls_cipher_suite_t* external_suite = external_psk_cipher_suite(external_psk);
                    if ((nullptr == external_hash) || (nullptr == external_suite) || (false == external_psk_scope_matches(external_psk)) ||
                        (external_psk.identity.empty()) ||
                        (offered_identities.end() != std::find(offered_identities.begin(), offered_identities.end(), external_psk.identity)) ||
                        (external_psk.identity.size() > 0xffff) || (external_psk.psk.size() < 16)) {
                        continue;
                    }

                    const size_t identity_entry_size = sizeof(uint16) + external_psk.identity.size() + sizeof(uint32);
                    const size_t binder_entry_size = sizeof(uint8) + external_hash->digest_size;
                    const size_t projected_identity_size = identities.size() + identity_entry_size;
                    const size_t projected_binder_size = binders.size() + binder_entry_size;
                    const size_t projected_extension_body_size = sizeof(uint16) + projected_identity_size + sizeof(uint16) + projected_binder_size;
                    if ((projected_identity_size > 0xffff) || (projected_binder_size > 0xffff) || (projected_extension_body_size > 0xffff)) {
                        continue;
                    }

                    payload identity;
                    identity << new payload_member(uint16(external_psk.identity.size()), true, constexpr_psk_identity_len)
                             << new payload_member(external_psk.identity, constexpr_psk_identity) << new payload_member(uint32(0), true, constexpr_obfuscated_ticket_age);
                    identity.set_reference_value(constexpr_psk_identity, constexpr_psk_identity_len);
                    identity.write(identities);
                    offered_identities.emplace_back(external_psk.identity);
                    offered_external_psks.emplace_back(external_psk);
                    tls13_offered_psk offered_psk;
                    hotplace::detail::tls_secret_buffer_guard offered_psk_buffers(lightweight);
                    offered_psk_buffers.watch(offered_psk.ticket.psk);
                    offered_psk_buffers.watch(offered_psk.external_psk.psk);
                    offered_psk.external = true;
                    offered_psk.external_psk = external_psk;
                    offered_psks.emplace_back(std::move(offered_psk));

                    binders.push_back(t_narrow_cast(external_hash->digest_size));
                    binders.insert(binders.end(), external_hash->digest_size, 0);
                    binder_psks.emplace_back(external_psk.psk);
                    binder_cipher_suites.emplace_back(external_suite->code);
                    binder_legacy_singleton_flags.emplace_back(0);
                    binder_external_psk_flags.emplace_back(1);
                    binder_imported_psk_flags.emplace_back(0);
                }
            }
            append_imported_psks();
        }
        session->set_offered_resumption_tickets(offered_tickets);
        session->set_offered_psks(offered_psks);
        if ((tls_flow_t::zero_rtt == protection.get_flow()) && (0 != session->get_session_info(from_server).get_keyvalue().get(session_early_data_limit)) &&
            get_handshake()->get_extensions().get(tls_extension_type_t::early_data) && (false == offered_tickets.empty())) {
            // early_data always uses identity zero. Retain that exact ticket's
            // negotiated parameters for EncryptedExtensions validation.
            session->set_early_data_ticket(offered_tickets.front());
        } else {
            session->clear_early_data_ticket();
        }

        if (binder_psks.empty() || identities.empty() || (identities.size() > 0xffff) || (binders.size() > 0xffff)) {
            ret = errorcode_t::bad_request;
            __leave2_trace(ret);
        }

        size_t extension_body_len = sizeof(uint16) + identities.size() + sizeof(uint16) + binders.size();
        if (extension_body_len > 0xffff) {
            ret = errorcode_t::bad_format;
            __leave2_trace(ret);
        }

        uint16 psk_identities_len = t_narrow_cast(identities.size());
        uint16 psk_binders_len = t_narrow_cast(binders.size());
        payload pl;
        pl << new payload_member(psk_identities_len, true, constexpr_psk_identities_len) << new payload_member(identities, constexpr_psk_identity)
           << new payload_member(psk_binders_len, true, constexpr_psk_binders_len) << new payload_member(binders, constexpr_psk_binder);
        _binder_list_offset = pl.offset_of(constexpr_psk_binders_len);
        pl.write(bin);

        _psk_identities_len = psk_identities_len;
        _identity_count = t_narrow_cast(binder_psks.size());
        _identities = std::move(offered_identities);
        _psk_identity.clear();
        _obfuscated_ticket_age = 0;
        _psk_binders_len = psk_binders_len;
        _psk_binder = std::move(binders);
        _binder_psks = std::move(binder_psks);
        _binder_cipher_suites = std::move(binder_cipher_suites);
        _binder_legacy_singleton_flags = std::move(binder_legacy_singleton_flags);
        _binder_external_psk_flags = std::move(binder_external_psk_flags);
        _binder_imported_psk_flags = std::move(binder_imported_psk_flags);
        session->set_offered_external_psks(offered_external_psks);
    }
    __finally2 {}
    return ret;
}

size_t tls_extension_client_psk::get_binder_list_offset() const { return _binder_list_offset; }
const std::vector<binary_t>& tls_extension_client_psk::get_binder_psks() const { return _binder_psks; }
const std::vector<uint16>& tls_extension_client_psk::get_binder_cipher_suites() const { return _binder_cipher_suites; }
const std::vector<uint8>& tls_extension_client_psk::get_binder_legacy_singleton_flags() const { return _binder_legacy_singleton_flags; }
const std::vector<uint8>& tls_extension_client_psk::get_binder_external_psk_flags() const { return _binder_external_psk_flags; }
const std::vector<uint8>& tls_extension_client_psk::get_binder_imported_psk_flags() const { return _binder_imported_psk_flags; }
uint16 tls_extension_client_psk::get_identity_count() const { return _identity_count; }
const std::vector<binary_t>& tls_extension_client_psk::get_identities() const { return _identities; }

tls_extension_server_psk::tls_extension_server_psk(tls_handshake* handshake) : tls_extension_psk(handshake), _selected_identity(0) {}

tls_extension_server_psk::~tls_extension_server_psk() {}

uint16 tls_extension_server_psk::get_selected_identity() const { return _selected_identity; }

void tls_extension_server_psk::set_selected_identity(uint16 selected_identity) { _selected_identity = selected_identity; }

return_t tls_extension_server_psk::do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    __try2 {
        const size_t limit = endpos_extension();
        if (from_server != dir) {
            ret = errorcode_t::bad_request;
            __leave2;
        }
        if ((nullptr == stream) || (pos > limit) || (limit > size)) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        uint16 selected_identity = 0;
        {
            payload pl;
            pl << new payload_member(uint16(0), true, constexpr_selected_identity);
            ret = pl.read(stream, limit, pos);
            if ((errorcode_t::success != ret) || (pos != limit)) {
                ret = errorcode_t::bad_format;
                __leave2;
            }
            selected_identity = pl.t_value_of<uint16>(constexpr_selected_identity);
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_extension,
                              [&](basic_stream& dbs) -> void { dbs.println("   > %s %i", constexpr_selected_identity, selected_identity); });
        }
#endif

        {
            //
            _selected_identity = selected_identity;
        }
    }
    __finally2 {}
    if (errorcode_t::bad_format == ret) {
        // A malformed selected_identity vector is a malformed handshake
        // extension and therefore requires a fatal decode_error alert.
        auto session = get_handshake()->get_session();
        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
        session->reset_session_status();
    }
    return ret;
}

return_t tls_extension_server_psk::do_write_body(tls_direction_t dir, binary_t& bin) {
    if (from_server != dir) {
        return errorcode_t::bad_request;
    }

    payload pl;
    pl << new payload_member(uint16(_selected_identity), true, constexpr_selected_identity);
    pl.write(bin);
    return errorcode_t::success;
}

}  // namespace net
}  // namespace hotplace
