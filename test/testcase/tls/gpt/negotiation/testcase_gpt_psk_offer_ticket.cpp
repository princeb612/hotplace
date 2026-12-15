/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_offer_ticket.cpp
 * @author GPT
 * @desc   TLS 1.3 PSK offer ticket eligibility, binder validation, and selected-identity mapping.
 */

#include <algorithm>
#include <chrono>

#include "testcase_gpt_common.hpp"

void testcase_gpt_psk_offer_selected_identity();

template <typename Configure>
static void test_tls13_psk_offer_retires_expired_earlier_identity(const binary_t& wire, const tls13_resumption_ticket& ticket1, const tls13_resumption_ticket& ticket2,
                                                                  const binary_t& identity2, uint64 now_ms, Configure configure) {
    // Scenario: TLS 1.3 retires an expired earlier PSK identity while selecting a later ticket.
    // Action: offer an expired first ticket followed by a valid second ticket.
    // Expected: retire the expired ticket and retain the selected later ticket in the compatibility view.
    _test_case.begin("TLS 1.3 retires an expired earlier PSK identity while selecting a later ticket");
    // An expired earlier identity must be retired even when a later
    // offered identity is selected successfully.
    {
        tls13_resumption_ticket expired_ticket = ticket1;
        expired_ticket.timestamp = now_ms - (static_cast<uint64>(expired_ticket.lifetime) * 1000 + 1);

        tls_session expiry_cleanup_server;
        configure(expiry_cleanup_server);
        expiry_cleanup_server.get_tls_protection().set_cipher_suite(0);
        expiry_cleanup_server.store_resumption_ticket(expired_ticket);
        expiry_cleanup_server.store_resumption_ticket(ticket2);
        auto& expiry_secrets = expiry_cleanup_server.get_tls_protection().get_secrets();
        expiry_secrets.assign(tls_secret_t::new_session_ticket, expired_ticket.identity);
        auto& expiry_kv = expiry_cleanup_server.get_session_info(from_server).get_keyvalue();
        expiry_kv.set(session_ticket_lifetime, expired_ticket.lifetime);
        expiry_kv.set(session_ticket_age_add, expired_ticket.age_add);
        expiry_kv.set(session_ticket_timestamp, expired_ticket.timestamp);

        tls_records expiry_cleanup_records;
        return_t expiry_cleanup_ret = expiry_cleanup_records.read(&expiry_cleanup_server, from_client, wire);
        _test_case.test(expiry_cleanup_ret, __FUNCTION__, "select a later valid identity while retiring an earlier expired ticket");
        if (errorcode_t::success == expiry_cleanup_ret) {
            auto remaining_tickets = expiry_cleanup_server.get_resumption_tickets();
            _test_case.assert(1 == remaining_tickets.size(), __FUNCTION__, "remove the expired first identity despite successful later resumption");
            if (1 == remaining_tickets.size()) {
                _test_case.assert(identity2 == remaining_tickets.front().identity, __FUNCTION__, "retain the later valid ticket record");
            }
            _test_case.assert(1 == expiry_cleanup_server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                              "select the second offered identity after rejecting the expired first identity");
            _test_case.assert(identity2 == expiry_secrets.get(tls_secret_t::new_session_ticket), __FUNCTION__,
                              "promote the remaining valid ticket into the compatibility view");
            _test_case.assert(ticket2.lifetime == expiry_kv.get(session_ticket_lifetime), __FUNCTION__,
                              "refresh compatibility lifetime metadata from the remaining ticket");
            _test_case.assert(ticket2.age_add == expiry_kv.get(session_ticket_age_add), __FUNCTION__, "refresh compatibility age_add metadata from the remaining ticket");
            _test_case.assert(ticket2.timestamp == expiry_kv.get(session_ticket_timestamp), __FUNCTION__,
                              "refresh compatibility timestamp metadata from the remaining ticket");
        }
    }
}

template <typename Configure>
static void test_tls13_psk_offer_ticket_age_mismatch(const binary_t& wire, const tls13_resumption_ticket& ticket1, uint64 now_ms, Configure configure) {
    // Scenario: TLS 1.3 retains PSK resumption when the early-data ticket age mismatches.
    // Action: compare a matching ticket age with a delayed server issuance timestamp.
    // Expected: retain PSK resumption but revoke the early-data allowance for the mismatch.
    _test_case.begin("TLS 1.3 retains PSK resumption when the early-data ticket age mismatches");
    // The server must compare the client-reported age with its own issuance
    // timestamp for 0-RTT, while retaining PSK resumption on an age mismatch.
    {
        tls_session age_match_server;
        configure(age_match_server);
        age_match_server.get_tls_protection().set_cipher_suite(0);
        age_match_server.store_resumption_ticket(ticket1);
        tls_records age_match_records;
        return_t age_match_ret = age_match_records.read(&age_match_server, from_client, wire);
        _test_case.test(age_match_ret, __FUNCTION__, "resume with a first-identity ticket whose reported age matches server issuance time");
        if (errorcode_t::success == age_match_ret) {
            _test_case.assert(0 == age_match_server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                              "select the first PSK identity for the age-match case");
            uint64 age_match_early_data_limit = age_match_server.get_session_info(from_server).get_keyvalue().get(session_early_data_limit);
            _test_case.assert(4096 == age_match_early_data_limit, __FUNCTION__, "recognize the early-data allowance when ticket age matches");
        }

        tls13_resumption_ticket delayed_ticket = ticket1;
        delayed_ticket.timestamp = now_ms - 20000;
        tls_session age_mismatch_server;
        configure(age_mismatch_server);
        age_mismatch_server.get_tls_protection().set_cipher_suite(0);
        age_mismatch_server.store_resumption_ticket(delayed_ticket);
        tls_records age_mismatch_records;
        return_t age_mismatch_ret = age_mismatch_records.read(&age_mismatch_server, from_client, wire);
        _test_case.test(age_mismatch_ret, __FUNCTION__, "retain PSK resumption when the reported ticket age differs from server issuance time");
        if (errorcode_t::success == age_mismatch_ret) {
            _test_case.assert(0 == age_mismatch_server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                              "keep the first PSK identity selected despite an early-data age mismatch");
            _test_case.assert(0 == age_mismatch_server.get_session_info(from_server).get_keyvalue().get(session_early_data_limit), __FUNCTION__,
                              "reject only early data when the reported ticket age exceeds the tolerance");
            _test_case.assert(tls_flow_t::zero_rtt == age_mismatch_server.get_tls_protection().get_flow(), __FUNCTION__,
                              "preserve PSK resumption after declining early data");
        }
    }
}

template <typename Configure>
static void test_tls13_psk_offer_verifies_sha384_binder(const binary_t& wire, const tls13_resumption_ticket& ticket3, Configure configure) {
    // Scenario: TLS 1.3 verifies a later SHA-384 PSK binder independently.
    // Action: process the mixed-hash ClientHello on a server that stores only the SHA-384 ticket.
    // Expected: select identity two and derive the Early Secret from the SHA-384 ticket.
    _test_case.begin("TLS 1.3 verifies a later SHA-384 PSK binder independently");
    return_t ret = errorcode_t::success;
    // The third offered ticket uses SHA-384. Verify its binder independently
    // on a server that has only that identity in its ticket store.
    tls_session sha384_server;
    configure(sha384_server);
    sha384_server.get_tls_protection().set_cipher_suite(0);
    sha384_server.store_resumption_ticket(ticket3);
    tls_records sha384_records;
    ret = sha384_records.read(&sha384_server, from_client, wire);
    _test_case.test(ret, __FUNCTION__, "verify the SHA-384 binder for a later mixed-hash PSK identity");
    if (errorcode_t::success == ret) {
        _test_case.assert(0 == sha384_server.get_tls_protection().get_cipher_suite(), __FUNCTION__,
                          "keep the negotiated connection suite unset while validating the selected ticket binder");
        _test_case.assert(2 == sha384_server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                          "select the SHA-384 ticket at its matching identity index");
        _test_case.assert(0x1302 == sha384_server.get_keyvalue().get(session_server_psk_ticket_cipher_suite), __FUNCTION__,
                          "retain the selected ticket's SHA-384 cipher suite");
        binary_t expected_sha384_early_secret;
        return_t sha384_secret_ret =
            sha384_server.get_tls_protection().calc_resumption_early_secret(ticket3.psk, hash_algorithm_t::sha2_384, expected_sha384_early_secret);
        _test_case.test(sha384_secret_ret, __FUNCTION__, "derive the expected SHA-384 ticket early secret");
        if (errorcode_t::success == sha384_secret_ret) {
            _test_case.assert(expected_sha384_early_secret == sha384_server.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early), __FUNCTION__,
                              "verify the selected SHA-384 PSK independently of the first SHA-256 identity");
        }
    }
}

template <typename Configure>
static void test_tls13_psk_offer_omits_hash_incompatible_ticket(const tls13_resumption_ticket& ticket1, const tls13_resumption_ticket& ticket3, Configure configure) {
    // Scenario: TLS 1.3 omits a cached PSK ticket with no matching offered cipher-suite hash.
    // Action: offer only a SHA-256 cipher suite while the cache contains SHA-256 and SHA-384 tickets.
    // Expected: serialize only the compatible SHA-256 identity.
    _test_case.begin("TLS 1.3 omits a cached PSK ticket with no matching offered cipher-suite hash");
    return_t ret = errorcode_t::success;
    // A ticket whose hash has no matching ClientHello cipher suite must not
    // be emitted merely because another ticket is usable.
    tls_session restricted_client;
    configure(restricted_client);
    restricted_client.get_tls_protection().set_cipher_suite(0);
    restricted_client.store_resumption_ticket(ticket1);
    restricted_client.store_resumption_ticket(ticket3);
    tls_handshake_client_hello restricted_hello(&restricted_client);
    restricted_hello.add_ciphersuite(0x1301);
    tls_extension_client_psk restricted_psk(&restricted_hello);
    binary_t restricted_psk_wire;
    ret = restricted_psk.write(from_client, restricted_psk_wire);
    _test_case.test(ret, __FUNCTION__, "serialize only PSK tickets compatible with the offered cipher-suite hashes");
    if (errorcode_t::success == ret) {
        _test_case.assert(1 == restricted_psk.get_identity_count(), __FUNCTION__, "omit the SHA-384 ticket when no SHA-384 suite was offered");
        auto restricted_tickets = restricted_client.get_offered_resumption_tickets();
        _test_case.assert((restricted_tickets.size() == 1) && (0x1301 == restricted_tickets.front().cipher_suite), __FUNCTION__,
                          "retain the matching SHA-256 suite metadata for the emitted identity");
    }
}

template <typename Configure>
static void test_tls13_psk_offer_rejects_mismatched_server_identity(const binary_t& wire, const tls13_resumption_ticket& ticket2, Configure configure) {
    // Scenario: TLS 1.3 rejects a ServerHello selected_identity that differs from the verified binder identity.
    // Action: verify identity one, then alter the composed ServerHello to select identity zero.
    // Expected: reject the inconsistent selection and roll back provisional PSK state.
    _test_case.begin("TLS 1.3 rejects a ServerHello selected_identity that differs from the verified binder identity");
    tls_session mismatched_server;
    configure(mismatched_server);
    mismatched_server.get_tls_protection().set_cipher_suite(0);
    mismatched_server.store_resumption_ticket(ticket2);
    tls_records mismatched_records;
    binary_t mismatched_client_hello_wire = wire;
    return_t mismatched_ret = mismatched_records.read(&mismatched_server, from_client, mismatched_client_hello_wire);
    _test_case.test(mismatched_ret, __FUNCTION__, "verify the binder for the second offered identity before testing ServerHello consistency");
    if (errorcode_t::success == mismatched_ret) {
        _test_case.assert(1 == mismatched_server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                          "record wire identity one as the PSK whose binder was verified");

        tls_handshake* mismatched_server_hello = nullptr;
        mismatched_ret = tls_composer::construct_server_hello(&mismatched_server_hello, &mismatched_server, nullptr);
        _test_case.test(mismatched_ret, __FUNCTION__, "construct a ServerHello for the verified second identity");
        if ((errorcode_t::success == mismatched_ret) && (nullptr != mismatched_server_hello)) {
            auto mismatched_psk = static_cast<tls_extension_server_psk*>(mismatched_server_hello->get_extensions().get(tls_extension_type_t::pre_shared_key));
            _test_case.assert(nullptr != mismatched_psk, __FUNCTION__, "include the verified PSK selection in ServerHello");
            if (nullptr != mismatched_psk) {
                _test_case.assert(1 == mismatched_psk->get_selected_identity(), __FUNCTION__, "initially select the same identity whose binder was verified");
                mismatched_psk->set_selected_identity(0);

                binary_t mismatched_server_hello_wire;
                mismatched_ret = mismatched_server_hello->write(from_server, mismatched_server_hello_wire);
                _test_case.assert(errorcode_t::success != mismatched_ret, __FUNCTION__,
                                  "reject ServerHello when selected_identity differs from the verified binder identity");
                _test_case.assert(0xffff == mismatched_server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                                  "roll back the verified identity after rejecting inconsistent ServerHello");
                _test_case.assert(0xffff == mismatched_server.get_keyvalue().get(session_server_psk_key_exchange_mode), __FUNCTION__,
                                  "roll back the PSK key-exchange mode after rejecting inconsistent ServerHello");
                _test_case.assert(0 == mismatched_server.get_keyvalue().get(session_server_psk_ticket_cipher_suite), __FUNCTION__,
                                  "clear provisional ticket cipher-suite metadata after rejecting inconsistent ServerHello");
                _test_case.assert(mismatched_server.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early).empty(), __FUNCTION__,
                                  "clear the verified ticket Early Secret after rejecting inconsistent ServerHello");
                _test_case.assert(tls_flow_t::one_rtt == mismatched_server.get_tls_protection().get_flow(), __FUNCTION__,
                                  "leave no provisional resumption flow after rejecting inconsistent ServerHello");
                _test_case.assert(mismatched_server.get_offered_resumption_tickets().empty(), __FUNCTION__,
                                  "discard the offered-ticket snapshot after rejecting inconsistent ServerHello");
            }
            mismatched_server_hello->release();
        } else if (nullptr != mismatched_server_hello) {
            mismatched_server_hello->release();
        }
    }
}

static void test_tls13_psk_offer_client_restores_selected_ticket_psk(tls_session& server, tls_session& client, const binary_t& psk2) {
    // This is the final ServerHello-processing step of the parent multi-ticket scenario.
    // It intentionally uses that scenario's ClientHello and selected-ticket fixture.
    return_t ret = errorcode_t::success;
    // The client's ServerHello processing must restore the PSK associated
    // with selected_identity=1, even though binder generation iterated over
    // both cached tickets and restored the prior secret afterward.
    // Construct the ServerHello through the production composer so cipher-suite,
    // version, and key-share selection are negotiated from the parsed ClientHello.
    tls_handshake* server_hello = nullptr;
    ret = tls_composer::construct_server_hello(&server_hello, &server, nullptr);
    _test_case.test(ret, __FUNCTION__, "construct ServerHello through the TLS composer");
    if ((errorcode_t::success != ret) || (nullptr == server_hello)) {
        if (nullptr != server_hello) {
            server_hello->release();
        }
        return;
    }

    // construct_server_hello() performs the server-side negotiation from the
    // ClientHello offer before creating the ServerHello. Validate the negotiated
    // key-share state only after this production handshake path has run.
    auto negotiated_keyshare_group = server.get_tls_protection().get_protection_context().get0_keyshare_group();
    _test_case.assert(tls_group_t::unknown != negotiated_keyshare_group, __FUNCTION__, "populate the server key-share context during ClientHello negotiation");

    uint16 selected_cipher_suite = static_cast<tls_handshake_server_hello*>(server_hello)->get_cipher_suite();
    _test_case.assert(0x1301 == selected_cipher_suite, __FUNCTION__, "select the SHA-256 cipher suite associated with the cached tickets");
    if (0x1301 != selected_cipher_suite) {
        server_hello->release();
        return;
    }

    auto server_versions = server_hello->get_extensions().get(tls_extension_type_t::supported_versions);
    auto server_key_share = server_hello->get_extensions().get(tls_extension_type_t::key_share);
    auto server_psk = server_hello->get_extensions().get(tls_extension_type_t::pre_shared_key);
    _test_case.assert(nullptr != server_versions, __FUNCTION__, "register supported_versions through the ServerHello composer");
    _test_case.assert(nullptr != server_key_share, __FUNCTION__, "register key_share through the ServerHello composer");
    _test_case.assert(nullptr != server_psk, __FUNCTION__, "register the selected PSK identity through the ServerHello composer");
    if ((nullptr == server_versions) || (nullptr == server_key_share) || (nullptr == server_psk)) {
        server_hello->release();
        return;
    }

    auto selected_server_psk = static_cast<tls_extension_server_psk*>(server_psk);
    _test_case.assert(1 == selected_server_psk->get_selected_identity(), __FUNCTION__, "select the second identity offered by the client");

    // Serialize the complete ServerHello through the production handshake
    // writer. This exercises do_preprocess(), extension serialization, and
    // the server key schedule instead of assembling a synthetic wire message.
    binary_t server_hello_wire;
    ret = server_hello->write(from_server, server_hello_wire);
    _test_case.test(ret, __FUNCTION__, "serialize the composer-built ServerHello with its selected PSK identity");
    // Direct handshake serialization bypasses tls_record::do_postprocess().
    // Complete the containing-record boundary so the deferred TLS 1.3
    // protection activation releases its scheduled handshake reference.
    server.run_scheduled(from_server);
    server_hello->release();
    if (errorcode_t::success != ret) {
        return;
    }

    binary_t server_shared_secret = server.get_tls_protection().get_secrets().get(tls_secret_t::shared_secret);
    _test_case.assert(!server_shared_secret.empty(), __FUNCTION__, "derive the server-side shared secret from the negotiated key_share");

    client.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    tls_handshake_server_hello server_hello_reader(&client);
    size_t server_hello_pos = 0;
    ret = server_hello_reader.read(from_server, server_hello_wire.data(), server_hello_wire.size(), server_hello_pos);
    _test_case.test(ret, __FUNCTION__, "accept ServerHello selecting the second cached ticket");
    _test_case.assert(server_hello_wire.size() == server_hello_pos, __FUNCTION__, "consume the complete composer-generated ServerHello");
    _test_case.assert(1 == client.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                      "retain the selected identity for subsequent EncryptedExtensions early-data validation");

    binary_t client_shared_secret = client.get_tls_protection().get_secrets().get(tls_secret_t::shared_secret);
    _test_case.assert(!client_shared_secret.empty(), __FUNCTION__, "derive the client-side shared secret from the ServerHello key_share");
    _test_case.assert(server_shared_secret == client_shared_secret, __FUNCTION__, "derive the same DHE shared secret on both peers");

    binary_t expected_client_early_secret;
    return_t expected_ret = client.get_tls_protection().calc_resumption_early_secret(psk2, expected_client_early_secret);
    _test_case.test(expected_ret, __FUNCTION__, "derive the expected early secret for selected_identity one");
    _test_case.assert(expected_client_early_secret == client.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early), __FUNCTION__,
                      "restore the second ticket PSK before the client key schedule");
}

template <typename Configure>
static void test_tls13_psk_offer_clears_state_on_suite_failure(const binary_t& wire, const tls13_resumption_ticket& ticket1, Configure configure) {
    // Scenario: TLS 1.3 clears PSK and early-data state when cipher-suite negotiation fails.
    // Action: verify the offered PSK binder and then remove every negotiable cipher suite.
    // Expected: fail ServerHello construction and clear provisional PSK and early-data state.
    _test_case.begin("TLS 1.3 clears PSK and early-data state when cipher-suite negotiation fails");
    // If no cipher suite can be negotiated, terminate the handshake
    // without retaining the binder-selected PSK or early-data state.
    {
        tls_session no_suite_server;
        configure(no_suite_server);
        no_suite_server.get_tls_protection().set_cipher_suite(0);
        no_suite_server.store_resumption_ticket(ticket1);
        tls_records no_suite_records;
        return_t no_suite_ret = no_suite_records.read(&no_suite_server, from_client, wire);
        _test_case.test(no_suite_ret, __FUNCTION__, "verify the PSK binder before forcing cipher-suite negotiation failure");
        if (errorcode_t::success == no_suite_ret) {
            auto& no_suite_protection = no_suite_server.get_tls_protection();
            _test_case.assert(tls_flow_t::zero_rtt == no_suite_protection.get_flow(), __FUNCTION__, "select the PSK before attempting cipher-suite negotiation");
            _test_case.assert(0 == no_suite_protection.get_secrets().get(tls_secret_t::resumption_early).empty(), __FUNCTION__,
                              "derive the selected ticket early secret before forcing negotiation failure");

            no_suite_protection.get_protection_context().clear_cipher_suites();
            tls_handshake* no_suite_server_hello = nullptr;
            no_suite_ret = tls_composer::construct_server_hello(&no_suite_server_hello, &no_suite_server, nullptr);
            _test_case.assert(errorcode_t::success != no_suite_ret, __FUNCTION__, "fail the handshake when no cipher suite is available");
            _test_case.assert(nullptr == no_suite_server_hello, __FUNCTION__, "do not construct ServerHello without a negotiated cipher suite");
            _test_case.assert(tls_flow_t::one_rtt == no_suite_protection.get_flow(), __FUNCTION__, "leave no stale PSK resumption flow after negotiation failure");
            _test_case.assert(no_suite_protection.get_secrets().get(tls_secret_t::resumption_early).empty(), __FUNCTION__,
                              "clear the selected ticket early secret after negotiation failure");
            _test_case.assert(0xffff == no_suite_server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                              "clear the selected identity after negotiation failure");
            _test_case.assert(0 == no_suite_server.get_keyvalue().get(session_server_psk_cipher_suite), __FUNCTION__,
                              "clear the selected PSK hash-suite metadata after negotiation failure");
            _test_case.assert(0 == no_suite_server.get_keyvalue().get(session_server_psk_is_resumption), __FUNCTION__,
                              "clear ticket provenance after negotiation failure");
            _test_case.assert(0 == no_suite_server.get_keyvalue().get(session_server_psk_ticket_cipher_suite), __FUNCTION__,
                              "clear the ticket cipher-suite metadata after negotiation failure");
            _test_case.assert(0 == no_suite_server.get_session_info(from_server).get_keyvalue().get(session_early_data_limit), __FUNCTION__,
                              "clear the early-data allowance after negotiation failure");
        }
    }
}

template <typename Configure>
static void test_tls13_psk_offer_hrr_declines_incompatible_ticket_hash(const binary_t& wire, const tls13_resumption_ticket& ticket1, Configure configure) {
    // Scenario: TLS 1.3 declines an HRR-incompatible PSK while preserving the transcript prefix.
    // Action: verify the initial binder, enter HRR flow, and prefer a cipher suite with a different ticket hash.
    // Expected: omit pre_shared_key, clear provisional PSK state, and retain the HRR transcript flow.
    _test_case.begin("TLS 1.3 declines an HRR-incompatible PSK while preserving the transcript prefix");
    // A PSK hash mismatch in ClientHello2 must decline resumption without
    // discarding the HelloRetryRequest transcript prefix.
    {
        tls_session hrr_mismatch_server;
        configure(hrr_mismatch_server);
        hrr_mismatch_server.get_tls_protection().set_cipher_suite(0);
        hrr_mismatch_server.store_resumption_ticket(ticket1);
        tls_records hrr_mismatch_records;
        return_t hrr_mismatch_ret = hrr_mismatch_records.read(&hrr_mismatch_server, from_client, wire);
        _test_case.test(hrr_mismatch_ret, __FUNCTION__, "verify the PSK binder before simulating the HRR continuation");
        if (errorcode_t::success == hrr_mismatch_ret) {
            auto& hrr_mismatch_protection = hrr_mismatch_server.get_tls_protection();
            // The simulated HRR has already selected SHA-384. ClientHello2
            // and the final ServerHello must retain this fixed cipher suite.
            hrr_mismatch_protection.set_cipher_suite(0x1302);
            hrr_mismatch_protection.set_flow(tls_flow_t::hello_retry_request);
            hrr_mismatch_server.update_session_status(session_status_hello_retry_request);

            auto& hrr_mismatch_context = hrr_mismatch_protection.get_protection_context();
            hrr_mismatch_context.clear_cipher_suites();
            hrr_mismatch_context.add_cipher_suite(0x1302).add_cipher_suite(0x1301);

            tls_handshake* hrr_mismatch_server_hello = nullptr;
            hrr_mismatch_ret = tls_composer::construct_server_hello(&hrr_mismatch_server_hello, &hrr_mismatch_server, nullptr);
            _test_case.test(hrr_mismatch_ret, __FUNCTION__, "compose a full-handshake ServerHello after declining the HRR PSK");
            if ((errorcode_t::success == hrr_mismatch_ret) && (nullptr != hrr_mismatch_server_hello)) {
                _test_case.assert(tls_flow_t::hello_retry_request == hrr_mismatch_protection.get_flow(), __FUNCTION__,
                                  "preserve the HRR transcript flow when the selected PSK hash is incompatible");
                _test_case.assert(nullptr == hrr_mismatch_server_hello->get_extensions().get(tls_extension_type_t::pre_shared_key), __FUNCTION__,
                                  "omit pre_shared_key after declining the incompatible ClientHello2 identity");
                _test_case.assert(hrr_mismatch_protection.get_secrets().get(tls_secret_t::resumption_early).empty(), __FUNCTION__,
                                  "clear the selected PSK early secret while retaining the HRR transcript");
                _test_case.assert(0xffff == hrr_mismatch_server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                                  "clear the selected identity when ClientHello2 falls back to a full handshake");
                _test_case.assert(0 == hrr_mismatch_server.get_keyvalue().get(session_server_psk_cipher_suite), __FUNCTION__,
                                  "clear the selected PSK hash-suite metadata after HRR fallback");
                _test_case.assert(0 == hrr_mismatch_server.get_keyvalue().get(session_server_psk_is_resumption), __FUNCTION__,
                                  "clear ticket provenance after HRR fallback to certificate authentication");
                _test_case.assert(0 == hrr_mismatch_server.get_keyvalue().get(session_server_psk_ticket_cipher_suite), __FUNCTION__,
                                  "clear the ticket suite when ClientHello2 falls back to a full handshake");
                _test_case.assert(0 == hrr_mismatch_server.get_session_info(from_server).get_keyvalue().get(session_early_data_limit), __FUNCTION__,
                                  "revoke the early-data allowance when ClientHello2 falls back to a full handshake");
                _test_case.assert(0 == hrr_mismatch_server.get_session_info(from_server).get_keyvalue().get(session_early_data_accepted), __FUNCTION__,
                                  "keep early data rejected on the non-PSK fallback path after HRR");
                hrr_mismatch_server_hello->release();
            } else if (nullptr != hrr_mismatch_server_hello) {
                hrr_mismatch_server_hello->release();
            }
        }
    }
}

template <typename Configure>
static void test_tls13_psk_offer_declines_incompatible_ticket_hash(const binary_t& wire, const tls13_resumption_ticket& ticket1, Configure configure) {
    // Scenario: TLS 1.3 declines PSK when the server-preferred cipher-suite hash differs from the ticket.
    // Action: verify a SHA-256 ticket binder, then prefer the SHA-384 cipher suite during ServerHello composition.
    // Expected: decline PSK and clear the ticket Early Secret, identity and early-data allowance.
    _test_case.begin("TLS 1.3 declines PSK when the server-preferred cipher-suite hash differs from the ticket");
    // The server may prefer a different TLS 1.3 cipher-suite hash than
    // the selected ticket. It must preserve that suite preference, decline
    // PSK resumption, and clear the ticket's early-data/key-schedule state.
    {
        tls_session mismatch_server;
        configure(mismatch_server);
        mismatch_server.get_tls_protection().set_cipher_suite(0);
        mismatch_server.store_resumption_ticket(ticket1);
        tls_records mismatch_records;
        return_t mismatch_ret = mismatch_records.read(&mismatch_server, from_client, wire);
        _test_case.test(mismatch_ret, __FUNCTION__, "verify a SHA-256 ticket offered alongside SHA-384-first cipher-suite preferences");
        if (errorcode_t::success == mismatch_ret) {
            auto& mismatch_protection = mismatch_server.get_tls_protection();
            auto& mismatch_context = mismatch_protection.get_protection_context();
            _test_case.assert(tls_flow_t::zero_rtt == mismatch_protection.get_flow(), __FUNCTION__,
                              "retain PSK resumption after binder verification and before suite negotiation");
            uint64 mismatch_early_data_limit = mismatch_server.get_session_info(from_server).get_keyvalue().get(session_early_data_limit);
            _test_case.assert(4096 == mismatch_early_data_limit, __FUNCTION__, "recognize the ticket's early-data allowance before suite compatibility is evaluated");

            mismatch_context.clear_cipher_suites();
            mismatch_context.add_cipher_suite(0x1302).add_cipher_suite(0x1301);

            tls_handshake* mismatch_server_hello = nullptr;
            mismatch_ret = tls_composer::construct_server_hello(&mismatch_server_hello, &mismatch_server, nullptr);
            _test_case.test(mismatch_ret, __FUNCTION__, "compose ServerHello after preferring the SHA-384 cipher suite");
            if ((errorcode_t::success == mismatch_ret) && (nullptr != mismatch_server_hello)) {
                uint16 negotiated_suite = static_cast<tls_handshake_server_hello*>(mismatch_server_hello)->get_cipher_suite();
                _test_case.assert(0x1302 == negotiated_suite, __FUNCTION__, "preserve the server's negotiated SHA-384 cipher-suite preference");
                _test_case.assert(nullptr == mismatch_server_hello->get_extensions().get(tls_extension_type_t::pre_shared_key), __FUNCTION__,
                                  "omit ServerHello pre_shared_key when the selected ticket uses a different hash");
                _test_case.assert(tls_flow_t::one_rtt == mismatch_protection.get_flow(), __FUNCTION__,
                                  "continue with a full-handshake flow after declining the incompatible PSK");
                _test_case.assert(mismatch_protection.get_secrets().get(tls_secret_t::resumption_early).empty(), __FUNCTION__,
                                  "clear the selected ticket's early secret before the full-handshake key schedule");
                _test_case.assert(0xffff == mismatch_server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                                  "clear the selected PSK identity after declining resumption");
                _test_case.assert(0 == mismatch_server.get_keyvalue().get(session_server_psk_cipher_suite), __FUNCTION__,
                                  "clear the selected PSK hash-suite metadata after declining resumption");
                _test_case.assert(0 == mismatch_server.get_keyvalue().get(session_server_psk_is_resumption), __FUNCTION__,
                                  "clear ticket provenance when falling back to certificate authentication");
                _test_case.assert(0 == mismatch_server.get_keyvalue().get(session_server_psk_ticket_cipher_suite), __FUNCTION__,
                                  "clear the selected ticket cipher-suite metadata after declining resumption");
                _test_case.assert(0 == mismatch_server.get_session_info(from_server).get_keyvalue().get(session_early_data_limit), __FUNCTION__,
                                  "revoke the ticket's early-data allowance after declining its PSK");
                _test_case.assert(0 == mismatch_server.get_session_info(from_server).get_keyvalue().get(session_early_data_accepted), __FUNCTION__,
                                  "ensure early data is not marked accepted after PSK decline");
                mismatch_server_hello->release();
            } else if (nullptr != mismatch_server_hello) {
                mismatch_server_hello->release();
            }
        }
    }
}

static void test_tls13_client_multiple_ticket_psk_offer() {
    // Scenario under test: TLS 1.3 client offers multiple cached PSK tickets with independent SHA-256 and SHA-384 binders.
    // Action: compose ClientHello, verify ticket-specific binders, and exercise identity selection, expiry, early-data, and fallback cases.
    // Expected: preserve identity-to-ticket mapping and clear PSK state whenever resumption is declined.
    _test_case.begin("TLS 1.3 client offers multiple cached tickets with independent binders");

    const binary_t identity1 = {0xa1, 0x01};
    const binary_t identity2 = {0xa2, 0x02};
    const binary_t psk1(32, 0x11);
    const binary_t psk2(32, 0x22);
    const binary_t identity3 = {0xa3, 0x03};
    const binary_t psk3(48, 0x33);
    uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());

    auto configure = [&](tls_session& session) {
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        session.get_keyvalue().set(session_tls_version, tls1_3);
        session.get_keyvalue().set(session_handshake_finished, 1);
        session.update_session_status(session_status_server_finished);
        session.update_session_status(session_status_client_finished);
        session.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
        session.get_session_info(from_server).set_status(tls_handshake_type_t::finished);

        openssl_digest digest;
        binary_t empty;
        binary_t empty_hash;
        return_t ret = digest.digest("sha256", empty, empty_hash);
        _test_case.test(ret, __FUNCTION__, "prepare the empty transcript hash for each ticket binder");
        protection.get_secrets().assign(tls_secret_t::empty_hash, empty_hash);
    };

    tls13_resumption_ticket ticket1;
    ticket1.identity = identity1;
    ticket1.nonce = {0x00, 0x01};
    ticket1.psk = psk1;
    ticket1.lifetime = 3600;
    ticket1.age_add = 0x10203040;
    ticket1.timestamp = now_ms - 20;
    ticket1.version = tls1_3;
    ticket1.cipher_suite = 0x1301;
    ticket1.max_early_data_size = 4096;

    tls13_resumption_ticket ticket2;
    ticket2.identity = identity2;
    ticket2.nonce = {0x00, 0x02};
    ticket2.psk = psk2;
    ticket2.lifetime = 3600;
    ticket2.age_add = 0x50607080;
    ticket2.timestamp = now_ms - 35;
    ticket2.version = tls1_3;
    // 0x1303 uses the same SHA-256 hash as 0x1301. A ticket issued
    // under either suite can therefore share this ClientHello binder hash.
    ticket2.cipher_suite = 0x1303;

    tls13_resumption_ticket ticket3;
    ticket3.identity = identity3;
    ticket3.nonce = {0x00, 0x03};
    ticket3.psk = psk3;
    ticket3.lifetime = 3600;
    ticket3.age_add = 0x90a0b0c0;
    ticket3.timestamp = now_ms - 45;
    ticket3.version = tls1_3;
    // 0x1302 uses SHA-384; its binder is independent of the SHA-256 binders.
    ticket3.cipher_suite = 0x1302;

    tls_session client;
    configure(client);
    client.get_tls_protection().set_cipher_suite(0);
    client.store_resumption_ticket(ticket1);
    client.store_resumption_ticket(ticket2);
    client.store_resumption_ticket(ticket3);

    // Use the same composer path as production ClientHello construction. The
    // composer registers supported_groups, key_share, PSK modes, and the
    // supported_versions extension before the PSK offer is attached by the hook.
    tls_handshake* client_hello = nullptr;
    return_t ret = tls_composer::construct_client_hello(&client_hello, &client, [](tls_handshake* handshake, tls_direction_t) -> return_t {
        handshake->get_extensions().add(tls_extension_type_t::early_data, from_client, handshake, nullptr);
        handshake->get_extensions().add(tls_extension_type_t::pre_shared_key, from_client, handshake, nullptr);
        return errorcode_t::success;
    });
    _test_case.test(ret, __FUNCTION__, "construct ClientHello through the TLS composer");
    if ((errorcode_t::success != ret) || (nullptr == client_hello)) {
        return;
    }
    auto& client_protection_context = client.get_tls_protection().get_protection_context();
    _test_case.assert(tls_group_t::unknown != client_protection_context.get0_supported_group(), __FUNCTION__,
                      "retain the composed supported_groups offer in the client context");
    _test_case.assert(tls_group_t::unknown != client_protection_context.get0_keyshare_group(), __FUNCTION__, "retain the composed key_share offer in the client context");

    tls_record_handshake record(&client);
    record << client_hello;
    binary_t wire;
    ret = record.write(from_client, wire);
    _test_case.test(ret, __FUNCTION__, "serialize ClientHello with two cached resumption tickets");
    _test_case.assert(0 == client.get_tls_protection().get_cipher_suite(), __FUNCTION__,
                      "keep the negotiated connection suite unset while deriving identity-zero early keys");
    if (errorcode_t::success != ret) {
        return;
    }

    size_t extension_block = 5 + 4 + 2 + 32;
    extension_block += 1 + wire[extension_block];
    uint16 cipher_suites_size = (static_cast<uint16>(wire[extension_block]) << 8) | wire[extension_block + 1];
    extension_block += 2 + cipher_suites_size;
    extension_block += 1 + wire[extension_block];
    uint16 extensions_size = (static_cast<uint16>(wire[extension_block]) << 8) | wire[extension_block + 1];
    size_t extension_pos = extension_block + 2;
    size_t extensions_end = extension_pos + extensions_size;
    size_t psk_offset = wire.size();
    bool key_share_present = false;
    while (extension_pos + 4 <= extensions_end) {
        uint16 extension_type = (static_cast<uint16>(wire[extension_pos]) << 8) | wire[extension_pos + 1];
        uint16 extension_size = (static_cast<uint16>(wire[extension_pos + 2]) << 8) | wire[extension_pos + 3];
        if (static_cast<uint16>(tls_extension_type_t::key_share) == extension_type) {
            key_share_present = true;
        }
        if (static_cast<uint16>(tls_extension_type_t::pre_shared_key) == extension_type) {
            psk_offset = extension_pos;
            break;
        }
        extension_pos += 4 + extension_size;
    }
    _test_case.assert(key_share_present, __FUNCTION__, "serialize the ClientHello key_share extension through the composer");
    _test_case.assert(psk_offset < wire.size(), __FUNCTION__, "locate the serialized pre_shared_key extension");
    if (psk_offset >= wire.size()) {
        return;
    }

    size_t pos = psk_offset + 4;
    uint16 identities_length = (static_cast<uint16>(wire[pos]) << 8) | wire[pos + 1];
    pos += 2;
    size_t identities_end = pos + identities_length;
    size_t identity_count = 0;
    while (pos + 2 <= identities_end) {
        uint16 identity_length = (static_cast<uint16>(wire[pos]) << 8) | wire[pos + 1];
        pos += 2 + identity_length + 4;
        ++identity_count;
    }
    _test_case.assert(3 == identity_count, __FUNCTION__, "offer all cached tickets with their respective hash algorithms");

    uint16 binders_length = (static_cast<uint16>(wire[pos]) << 8) | wire[pos + 1];
    pos += 2;
    size_t first_binder_value_offset = pos + 1;
    size_t binders_end = pos + binders_length;
    size_t binder_count = 0;
    std::vector<uint8> binder_lengths;
    while (pos < binders_end) {
        uint8 binder_length = wire[pos++];
        bool nonzero = false;
        for (size_t i = 0; i < binder_length && pos + i < binders_end; ++i) {
            nonzero = nonzero || (0 != wire[pos + i]);
        }
        _test_case.assert(nonzero, __FUNCTION__, "compute a nonzero binder for each offered ticket");
        binder_lengths.emplace_back(binder_length);
        pos += binder_length;
        ++binder_count;
    }
    _test_case.assert(3 == binder_count, __FUNCTION__, "emit one binder for each offered identity");
    _test_case.assert((binder_lengths.size() == 3) && (32 == binder_lengths[0]) && (32 == binder_lengths[1]) && (48 == binder_lengths[2]), __FUNCTION__,
                      "encode SHA-256 and SHA-384 binder entries with their own digest lengths");
    _test_case.assert(pos == binders_end, __FUNCTION__, "consume the complete binders vector");

    // 0-RTT traffic keys must use the first PSK identity on the wire. The
    // session may contain several cached tickets, and its prior
    // resumption_early value is not a reliable substitute for identity zero.
    binary_t expected_first_early_secret;
    ret = client.get_tls_protection().calc_resumption_early_secret(psk1, hash_algorithm_t::sha2_256, expected_first_early_secret);
    _test_case.test(ret, __FUNCTION__, "derive the first offered ticket's Early Secret");
    if (errorcode_t::success == ret) {
        _test_case.assert(expected_first_early_secret == client.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early), __FUNCTION__,
                          "retain identity zero's Early Secret for 0-RTT traffic-key derivation");
    }

    // A server that knows only identity zero must derive the same early
    // traffic secret and record keys as the client before EncryptedExtensions.
    tls_session early_server;
    configure(early_server);
    early_server.get_tls_protection().set_cipher_suite(0);
    early_server.store_resumption_ticket(ticket1);
    tls_records early_server_records;
    binary_t early_server_wire = wire;
    ret = early_server_records.read(&early_server, from_client, early_server_wire);
    _test_case.test(ret, __FUNCTION__, "parse the multi-ticket ClientHello using the first cached ticket");
    if (errorcode_t::success == ret) {
        _test_case.assert(0 == early_server.get_tls_protection().get_cipher_suite(), __FUNCTION__,
                          "keep the server connection suite unset before ServerHello negotiation");
        const auto& client_secrets = client.get_tls_protection().get_secrets();
        const auto& server_secrets = early_server.get_tls_protection().get_secrets();
        _test_case.assert(client_secrets.get(tls_secret_t::resumption_early) == server_secrets.get(tls_secret_t::resumption_early), __FUNCTION__,
                          "derive the same Early Secret from wire identity zero");
        _test_case.assert(client_secrets.get(tls_secret_t::c_e_traffic) == server_secrets.get(tls_secret_t::c_e_traffic), __FUNCTION__,
                          "derive matching client early traffic secrets");
        _test_case.assert(client_secrets.get(tls_secret_t::c_e_traffic_key) == server_secrets.get(tls_secret_t::c_e_traffic_key), __FUNCTION__,
                          "derive matching client early traffic keys");
        _test_case.assert(client_secrets.get(tls_secret_t::c_e_traffic_iv) == server_secrets.get(tls_secret_t::c_e_traffic_iv), __FUNCTION__,
                          "derive matching client early traffic IVs");
    }

    {
        tls_session hrr_client;
        configure(hrr_client);
        hrr_client.get_tls_protection().set_cipher_suite(0x1302);
        hrr_client.get_tls_protection().set_flow(tls_flow_t::hello_retry_request);
        hrr_client.store_resumption_ticket(ticket1);
        hrr_client.store_resumption_ticket(ticket2);
        hrr_client.store_resumption_ticket(ticket3);

        tls_handshake_client_hello hrr_hello(&hrr_client);
        hrr_hello.add_ciphersuite(0x1301);
        hrr_hello.add_ciphersuite(0x1302);
        hrr_hello.add_ciphersuite(0x1303);
        tls_extension_client_psk hrr_psk(&hrr_hello);
        binary_t hrr_wire;
        return_t hrr_ret = hrr_psk.write(from_client, hrr_wire);
        _test_case.test(hrr_ret, __FUNCTION__, "compose ClientHello2 PSKs using the HRR-selected cipher-suite hash");
        if (errorcode_t::success == hrr_ret) {
            _test_case.assert(1 == hrr_psk.get_identity_count(), __FUNCTION__, "omit SHA-256 PSKs after the server selected SHA-384 in HRR");
            auto hrr_tickets = hrr_client.get_offered_resumption_tickets();
            _test_case.assert((hrr_tickets.size() == 1) && (hrr_tickets.front().identity == identity3), __FUNCTION__,
                              "retain only the SHA-384 ticket compatible with the HRR-selected suite");
        }
    }

    test_tls13_psk_offer_omits_hash_incompatible_ticket(ticket1, ticket3, configure);

    // The server knows only the second identity. It must verify binder index 1
    // with that ticket's PSK rather than reusing the first ticket's PSK.
    tls_session server;
    configure(server);
    server.get_tls_protection().set_cipher_suite(0);
    server.store_resumption_ticket(ticket2);
    tls_records records;
    binary_t server_wire = wire;
    if (first_binder_value_offset < server_wire.size()) {
        server_wire[first_binder_value_offset] ^= 0xff;
    }
    ret = records.read(&server, from_client, server_wire);
    _test_case.test(ret, __FUNCTION__, "ignore the unknown first identity and verify only the selected second identity's binder");
    _test_case.assert(0 == server.get_tls_protection().get_cipher_suite(), __FUNCTION__,
                      "keep the negotiated connection suite unset while retaining selected-ticket hash metadata");
    if (errorcode_t::success != ret) {
        return;
    }

    // ClientHello parsing and server negotiation are separate handshake phases.
    // At this point the server has processed the PSK offer and verified its binder,
    // but the composer has not yet run protection.negotiate()/select_from().
    binary_t expected_early_secret;
    return_t early_ret = server.get_tls_protection().calc_resumption_early_secret(psk2, hash_algorithm_t::sha2_256, expected_early_secret);
    _test_case.test(early_ret, __FUNCTION__, "derive early secret from the selected ticket PSK");
    _test_case.assert(expected_early_secret == server.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early), __FUNCTION__,
                      "select the PSK associated with the matching second identity");
    _test_case.assert(tls_flow_t::zero_rtt == server.get_tls_protection().get_flow(), __FUNCTION__, "retain the resumption flow after verifying the matching binder");
    _test_case.assert(0 == server.get_session_info(from_server).get_keyvalue().get(session_early_data_limit), __FUNCTION__,
                      "do not accept early data when the selected PSK is not the first offered identity");

    {
        tls_session unknown_server;
        configure(unknown_server);
        unknown_server.get_tls_protection().set_cipher_suite(0);
        tls_records unknown_records;
        return_t unknown_ret = unknown_records.read(&unknown_server, from_client, wire);
        _test_case.test(unknown_ret, __FUNCTION__, "ignore all unknown PSK identities and continue with a full handshake");
        if (errorcode_t::success == unknown_ret) {
            _test_case.assert(tls_flow_t::one_rtt == unknown_server.get_tls_protection().get_flow(), __FUNCTION__,
                              "fall back to the non-PSK handshake when no offered identity is acceptable");
            _test_case.assert(unknown_server.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early).empty(), __FUNCTION__,
                              "do not retain an unknown PSK as the resumption early secret");
        }
    }

    test_tls13_psk_offer_verifies_sha384_binder(wire, ticket3, configure);

    test_tls13_psk_offer_ticket_age_mismatch(wire, ticket1, now_ms, configure);

    test_tls13_psk_offer_retires_expired_earlier_identity(wire, ticket1, ticket2, identity2, now_ms, configure);

    test_tls13_psk_offer_declines_incompatible_ticket_hash(wire, ticket1, configure);

    test_tls13_psk_offer_hrr_declines_incompatible_ticket_hash(wire, ticket1, configure);

    test_tls13_psk_offer_clears_state_on_suite_failure(wire, ticket1, configure);

    test_tls13_psk_offer_client_restores_selected_ticket_psk(server, client, psk2);

    test_tls13_psk_offer_rejects_mismatched_server_identity(wire, ticket2, configure);
}

static void test_tls13_psk_hrr_filtered_identity_uses_clienthello2_index() {
    // Scenario: an expired SHA-256 ticket precedes a valid SHA-384 ticket in ClientHello1.
    // Action: the server retires the expired ticket, requests HRR with SHA-384, then parses the filtered ClientHello2.
    // Expected: selected_identity is index 1 in ClientHello1 and index 0 in ClientHello2 and final ServerHello.
    _test_case.begin("TLS 1.3 HRR selected_identity follows filtered ClientHello2 order");

    openssl_digest digest;
    binary_t empty;
    binary_t empty_hash;
    return_t ret = digest.digest("sha256", empty, empty_hash);
    _test_case.test(ret, __FUNCTION__, "prepare the empty transcript hash");
    if (errorcode_t::success != ret) {
        return;
    }

    const uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    const binary_t identity_sha256 = {0xa1, 0x01};
    const binary_t identity_sha384 = {0xa3, 0x03};

    tls13_resumption_ticket client_sha256;
    client_sha256.identity = identity_sha256;
    client_sha256.psk = binary_t(32, 0x11);
    client_sha256.version = static_cast<uint16>(tls1_3);
    client_sha256.cipher_suite = 0x1301;
    client_sha256.lifetime = 3600;
    client_sha256.age_add = 0x10203040;
    client_sha256.timestamp = now_ms - 20;

    tls13_resumption_ticket sha384;
    sha384.identity = identity_sha384;
    sha384.psk = binary_t(48, 0x33);
    sha384.version = static_cast<uint16>(tls1_3);
    sha384.cipher_suite = 0x1302;
    sha384.lifetime = 3600;
    sha384.age_add = 0x50607080;
    sha384.timestamp = now_ms - 45;

    auto configure = [&](tls_session& session) -> void {
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        protection.get_secrets().assign(tls_secret_t::empty_hash, empty_hash);
        session.get_keyvalue().set(session_tls_version, tls1_3);
    };

    tls_session client;
    tls_session server;
    configure(client);
    configure(server);
    client.get_tls_protection().set_cipher_suite(0);
    client.get_tls_protection().set_flow(tls_flow_t::zero_rtt);
    server.get_tls_protection().set_cipher_suite(0);

    // The client still considers both tickets valid. The server has independently
    // expired the first record, so it must skip its binder and retire that cache entry.
    client.store_resumption_ticket(client_sha256);
    client.store_resumption_ticket(sha384);
    tls13_resumption_ticket expired_server_sha256 = client_sha256;
    expired_server_sha256.timestamp = now_ms - (static_cast<uint64>(expired_server_sha256.lifetime) * 1000 + 1);
    server.store_resumption_ticket(expired_server_sha256);
    server.store_resumption_ticket(sha384);
    auto& server_secrets = server.get_tls_protection().get_secrets();
    server_secrets.assign(tls_secret_t::new_session_ticket, expired_server_sha256.identity);
    auto& server_ticket_state = server.get_session_info(from_server).get_keyvalue();
    server_ticket_state.set(session_ticket_lifetime, expired_server_sha256.lifetime);
    server_ticket_state.set(session_ticket_age_add, expired_server_sha256.age_add);
    server_ticket_state.set(session_ticket_timestamp, expired_server_sha256.timestamp);

    const binary_t client_random(32, 0x42);
    auto client_hello1 = new tls_handshake_client_hello(&client);
    client_hello1->set_random(client_random);
    client_hello1->add_ciphersuite(0x1301);
    client_hello1->add_ciphersuite(0x1302);
    auto versions1 = new tls_extension_client_supported_versions(client_hello1);
    versions1->add(tls1_3);
    client_hello1->get_extensions().add(versions1);
    auto groups1 = new tls_extension_supported_groups(client_hello1);
    groups1->add("x25519");
    client_hello1->get_extensions().add(groups1);
    auto modes1 = new tls_extension_psk_key_exchange_modes(client_hello1);
    modes1->add(1);  // psk_dhe_ke
    client_hello1->get_extensions().add(modes1);
    client_hello1->get_extensions().add(new tls_extension_client_psk(client_hello1));

    tls_record_handshake client_hello1_record(&client);
    client_hello1_record << client_hello1;
    binary_t client_hello1_wire;
    ret = client_hello1_record.write(from_client, client_hello1_wire);
    _test_case.test(ret, __FUNCTION__, "write ClientHello1 with SHA-256 then SHA-384 identities");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records server_client_hello1_records;
    ret = server_client_hello1_records.read(&server, from_client, client_hello1_wire);
    _test_case.test(ret, __FUNCTION__, "verify the later SHA-384 binder while skipping the expired first ticket");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                      "record identity one while ClientHello1 still contains both identities");
    auto server_tickets_after_client_hello1 = server.get_resumption_tickets();
    _test_case.assert((1 == server_tickets_after_client_hello1.size()) && (identity_sha384 == server_tickets_after_client_hello1.front().identity), __FUNCTION__,
                      "retire the expired SHA-256 cache entry after ClientHello1 validation");

    // Model a concurrent cache update after ClientHello1: this expired SHA-256
    // record was never offered, and HRR filtering will not put it in ClientHello2.
    // The server must still sweep it from the cache while parsing ClientHello2.
    tls13_resumption_ticket unoffered_expired = expired_server_sha256;
    unoffered_expired.identity = {0xa2, 0x02};
    server.store_resumption_ticket(unoffered_expired);

    const tls_group_t retry_group = static_cast<tls_group_t>(tls_advisor::get_instance()->valueof_group("x25519"));
    server.get_keyvalue().set(session_conf_enforce_key_share_group, t_underlying(retry_group));
    auto hello_retry_request = new tls_handshake_server_hello(&server);
    const binary_t hrr_random = {0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
                                 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};
    hello_retry_request->set_random(hrr_random);
    ret = hello_retry_request->set_cipher_suite(0x1302);
    _test_case.test(ret, __FUNCTION__, "select SHA-384 in HelloRetryRequest");
    if (errorcode_t::success != ret) {
        hello_retry_request->release();
        return;
    }
    auto hrr_versions = new tls_extension_server_supported_versions(hello_retry_request);
    hrr_versions->set(tls1_3);
    hello_retry_request->get_extensions().add(hrr_versions);
    auto hrr_key_share = new tls_extension_server_key_share(hello_retry_request);
    ret = hrr_key_share->add_keyshare();
    _test_case.test(ret, __FUNCTION__, "request the x25519 key share in HelloRetryRequest");
    if (errorcode_t::success != ret) {
        hrr_key_share->release();
        hello_retry_request->release();
        return;
    }
    hello_retry_request->get_extensions().add(hrr_key_share);

    tls_record_handshake hrr_record(&server);
    hrr_record << hello_retry_request;
    binary_t hrr_wire;
    ret = hrr_record.write(from_server, hrr_wire);
    _test_case.test(ret, __FUNCTION__, "write HelloRetryRequest");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records client_hrr_records;
    ret = client_hrr_records.read(&client, from_server, hrr_wire);
    _test_case.test(ret, __FUNCTION__, "process HelloRetryRequest on the client");
    if (errorcode_t::success != ret) {
        return;
    }

    auto client_hello2 = new tls_handshake_client_hello(&client);
    client_hello2->set_random(client_random);
    client_hello2->add_ciphersuite(0x1301);
    client_hello2->add_ciphersuite(0x1302);
    auto versions2 = new tls_extension_client_supported_versions(client_hello2);
    versions2->add(tls1_3);
    client_hello2->get_extensions().add(versions2);
    auto groups2 = new tls_extension_supported_groups(client_hello2);
    groups2->add("x25519");
    client_hello2->get_extensions().add(groups2);
    auto key_share2 = new tls_extension_client_key_share(client_hello2);
    ret = key_share2->add(retry_group);
    _test_case.test(ret, __FUNCTION__, "add the key share requested by HelloRetryRequest");
    if (errorcode_t::success != ret) {
        key_share2->release();
        client_hello2->release();
        return;
    }
    client_hello2->get_extensions().add(key_share2);
    auto modes2 = new tls_extension_psk_key_exchange_modes(client_hello2);
    modes2->add(1);  // psk_dhe_ke
    client_hello2->get_extensions().add(modes2);
    auto client_psk2 = new tls_extension_client_psk(client_hello2);
    client_hello2->get_extensions().add(client_psk2);

    tls_record_handshake client_hello2_record(&client);
    client_hello2_record << client_hello2;
    binary_t client_hello2_wire;
    ret = client_hello2_record.write(from_client, client_hello2_wire);
    _test_case.test(ret, __FUNCTION__, "write ClientHello2 with the HRR-compatible PSK subset");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == client_psk2->get_identity_count(), __FUNCTION__, "filter ClientHello2 down to one SHA-384 identity");
    _test_case.assert((1 == client_psk2->get_identities().size()) && (identity_sha384 == client_psk2->get_identities().front()), __FUNCTION__,
                      "retain the SHA-384 identity as the only ClientHello2 offer");

    tls_records server_client_hello2_records;
    ret = server_client_hello2_records.read(&server, from_client, client_hello2_wire);
    _test_case.test(ret, __FUNCTION__, "verify the ClientHello2 binder against the HRR transcript");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                      "select identity zero because selected_identity indexes ClientHello2, not ClientHello1 or the cache");
    _test_case.assert(1 == server.get_keyvalue().get(session_client_psk_identity_count), __FUNCTION__, "record the one identity actually offered in ClientHello2");
    _test_case.assert(48 == server.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early).size(), __FUNCTION__,
                      "derive the server Early Secret from the surviving SHA-384 PSK");
    auto server_tickets_after_client_hello2 = server.get_resumption_tickets();
    _test_case.assert((1 == server_tickets_after_client_hello2.size()) && (identity_sha384 == server_tickets_after_client_hello2.front().identity), __FUNCTION__,
                      "retire the expired cache entry that was absent from ClientHello2");

    auto server_hello = new tls_handshake_server_hello(&server);
    ret = server_hello->set_cipher_suite(0x1302);
    _test_case.test(ret, __FUNCTION__, "select the HRR-fixed SHA-384 cipher suite in the final ServerHello");
    if (errorcode_t::success != ret) {
        server_hello->release();
        return;
    }
    auto server_versions = new tls_extension_server_supported_versions(server_hello);
    server_versions->set(tls1_3);
    server_hello->get_extensions().add(server_versions);
    auto server_key_share = new tls_extension_server_key_share(server_hello);
    server_key_share->clear();
    ret = server_key_share->add_keyshare();
    _test_case.test(ret, __FUNCTION__, "create the final ServerHello key share for ClientHello2");
    if (errorcode_t::success != ret) {
        server_key_share->release();
        server_hello->release();
        return;
    }
    server_hello->get_extensions().add(server_key_share);
    auto selected_psk = new tls_extension_server_psk(server_hello);
    selected_psk->set_selected_identity(0);
    server_hello->get_extensions().add(selected_psk);

    tls_record_handshake server_hello_record(&server);
    server_hello_record << server_hello;
    binary_t server_hello_wire;
    ret = server_hello_record.write(from_server, server_hello_wire);
    _test_case.test(ret, __FUNCTION__, "serialize ServerHello selecting ClientHello2 identity zero");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records client_server_hello_records;
    ret = client_server_hello_records.read(&client, from_server, server_hello_wire);
    _test_case.test(ret, __FUNCTION__, "accept the ServerHello selected_identity from the filtered ClientHello2");
    if (errorcode_t::success == ret) {
        _test_case.assert(0 == client.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__, "commit selected_identity zero on the client");
        binary_t expected_early_secret;
        return_t expected_ret = client.get_tls_protection().calc_resumption_early_secret(sha384.psk, hash_algorithm_t::sha2_384, expected_early_secret);
        _test_case.test(expected_ret, __FUNCTION__, "derive the expected SHA-384 Early Secret");
        if (errorcode_t::success == expected_ret) {
            _test_case.assert(expected_early_secret == client.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early), __FUNCTION__,
                              "restore the SHA-384 PSK associated with ClientHello2 identity zero");
        }
    }
}

void testcase_gpt_psk_offer_ticket_selection() {
    testcase_gpt_psk_offer_selected_identity();
    test_tls13_client_multiple_ticket_psk_offer();
    test_tls13_psk_hrr_filtered_identity_uses_clienthello2_index();
}
