/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_hrr_binder_flow_rejections.cpp
 * @author GPT
 * @desc   TLS 1.3 HRR/PSK retry-continuity rejection and cleanup scenarios.
 */

#include <functional>
#include <set>

#include "testcase_gpt_common.hpp"
#include "testcase_gpt_psk_hrr_binder_flow_helpers.hpp"

template <typename ConfigureResumption>
static void test_tls13_second_hrr_rejected(const binary_t& client_hello1_wire, const binary_t& hrr_wire, const binary_t& client_hello2_wire,
                                           ConfigureResumption configure_resumption) {
    // Scenario: reject a second HelloRetryRequest after ClientHello2.
    // Action: process ClientHello1, the first HRR and ClientHello2, then inject another HRR.
    // Expected: reject the second HRR with one fatal unexpected_message.
    _test_case.begin("TLS 1.3 rejects a second HelloRetryRequest after ClientHello2");
    return_t ret = errorcode_t::success;
    // Rebuild the complete retry exchange in an independent client and ensure
    // a second HRR is rejected after ClientHello2 has restored the client cursor.
    tls_session second_hrr_client;
    configure_resumption(second_hrr_client);
    tls_records second_hrr_clienthello1_records;
    ret = second_hrr_clienthello1_records.read(&second_hrr_client, from_client, client_hello1_wire);
    _test_case.test(ret, __FUNCTION__, "prepare an independent client for the second-HRR rejection test");
    if (errorcode_t::success != ret) {
        return;
    }
    tls_records second_hrr_first_retry_records;
    ret = second_hrr_first_retry_records.read(&second_hrr_client, from_server, hrr_wire);
    _test_case.test(ret, __FUNCTION__, "process the first HelloRetryRequest in the independent client");
    if (errorcode_t::success != ret) {
        return;
    }
    tls_records second_hrr_clienthello2_records;
    ret = second_hrr_clienthello2_records.read(&second_hrr_client, from_client, client_hello2_wire);
    _test_case.test(ret, __FUNCTION__, "process ClientHello2 before injecting a second HelloRetryRequest");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(tls_handshake_type_t::client_hello == second_hrr_client.get_session_info(from_client).get_status(), __FUNCTION__,
                      "position the client handshake cursor at ClientHello2 before the second HRR");
    tls_records second_hrr_records;
    ret = second_hrr_records.read(&second_hrr_client, from_server, hrr_wire);
    _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject a second HelloRetryRequest in the same connection");
    size_t second_hrr_unexpected_message_count = test_count_fatal_alert(second_hrr_client, from_server, tls_alertdesc_t::unexpected_message);
    _test_case.assert(1 == second_hrr_unexpected_message_count, __FUNCTION__, "report fatal unexpected_message for a second HelloRetryRequest");
}

template <typename ConfigureResumption>
static void test_tls13_hrr_rejects_out_of_range_selected_identity(const binary_t& client_hello1_wire, const binary_t& hrr_wire, const binary_t& client_hello2_wire,
                                                                  const binary_t& selected_server_hello_wire, const binary_t& hrr_random,
                                                                  ConfigureResumption configure_resumption) {
    // Scenario: reject an out-of-range selected_identity after a real HRR exchange.
    // Action: replay ClientHello1, HRR and ClientHello2 on independent sessions before injecting an invalid selection.
    // Expected: reject the invalid ServerHello with fatal illegal_parameter and preserve failure cleanup.
    _test_case.begin("TLS 1.3 rejects an out-of-range selected_identity after HRR");
    return_t ret = errorcode_t::success;
    auto tlsadvisor = tls_advisor::get_instance();
    // Rebuild the same ClientHello1-HRR-ClientHello2 state in an independent
    // client session. The successful ServerHello above advances the original
    // client's handshake cursor to ServerHello, so reusing it would correctly
    // trigger unexpected_message before selected_identity can be validated.
    tls_session invalid_selected_client;
    configure_resumption(invalid_selected_client);

    tls_records invalid_clienthello1_records;
    ret = invalid_clienthello1_records.read(&invalid_selected_client, from_client, client_hello1_wire);
    _test_case.test(ret, __FUNCTION__, "replay ClientHello1 for the independent selected_identity test session");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records invalid_hrr_records;
    ret = invalid_hrr_records.read(&invalid_selected_client, from_server, hrr_wire);
    _test_case.test(ret, __FUNCTION__, "replay HelloRetryRequest for the independent selected_identity test session");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records invalid_clienthello2_records;
    ret = invalid_clienthello2_records.read(&invalid_selected_client, from_client, client_hello2_wire);
    _test_case.test(ret, __FUNCTION__, "replay ClientHello2 for the independent selected_identity test session");
    if (errorcode_t::success != ret) {
        return;
    }

    _test_case.assert(tls_handshake_type_t::client_hello == invalid_selected_client.get_session_info(from_client).get_status(), __FUNCTION__,
                      "keep the peer handshake cursor at ClientHello2 before parsing ServerHello");
    _test_case.assert(1 == invalid_selected_client.get_keyvalue().get(session_client_psk_identity_count), __FUNCTION__,
                      "retain the single PSK identity offered in ClientHello2");

    binary_t invalid_selected_server_hello_wire = selected_server_hello_wire;
    invalid_selected_server_hello_wire.back() = 0x01;
    // The source is a complete TLS record, so parse it through the record
    // layer. Calling the handshake parser directly would incorrectly feed
    // the five-byte TLS record header as the handshake message header.
    tls_records invalid_selected_server_hello_records;
    ret = invalid_selected_server_hello_records.read(&invalid_selected_client, from_server, invalid_selected_server_hello_wire);
    _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject selected_identity one when the real post-HRR ClientHello2 offered only one identity");
    std::set<tls_alertdesc_t> selected_identity_alerts;
    size_t selected_identity_alert_count = test_collect_fatal_alerts(invalid_selected_client, from_server, selected_identity_alerts);
    _test_case.assert(1 == selected_identity_alert_count, __FUNCTION__, "queue exactly one fatal alert for an out-of-range post-HRR selected_identity");
    _test_case.assert(selected_identity_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}, __FUNCTION__,
                      "report fatal illegal_parameter, not unexpected_message, for an out-of-range post-HRR selected_identity");
    auto& invalid_selected_secrets = invalid_selected_client.get_tls_protection().get_secrets();
    _test_case.assert(invalid_selected_secrets.get(tls_secret_t::resumption_early).empty(), __FUNCTION__,
                      "clear the provisional PSK Early Secret after invalid ServerHello selected_identity");
    _test_case.assert(invalid_selected_secrets.get(tls_secret_t::resumption_binder_key).empty(), __FUNCTION__,
                      "clear the provisional PSK binder key after invalid ServerHello selected_identity");
    _test_case.assert(0 == invalid_selected_client.get_keyvalue().get(session_server_psk_ticket_cipher_suite), __FUNCTION__,
                      "clear the provisional ticket cipher suite after invalid ServerHello selected_identity");
    _test_case.assert(0xffff == invalid_selected_client.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                      "leave no selected identity after invalid ServerHello selected_identity");
    _test_case.assert(0xffff == invalid_selected_client.get_keyvalue().get(session_server_psk_key_exchange_mode), __FUNCTION__,
                      "leave no selected key-exchange mode after invalid ServerHello selected_identity");
    _test_case.assert(invalid_selected_client.get_early_data_ticket().identity.empty(), __FUNCTION__,
                      "clear the provisional early-data ticket after invalid ServerHello selected_identity");
    _test_case.assert(invalid_selected_client.get_offered_resumption_tickets().empty(), __FUNCTION__,
                      "discard the offered-ticket snapshot after invalid ServerHello selected_identity");

    binary_t tampered = client_hello2_wire;
    tampered.back() ^= 0x01;
    tls_session rejecting_server;
    configure_resumption(rejecting_server);
    rejecting_server.get_keyvalue().set(session_conf_enforce_key_share_group, static_cast<uint16>(tlsadvisor->valueof_group("x25519")));
    tls_records rejecting_clienthello1_records;
    ret = rejecting_clienthello1_records.read(&rejecting_server, from_client, client_hello1_wire);
    _test_case.test(ret, __FUNCTION__, "prepare a separate server with the same ClientHello1 transcript");
    if (errorcode_t::success != ret) {
        return;
    }

    // Reproduce the HRR on the rejecting server so its transcript is identical.
    auto rejecting_server_hello = new tls_handshake_server_hello(&rejecting_server);
    rejecting_server_hello->set_random(hrr_random);
    ret = rejecting_server_hello->set_cipher_suite(0x1301);
    if (errorcode_t::success != ret) {
        rejecting_server_hello->release();
        return;
    }
    auto rejecting_versions = new tls_extension_server_supported_versions(rejecting_server_hello);
    rejecting_versions->set(tls1_3);
    rejecting_server_hello->get_extensions().add(rejecting_versions);
    auto rejecting_key_share = new tls_extension_server_key_share(rejecting_server_hello);
    ret = rejecting_key_share->add_keyshare();
    if (errorcode_t::success != ret) {
        rejecting_server_hello->release();
        return;
    }
    rejecting_server_hello->get_extensions().add(rejecting_key_share);
    tls_record_handshake rejecting_hrr_record(&rejecting_server);
    rejecting_hrr_record << rejecting_server_hello;
    binary_t rejecting_hrr_wire;
    ret = rejecting_hrr_record.write(from_server, rejecting_hrr_wire);
    _test_case.test(ret, __FUNCTION__, "recreate HRR before checking a modified ClientHello2 binder");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records rejecting_clienthello2_records;
    ret = rejecting_clienthello2_records.read(&rejecting_server, from_client, tampered);
    _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject a ClientHello2 with a modified PSK binder");

    size_t decrypt_error_count = test_count_fatal_alert(rejecting_server, from_client, tls_alertdesc_t::decrypt_error);
    _test_case.assert(1 == decrypt_error_count, __FUNCTION__, "report decrypt_error for a modified ClientHello2 binder");
    auto& rejecting_secrets = rejecting_server.get_tls_protection().get_secrets();
    _test_case.assert(rejecting_secrets.get(tls_secret_t::resumption_early).empty(), __FUNCTION__,
                      "clear the provisional PSK Early Secret after ClientHello2 binder failure");
    _test_case.assert(rejecting_secrets.get(tls_secret_t::resumption_binder_key).empty(), __FUNCTION__,
                      "clear the provisional PSK binder key after ClientHello2 binder failure");
    _test_case.assert(rejecting_secrets.get(tls_secret_t::resumption_finished_key).empty(), __FUNCTION__,
                      "clear the provisional PSK Finished key after ClientHello2 binder failure");
    _test_case.assert(0 == rejecting_server.get_keyvalue().get(session_server_psk_ticket_cipher_suite), __FUNCTION__,
                      "clear the provisional ticket cipher suite after ClientHello2 binder failure");
    _test_case.assert(0xffff == rejecting_server.get_keyvalue().get(session_server_psk_key_exchange_mode), __FUNCTION__,
                      "leave the PSK key-exchange mode unselected after ClientHello2 binder failure");
    _test_case.assert(rejecting_server.get_early_data_ticket().identity.empty(), __FUNCTION__,
                      "clear the provisional early-data ticket after ClientHello2 binder failure");
}

template <typename PrepareRetryServer, typename ConfigureResumption>
static void test_tls13_hrr_rejects_changed_psk_modes(const binary_t& client_hello1_wire, PrepareRetryServer prepare_retry_server,
                                                     ConfigureResumption configure_resumption) {
    // Scenario: TLS 1.3 rejects changed psk_key_exchange_modes in ClientHello2 after HRR.
    // Action: construct a correctly rebound ClientHello2 that changes psk_dhe_ke to psk_ke.
    // Expected: reject the changed mode with one fatal illegal_parameter.
    _test_case.begin("TLS 1.3 rejects changed psk_key_exchange_modes in ClientHello2 after HRR");
    return_t ret = errorcode_t::success;
    // psk_key_exchange_modes is not a permitted ClientHello2 change. Build a
    // correctly rebound ClientHello2 with a changed mode so the server reaches
    // the continuity check rather than failing binder verification first.
    tls_session changed_mode_server;
    binary_t changed_mode_hrr;
    ret = prepare_retry_server(changed_mode_server, changed_mode_hrr);
    _test_case.test(ret, __FUNCTION__, "prepare an independent server for the ClientHello2 PSK mode consistency check");
    if (errorcode_t::success == ret) {
        tls_session changed_mode_client;
        configure_resumption(changed_mode_client);
        tls_records changed_mode_clienthello1_records;
        ret = changed_mode_clienthello1_records.read(&changed_mode_client, from_client, client_hello1_wire);
        _test_case.test(ret, __FUNCTION__, "restore the client state before constructing a changed-mode ClientHello2");
        if (errorcode_t::success == ret) {
            tls_records changed_mode_hrr_records;
            ret = changed_mode_hrr_records.read(&changed_mode_client, from_server, changed_mode_hrr);
            _test_case.test(ret, __FUNCTION__, "process the matching HRR before constructing a changed-mode ClientHello2");
        }
        if (errorcode_t::success == ret) {
            tls_handshake_client_hello modes_template(&changed_mode_client);
            tls_extension_psk_key_exchange_modes expected_modes(&modes_template);
            expected_modes.add(0);  // deliberately change psk_dhe_ke to psk_ke
            binary_t expected_modes_wire;
            ret = expected_modes.write(from_client, expected_modes_wire);
            _test_case.test(ret, __FUNCTION__, "encode the deliberately changed PSK mode offer");
            if (errorcode_t::success == ret) {
                // Bypass only the local client-side guard in this negative
                // server test; the actual ClientHello1 on the wire still
                // contains psk_dhe_ke.
                changed_mode_client.get_tls_protection().get_secrets().assign(tls_secret_t::client_hello_psk_modes, expected_modes_wire);

                auto changed_mode_clienthello2 = new tls_handshake_client_hello(&changed_mode_client);
                changed_mode_clienthello2->add_ciphersuite(0x1301);
                auto changed_mode_versions = new tls_extension_client_supported_versions(changed_mode_clienthello2);
                changed_mode_versions->add(tls1_3);
                changed_mode_clienthello2->get_extensions().add(changed_mode_versions);
                auto changed_mode_groups = new tls_extension_supported_groups(changed_mode_clienthello2);
                changed_mode_groups->add("x25519");
                changed_mode_clienthello2->get_extensions().add(changed_mode_groups);
                auto changed_mode_key_share = new tls_extension_client_key_share(changed_mode_clienthello2);
                changed_mode_clienthello2->get_extensions().add(changed_mode_key_share);
                auto changed_mode_modes = new tls_extension_psk_key_exchange_modes(changed_mode_clienthello2);
                changed_mode_modes->add(0);
                changed_mode_clienthello2->get_extensions().add(changed_mode_modes);
                auto changed_mode_psk = new tls_extension_client_psk(changed_mode_clienthello2);
                changed_mode_clienthello2->get_extensions().add(changed_mode_psk);

                tls_record_handshake changed_mode_record(&changed_mode_client);
                changed_mode_record << changed_mode_clienthello2;
                binary_t changed_mode_clienthello2_wire;
                ret = changed_mode_record.write(from_client, changed_mode_clienthello2_wire);
                _test_case.test(ret, __FUNCTION__, "serialize ClientHello2 with a recomputed binder and changed PSK mode");
                if (errorcode_t::success == ret) {
                    tls_records changed_mode_records;
                    ret = changed_mode_records.read(&changed_mode_server, from_client, changed_mode_clienthello2_wire);
                    _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject ClientHello2 when psk_key_exchange_modes changes after HRR");
                    size_t illegal_parameter_count = test_count_fatal_alert(changed_mode_server, from_client, tls_alertdesc_t::illegal_parameter);
                    _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "report fatal illegal_parameter for a changed ClientHello2 PSK mode offer");
                }
            }
        }
    }
}

template <typename PrepareRetryServer>
static void test_tls13_hrr_rejects_changed_psk_identity(const binary_t& client_hello2_wire, PrepareRetryServer prepare_retry_server) {
    // Scenario: TLS 1.3 rejects a changed PSK identity in ClientHello2 after HRR.
    // Action: mutate the first PSK identity while preserving the remaining ClientHello2 wire structure.
    // Expected: reject the changed identity with one fatal illegal_parameter.
    _test_case.begin("TLS 1.3 rejects a changed PSK identity in ClientHello2 after HRR");
    return_t ret = errorcode_t::success;
    // ClientHello2 may update ticket ages and binders, and remove PSKs that
    // are incompatible with the HRR suite. It must not substitute an identity.
    tls_session changed_identity_server;
    binary_t changed_identity_hrr;
    ret = prepare_retry_server(changed_identity_server, changed_identity_hrr);
    _test_case.test(ret, __FUNCTION__, "prepare an independent server for the ClientHello2 identity consistency check");
    if (errorcode_t::success == ret) {
        binary_t changed_identity_clienthello2 = client_hello2_wire;
        size_t psk_body_pos = 0;
        size_t psk_body_size = 0;
        bool found_psk =
            test_find_client_hello_extension(changed_identity_clienthello2, static_cast<uint16>(tls_extension_type_t::pre_shared_key), psk_body_pos, psk_body_size);
        _test_case.assert(found_psk && (psk_body_size >= 8), __FUNCTION__, "locate the ClientHello2 PSK identities vector");
        if (found_psk && (psk_body_size >= 8)) {
            uint16 identity_len = test_read_u16(changed_identity_clienthello2, psk_body_pos + 2);
            _test_case.assert((identity_len > 0) && (psk_body_size >= static_cast<size_t>(identity_len) + 8), __FUNCTION__,
                              "validate the first ClientHello2 PSK identity boundary");
            if ((identity_len > 0) && (psk_body_size >= static_cast<size_t>(identity_len) + 8)) {
                changed_identity_clienthello2[psk_body_pos + 4] ^= 0x80;
                tls_records changed_identity_records;
                ret = changed_identity_records.read(&changed_identity_server, from_client, changed_identity_clienthello2);
                _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject a ClientHello2 that substitutes a PSK identity");
                size_t illegal_parameter_count = test_count_fatal_alert(changed_identity_server, from_client, tls_alertdesc_t::illegal_parameter);
                _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "report fatal illegal_parameter for a changed ClientHello2 PSK identity");
            }
        }
    }
}

template <typename PrepareRetryServer>
static void test_tls13_hrr_early_data_discard_budget(const binary_t& client_hello2_wire, const binary_t& in_flight_early_data_record,
                                                     PrepareRetryServer prepare_retry_server) {
    // Scenario: TLS 1.3 HRR enforces the in-flight early-data discard budget.
    // Action: prepare an independent HRR server, consume the boundary record, then exceed the discard budget after ClientHello2.
    // Expected: reject the excess record with overflow and one fatal unexpected_message.
    _test_case.begin("TLS 1.3 HRR enforces the in-flight early-data discard budget");
    return_t ret = errorcode_t::success;
    // Keep the fatal skip-budget case isolated: overflow deliberately resets
    // the handshake status, so it must not run on the live session that will
    // continue to compose the final post-HRR ServerHello.
    tls_session over_limit_server;
    // Configure the discard budget before ClientHello1 is parsed. The TLS
    // session applies this setting to the per-connection early-data state
    // during ClientHello processing; setting it after HRR is too late.
    // The first 16-byte record reaches the exact boundary; the following
    // one-byte record must exceed it.
    over_limit_server.set_early_data_discard_limit(16);
    binary_t over_limit_hrr;
    ret = prepare_retry_server(over_limit_server, over_limit_hrr);
    _test_case.test(ret, __FUNCTION__, "prepare an independent server for the post-ClientHello2 early-data skip-limit test");
    if (errorcode_t::success == ret) {
        _test_case.assert(1 == over_limit_server.get_session_info(from_server).get_keyvalue().get(session_early_data_offered_initial), __FUNCTION__,
                          "derive the isolated server's initial early_data state from ClientHello1");

        tls_records over_limit_before_clienthello2_records;
        ret = over_limit_before_clienthello2_records.read(&over_limit_server, from_client, in_flight_early_data_record);
        _test_case.test(ret, __FUNCTION__, "consume the first in-flight early-data record on the isolated server");
        if (errorcode_t::success == ret) {
            tls_records over_limit_clienthello2_records;
            ret = over_limit_clienthello2_records.read(&over_limit_server, from_client, client_hello2_wire);
            _test_case.test(ret, __FUNCTION__, "accept ClientHello2 before testing the isolated skip limit");
        }
        if (errorcode_t::success == ret) {
            binary_t over_limit_early_data_record{0x17, 0x03, 0x03, 0x00, 0x01, 0xaa};
            tls_records over_limit_after_clienthello2_records;
            return_t over_limit_ret = over_limit_after_clienthello2_records.read(&over_limit_server, from_client, over_limit_early_data_record);
            _test_case.assert(errorcode_t::overflow == over_limit_ret, __FUNCTION__, "enforce the same HRR skip budget for records arriving after ClientHello2");
            size_t hrr_skip_alert_count = test_count_fatal_alert(over_limit_server, from_client, tls_alertdesc_t::unexpected_message);
            _test_case.assert(1 == hrr_skip_alert_count, __FUNCTION__, "raise one fatal unexpected_message when late HRR early data exceeds the skip budget");
        }
    }
}

static void test_tls13_hrr_rejects_invalid_early_data_acceptance(const char* function_name) {
    // Scenario under test: client rejects EncryptedExtensions early_data when selected_identity is not zero.
    // Action: parse an EncryptedExtensions early_data acceptance with selected_identity one.
    // Expected: queue fatal illegal_parameter, clear the provisional ticket, and disable 0-RTT protection.
    // A malformed server acceptance of 0-RTT must not leave the client
    // direction protected with early-data keys after the fatal alert.
    {
        tls_session invalid_early_data_client;
        invalid_early_data_client.set_type(session_type_t::tls);
        auto& invalid_early_data_protection = invalid_early_data_client.get_tls_protection();
        invalid_early_data_protection.set_tls_version(tls1_3);
        invalid_early_data_protection.set_cipher_suite(0x1301);
        invalid_early_data_protection.set_flow(tls_flow_t::zero_rtt);
        invalid_early_data_client.get_keyvalue().set(session_server_psk_selected_identity, 1);
        invalid_early_data_client.get_keyvalue().set(session_server_psk_key_exchange_mode, 0);
        invalid_early_data_client.get_keyvalue().set(session_server_psk_ticket_cipher_suite, 0x1301);
        auto& invalid_early_state = invalid_early_data_client.get_session_info(from_server).get_keyvalue();
        invalid_early_state.set(session_early_data_offered, 1);
        invalid_early_state.set(session_early_data_limit, 4096);
        tls13_resumption_ticket invalid_early_ticket;
        invalid_early_ticket.identity = {0xaa};
        invalid_early_ticket.version = static_cast<uint16>(tls1_3);
        invalid_early_ticket.cipher_suite = 0x1301;
        invalid_early_ticket.max_early_data_size = 4096;
        invalid_early_data_client.set_early_data_ticket(invalid_early_ticket);
        invalid_early_data_client.get_session_info(from_client).begin_protection();

        // This parser-level case targets the selected_identity validation in
        // EncryptedExtensions postprocessing. Recreate the required final
        // ServerHello boundary so the message-order gate does not reject it
        // before the early_data extension can be validated.
        invalid_early_data_client.update_session_status(session_status_client_hello);
        invalid_early_data_client.update_session_status(session_status_server_hello);
        invalid_early_data_client.get_session_info(from_client).set_status(tls_handshake_type_t::server_hello);
        invalid_early_data_client.get_session_info(from_server).set_status(tls_handshake_type_t::server_hello);

        tls_handshake_encrypted_extensions invalid_early_extensions(&invalid_early_data_client);
        const binary_t invalid_early_extensions_wire = {0x08, 0x00, 0x00, 0x06, 0x00, 0x04, 0x00, 0x2a, 0x00, 0x00};
        size_t invalid_early_extensions_pos = 0;
        return_t invalid_early_extensions_ret =
            invalid_early_extensions.read(from_server, invalid_early_extensions_wire.data(), invalid_early_extensions_wire.size(), invalid_early_extensions_pos);
        _test_case.assert(errorcode_t::handshake_failure == invalid_early_extensions_ret, function_name,
                          "reject EncryptedExtensions early_data when the server did not select identity zero");
        size_t invalid_early_extensions_alert_count = test_count_fatal_alert(invalid_early_data_client, from_server, tls_alertdesc_t::illegal_parameter);
        _test_case.assert(1 == invalid_early_extensions_alert_count, function_name,
                          "report fatal illegal_parameter for an invalid EncryptedExtensions early_data acceptance");
        _test_case.assert(tls_flow_t::one_rtt == invalid_early_data_protection.get_flow(), function_name,
                          "leave zero_rtt after rejecting an invalid EncryptedExtensions early_data acceptance");
        _test_case.assert(0 == invalid_early_state.get(session_early_data_limit), function_name, "clear the early-data allowance after rejecting the server acceptance");
        _test_case.assert(0 == invalid_early_state.get(session_early_data_accepted), function_name, "keep early data unaccepted after rejecting the server acceptance");
        _test_case.assert(invalid_early_data_client.get_early_data_ticket().identity.empty(), function_name,
                          "clear the provisional early-data ticket after rejecting the server acceptance");
        _test_case.assert(false == invalid_early_data_client.get_session_info(from_client).apply_protection(), function_name,
                          "disable early-data record protection after rejecting the server acceptance");
    }
}

void testcase_gpt_psk_hrr_binder_flow_rejections_early_data_budget(const binary_t& client_hello2_wire, const binary_t& in_flight_early_data_record,
                                                                   const std::function<return_t(tls_session&, binary_t&)>& prepare_retry_server) {
    test_tls13_hrr_early_data_discard_budget(client_hello2_wire, in_flight_early_data_record, prepare_retry_server);
}

void testcase_gpt_psk_hrr_binder_flow_rejections_before_selection(const binary_t& client_hello1_wire, const binary_t& hrr_wire, const binary_t& client_hello2_wire,
                                                                  const binary_t& in_flight_early_data_record,
                                                                  const std::function<void(tls_session&)>& configure_resumption,
                                                                  const std::function<return_t(tls_session&, binary_t&)>& prepare_retry_server) {
    // Preserve the original scenario order before final ServerHello selection.
    test_tls13_hrr_rejects_changed_psk_identity(client_hello2_wire, prepare_retry_server);
    test_tls13_hrr_rejects_changed_psk_modes(client_hello1_wire, prepare_retry_server, configure_resumption);
}

void testcase_gpt_psk_hrr_binder_flow_rejections_after_decline(const binary_t& client_hello1_wire, const binary_t& hrr_wire, const binary_t& client_hello2_wire,
                                                               const std::function<void(tls_session&)>& configure_resumption) {
    test_tls13_second_hrr_rejected(client_hello1_wire, hrr_wire, client_hello2_wire, configure_resumption);
}

void testcase_gpt_psk_hrr_binder_flow_rejections_after_selection(const binary_t& client_hello1_wire, const binary_t& hrr_wire, const binary_t& client_hello2_wire,
                                                                 const binary_t& selected_server_hello_wire, const binary_t& hrr_random, const char* function_name,
                                                                 const std::function<void(tls_session&)>& configure_resumption) {
    test_tls13_hrr_rejects_out_of_range_selected_identity(client_hello1_wire, hrr_wire, client_hello2_wire, selected_server_hello_wire, hrr_random, configure_resumption);
    test_tls13_hrr_rejects_invalid_early_data_acceptance(function_name);
}
