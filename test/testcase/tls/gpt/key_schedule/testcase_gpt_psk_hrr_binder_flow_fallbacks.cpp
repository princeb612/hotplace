/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_hrr_binder_flow_fallbacks.cpp
 * @author GPT
 * @desc   TLS 1.3 post-HRR cached-PSK decline and non-PSK fallback scenarios.
 */

#include <functional>

#include "testcase_gpt_common.hpp"

template <typename ConfigureResumption>

static void test_tls13_hrr_declines_unoffered_cached_psk(const char* function_name, ConfigureResumption configure_resumption) {
    // Scenario under test: a final non-PSK ServerHello discards an unused cached PSK.
    // Action: keep a cached PSK without offering it in ClientHello, then process a full-handshake ServerHello.
    // Expected: clear the cached PSK only when the final non-PSK key schedule is established.
    // A final ServerHello without pre_shared_key must discard a cached PSK
    // even when the client did not offer that PSK and remains in one_rtt.
    {
        tls_session ordinary_client;
        configure_resumption(ordinary_client);
        ordinary_client.get_tls_protection().set_flow(tls_flow_t::one_rtt);

        auto ordinary_client_hello = new tls_handshake_client_hello(&ordinary_client);
        ordinary_client_hello->add_ciphersuite(0x1301);
        auto ordinary_versions = new tls_extension_client_supported_versions(ordinary_client_hello);
        ordinary_versions->add(tls1_3);
        ordinary_client_hello->get_extensions().add(ordinary_versions);
        auto ordinary_groups = new tls_extension_supported_groups(ordinary_client_hello);
        ordinary_groups->add("x25519");
        ordinary_client_hello->get_extensions().add(ordinary_groups);
        auto ordinary_key_share = new tls_extension_client_key_share(ordinary_client_hello);
        ordinary_client_hello->get_extensions().add(ordinary_key_share);

        auto ordinary_tlsadvisor = tls_advisor::get_instance();
        return_t ordinary_ret = ordinary_key_share->add(static_cast<tls_group_t>(ordinary_tlsadvisor->valueof_group("x25519")));
        _test_case.test(ordinary_ret, function_name, "generate an ordinary ClientHello key share without offering PSK or early_data");
        if (errorcode_t::success == ordinary_ret) {
            tls_record_handshake ordinary_client_hello_record(&ordinary_client);
            ordinary_client_hello_record << ordinary_client_hello;
            binary_t ordinary_client_hello_wire;
            ordinary_ret = ordinary_client_hello_record.write(from_client, ordinary_client_hello_wire);
            _test_case.test(ordinary_ret, function_name, "serialize an ordinary ClientHello while retaining an unused cached PSK");
            if (errorcode_t::success == ordinary_ret) {
                tls_session ordinary_server;
                configure_resumption(ordinary_server);
                tls_records ordinary_client_hello_records;
                ordinary_ret = ordinary_client_hello_records.read(&ordinary_server, from_client, ordinary_client_hello_wire);
                _test_case.test(ordinary_ret, function_name, "process an ordinary ClientHello that does not offer PSK");
                if (errorcode_t::success == ordinary_ret) {
                    _test_case.assert(tls_flow_t::one_rtt == ordinary_client.get_tls_protection().get_flow(), function_name,
                                      "keep the client in one_rtt when its ClientHello does not offer PSK");
                    _test_case.assert(false == ordinary_client.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early).empty(), function_name,
                                      "retain the unused cached PSK until the final ServerHello establishes the non-PSK key schedule");

                    tls_handshake* ordinary_server_hello = nullptr;
                    ordinary_ret = tls_composer::construct_server_hello(&ordinary_server_hello, &ordinary_server, nullptr);
                    _test_case.test(ordinary_ret, function_name, "construct a full-handshake ServerHello without PSK");
                    if ((errorcode_t::success == ordinary_ret) && (nullptr != ordinary_server_hello)) {
                        _test_case.assert(nullptr == ordinary_server_hello->get_extensions().get(tls_extension_type_t::pre_shared_key), function_name,
                                          "omit pre_shared_key from the final ServerHello");
                        binary_t ordinary_server_hello_wire;
                        ordinary_ret = ordinary_server_hello->write(from_server, ordinary_server_hello_wire);
                        _test_case.test(ordinary_ret, function_name, "serialize the ordinary full-handshake ServerHello");
                        // Direct handshake serialization bypasses the record-layer
                        // post-write hook that drains deferred ServerHello work.
                        ordinary_server.run_scheduled(from_server);
                        if (errorcode_t::success == ordinary_ret) {
                            _test_case.assert(ordinary_server.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early).empty(), function_name,
                                              "clear the server's unused cached PSK when calculating the non-PSK key schedule");
                        }
                        ordinary_server_hello->release();
                        if (errorcode_t::success == ordinary_ret) {
                            tls_handshake_server_hello ordinary_server_hello_reader(&ordinary_client);
                            size_t ordinary_server_hello_pos = 0;
                            ordinary_ret = ordinary_server_hello_reader.read(from_server, ordinary_server_hello_wire.data(), ordinary_server_hello_wire.size(),
                                                                             ordinary_server_hello_pos);
                            _test_case.test(ordinary_ret, function_name, "accept the ordinary ServerHello without PSK");
                            if (errorcode_t::success == ordinary_ret) {
                                _test_case.assert(tls_flow_t::one_rtt == ordinary_client.get_tls_protection().get_flow(), function_name,
                                                  "preserve one_rtt after the ordinary ServerHello");
                                _test_case.assert(0xffff == ordinary_client.get_keyvalue().get(session_server_psk_selected_identity), function_name,
                                                  "retain the no-selected-identity sentinel for the full handshake");
                                _test_case.assert(ordinary_client.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early).empty(), function_name,
                                                  "clear the unused cached PSK when the final ServerHello declines resumption");
                                _test_case.assert(false == ordinary_client.get_tls_protection().get_secrets().get(tls_secret_t::early_secret).empty(), function_name,
                                                  "derive the zero-PSK early secret for the ordinary full handshake");
                            }
                        }
                    } else if (errorcode_t::success == ordinary_ret) {
                        _test_case.assert(false, function_name, "construct a non-null full-handshake ServerHello without PSK");
                    }
                }
            }
        }
    }
}

template <typename ConfigureResumption>

static void test_tls13_hrr_declines_verified_psk_candidate(const char* function_name, ConfigureResumption configure_resumption) {
    // Scenario under test: the server may validate a PSK binder but decline the candidate in its final ServerHello.
    // Action: validate a PSK and early_data offer, then send a DHE ServerHello without pre_shared_key.
    // Expected: discard the provisional PSK, clear the selected identity and early-data state, and derive the zero-PSK Early Secret.
    // The server may validate an offered PSK binder and still choose a
    // certificate-authenticated full handshake. Binder validation identifies
    // a usable PSK candidate; it is not the final ServerHello PSK selection.
    // The final ServerHello without pre_shared_key must therefore discard it
    // before the non-PSK key schedule runs.
    {
        tls_session decline_client;
        configure_resumption(decline_client);
        decline_client.get_tls_protection().set_flow(tls_flow_t::zero_rtt);
        decline_client.get_session_info(from_server).get_keyvalue().set(session_early_data_limit, 4096);

        auto decline_client_hello = new tls_handshake_client_hello(&decline_client);
        decline_client_hello->add_ciphersuite(0x1301);
        auto decline_versions = new tls_extension_client_supported_versions(decline_client_hello);
        decline_versions->add(tls1_3);
        decline_client_hello->get_extensions().add(decline_versions);
        auto decline_groups = new tls_extension_supported_groups(decline_client_hello);
        decline_groups->add("x25519");
        decline_client_hello->get_extensions().add(decline_groups);
        auto decline_key_share = new tls_extension_client_key_share(decline_client_hello);
        decline_client_hello->get_extensions().add(decline_key_share);
        auto decline_tlsadvisor = tls_advisor::get_instance();
        return_t decline_ret = decline_key_share->add(static_cast<tls_group_t>(decline_tlsadvisor->valueof_group("x25519")));
        _test_case.test(decline_ret, function_name, "generate a DHE key share for a PSK offer that the server will decline");
        if (errorcode_t::success == decline_ret) {
            auto decline_modes = new tls_extension_psk_key_exchange_modes(decline_client_hello);
            decline_modes->add(1);  // psk_dhe_ke
            decline_client_hello->get_extensions().add(decline_modes);
            decline_client_hello->get_extensions().add(new tls_extension_early_data(decline_client_hello));
            decline_client_hello->get_extensions().add(new tls_extension_client_psk(decline_client_hello));

            tls_record_handshake decline_client_hello_record(&decline_client);
            decline_client_hello_record << decline_client_hello;
            binary_t decline_client_hello_wire;
            decline_ret = decline_client_hello_record.write(from_client, decline_client_hello_wire);
            _test_case.test(decline_ret, function_name, "serialize a valid PSK offer with a binder and DHE key share");
            if (errorcode_t::success == decline_ret) {
                tls_session decline_server;
                configure_resumption(decline_server);
                tls_records decline_client_hello_records;
                decline_ret = decline_client_hello_records.read(&decline_server, from_client, decline_client_hello_wire);
                _test_case.test(decline_ret, function_name, "verify the offered PSK binder before choosing a full handshake");
                if (errorcode_t::success == decline_ret) {
                    auto& decline_server_protection = decline_server.get_tls_protection();
                    const binary_t provisional_psk_early_secret = decline_server_protection.get_secrets().get(tls_secret_t::resumption_early);
                    auto& decline_early_state = decline_server.get_session_info(from_server).get_keyvalue();
                    _test_case.assert(1 == decline_early_state.get(session_early_data_offered), function_name,
                                      "record the ClientHello early_data offer while validating the PSK binder");
                    _test_case.assert(0 == decline_early_state.get(session_early_data_accepted), function_name,
                                      "do not accept early data before EncryptedExtensions confirms it");
                    _test_case.assert(0 == decline_early_state.get(session_early_data_limit), function_name,
                                      "do not grant an early-data allowance without a matching ticket-store entry");
                    _test_case.assert(0 == decline_server.get_keyvalue().get(session_server_psk_selected_identity), function_name,
                                      "record the verified PSK candidate identity before final ServerHello selection");
                    _test_case.assert(false == provisional_psk_early_secret.empty(), function_name, "retain the verified PSK provisionally before ServerHello selection");

                    auto decline_server_hello = new tls_handshake_server_hello(&decline_server);
                    decline_ret = decline_server_hello->set_cipher_suite(0x1301);
                    _test_case.test(decline_ret, function_name, "select the TLS 1.3 suite for the non-PSK ServerHello");
                    if (errorcode_t::success == decline_ret) {
                        auto decline_server_versions = new tls_extension_server_supported_versions(decline_server_hello);
                        decline_server_versions->set(tls1_3);
                        decline_server_hello->get_extensions().add(decline_server_versions);
                        auto decline_server_key_share = new tls_extension_server_key_share(decline_server_hello);
                        decline_ret = decline_server_key_share->add_keyshare();
                        _test_case.test(decline_ret, function_name, "create the server DHE share for the full handshake");
                        if (errorcode_t::success == decline_ret) {
                            decline_server_hello->get_extensions().add(decline_server_key_share);
                            _test_case.assert(nullptr == decline_server_hello->get_extensions().get(tls_extension_type_t::pre_shared_key), function_name,
                                              "omit pre_shared_key from the final ServerHello to decline resumption");
                            tls_record_handshake decline_server_hello_record(&decline_server);
                            decline_server_hello_record << decline_server_hello;
                            binary_t decline_server_hello_wire;
                            decline_ret = decline_server_hello_record.write(from_server, decline_server_hello_wire);
                            _test_case.test(decline_ret, function_name, "serialize a final ServerHello that declines the verified PSK");
                            if (errorcode_t::success == decline_ret) {
                                _test_case.assert(0xffff == decline_server.get_keyvalue().get(session_server_psk_selected_identity), function_name,
                                                  "clear the provisional PSK identity when the server declines resumption");
                                _test_case.assert(0xffff == decline_server.get_keyvalue().get(session_server_psk_key_exchange_mode), function_name,
                                                  "clear the provisional PSK exchange mode when the server declines resumption");
                                _test_case.assert(tls_flow_t::one_rtt == decline_server_protection.get_flow(), function_name,
                                                  "leave the zero_rtt candidate flow when the server declines PSK resumption");
                                _test_case.assert(0 == decline_early_state.get(session_early_data_accepted), function_name,
                                                  "keep early data unaccepted when the server declines PSK resumption");
                                _test_case.assert(decline_server_protection.get_secrets().get(tls_secret_t::resumption_early).empty(), function_name,
                                                  "discard the verified ticket PSK before deriving the non-PSK key schedule");
                                const binary_t& server_early_secret = decline_server_protection.get_secrets().get(tls_secret_t::early_secret);
                                _test_case.assert(false == server_early_secret.empty(), function_name, "derive the non-PSK Early Secret for the declined resumption");

                                // RFC 8446 §7.1: without a selected PSK, use
                                // a Hash.length zero PSK in HKDF-Extract(0, 0).
                                // TLS_AES_128_GCM_SHA256 uses a 32-byte hash.
                                binary_t expected_non_psk_early_secret;
                                decline_ret = decline_server_protection.calc_resumption_early_secret(binary_t(32, 0), expected_non_psk_early_secret);
                                _test_case.test(decline_ret, function_name, "derive the RFC 8446 zero-PSK Early Secret independently");
                                if (errorcode_t::success == decline_ret) {
                                    _test_case.assert(expected_non_psk_early_secret == server_early_secret, function_name,
                                                      "match the RFC 8446 zero-PSK Early Secret rather than merely matching the peer");
                                }
                                _test_case.assert(server_early_secret != provisional_psk_early_secret, function_name,
                                                  "do not use the verified but rejected PSK as the Early Secret input");

                                tls_records decline_server_hello_records;
                                decline_ret = decline_server_hello_records.read(&decline_client, from_server, decline_server_hello_wire);
                                _test_case.test(decline_ret, function_name, "client accepts the server's non-PSK ServerHello record");
                                if (errorcode_t::success == decline_ret) {
                                    auto& decline_client_protection = decline_client.get_tls_protection();
                                    _test_case.assert(0xffff == decline_client.get_keyvalue().get(session_server_psk_selected_identity), function_name,
                                                      "client retains the no-selected-identity sentinel");
                                    _test_case.assert(tls_flow_t::one_rtt == decline_client_protection.get_flow(), function_name,
                                                      "leave the zero_rtt candidate flow after receiving the non-PSK ServerHello");
                                    _test_case.assert(decline_client_protection.get_secrets().get(tls_secret_t::resumption_early).empty(), function_name,
                                                      "client discards the rejected ticket PSK");
                                    _test_case.assert(server_early_secret == decline_client_protection.get_secrets().get(tls_secret_t::early_secret), function_name,
                                                      "client and server derive the same non-PSK Early Secret");
                                }
                            }
                        }
                    }
                    // Ownership is transferred to decline_server_hello_record
                    // by operator<<; do not release the shared handshake here.
                }
            }
        }
    }
}

void testcase_gpt_psk_hrr_binder_flow_fallbacks(const char* function_name, const std::function<void(tls_session&)>& configure_resumption) {
    // Keep the original scenario order: no-offer cache cleanup, then verified-candidate decline.
    test_tls13_hrr_declines_unoffered_cached_psk(function_name, configure_resumption);
    test_tls13_hrr_declines_verified_psk_candidate(function_name, configure_resumption);
}
