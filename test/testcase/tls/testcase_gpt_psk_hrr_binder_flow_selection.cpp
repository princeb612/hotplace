/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_hrr_binder_flow_selection.cpp
 * @author GPT
 * @desc   Post-HRR PSK selection, Finished completion, and decline integration.
 */

#include <algorithm>
#include <chrono>
#include <functional>
#include <utility>

#include "testcase_gpt_common.hpp"
void testcase_gpt_psk_hrr_binder_flow_rejections_early_data_budget(const binary_t& client_hello2_wire, const binary_t& in_flight_early_data_record,
                                                                   const std::function<return_t(tls_session&, binary_t&)>& prepare_retry_server);
void testcase_gpt_psk_hrr_binder_flow_rejections_before_selection(const binary_t& client_hello1_wire, const binary_t& hrr_wire, const binary_t& client_hello2_wire,
                                                                  const binary_t& in_flight_early_data_record,
                                                                  const std::function<void(tls_session&)>& configure_resumption,
                                                                  const std::function<return_t(tls_session&, binary_t&)>& prepare_retry_server);
void testcase_gpt_psk_hrr_binder_flow_rejections_after_decline(const binary_t& client_hello1_wire, const binary_t& hrr_wire, const binary_t& client_hello2_wire,
                                                               const std::function<void(tls_session&)>& configure_resumption);
void testcase_gpt_psk_hrr_binder_flow_rejections_after_selection(const binary_t& client_hello1_wire, const binary_t& hrr_wire, const binary_t& client_hello2_wire,
                                                                 const binary_t& selected_server_hello_wire, const binary_t& hrr_random, const char* function_name,
                                                                 const std::function<void(tls_session&)>& configure_resumption);

#include "testcase_gpt_psk_hrr_binder_flow_helpers.hpp"

using tls_session_keyvalue_hook_t = t_key_value<uint16, uint16>;

static void trace_tls_session_keyvalue_hook(const tls_session_keyvalue_hook_t::hook_event_t& event, void* parameter) {
    if (event.owner != parameter) {
        return;
    }
    if ((session_client_post_handshake_auth != event.key) && (session_client_psk_identity_count != event.key)) {
        return;
    }
    unsigned before = event.before_exists ? static_cast<unsigned>(*event.before_value) : 0;
    unsigned after = event.after_exists ? static_cast<unsigned>(*event.after_value) : 0;
    _logger->writeln("[tls-session-kv] owner=%p source=%p op=%u key=0x%04x before=(%u,%u) after=(%u,%u)", static_cast<const void*>(event.owner),
                     static_cast<const void*>(event.source), static_cast<unsigned>(event.operation), static_cast<unsigned>(event.key), event.before_exists ? 1u : 0u,
                     before, event.after_exists ? 1u : 0u, after);
}

static void test_tls13_hrr_completes_selected_psk_finished_flight(const char* function_name, tls_session& server, tls_session& client, const binary_t& client_hello1_wire,
                                                                  const binary_t& client_hello2_wire, const binary_t& hrr_wire,
                                                                  const binary_t& in_flight_early_data_record, binary_t& selected_server_hello_wire) {
    // Scenario under test: selected post-HRR PSK establishes the 1-RTT key schedule and completes Finished.
    // Action: compose and parse ServerHello, exchange EncryptedExtensions, then verify Server Finished and Client Finished.
    // Expected: preserve selected PSK identity zero, reject post-HRR early_data, and derive matching application and resumption secrets.
    return_t ret = errorcode_t::success;
    // Exercise the final ServerHello while the resumption session marker is
    // still set. HRR nevertheless forbids 0-RTT, so the final PSK selection
    // must use the one_rtt flow while retaining the selected PSK early secret.
    server.get_keyvalue().set(session_handshake_finished, 1);
    client.get_keyvalue().set(session_handshake_finished, 1);

    // Complete the real HRR path through the production ServerHello composer.
    // This verifies that the server carries the selected PSK identity from
    // ClientHello2 into the final ServerHello rather than relying on a
    // hand-assembled extension vector.
    tls_handshake* selected_server_hello = nullptr;
    ret = tls_composer::construct_server_hello(&selected_server_hello, &server, nullptr);
    _test_case.test(ret, function_name, "construct the final post-HRR ServerHello through the TLS composer");
    if ((errorcode_t::success != ret) || (nullptr == selected_server_hello)) {
        return;
    }

    auto selected_server_versions = selected_server_hello->get_extensions().get(tls_extension_type_t::supported_versions);
    auto selected_server_key_share = selected_server_hello->get_extensions().get(tls_extension_type_t::key_share);
    auto selected_server_psk = selected_server_hello->get_extensions().get(tls_extension_type_t::pre_shared_key);
    _test_case.assert(nullptr != selected_server_versions, function_name, "include supported_versions in the final post-HRR ServerHello");
    _test_case.assert(nullptr != selected_server_key_share, function_name, "include the requested key_share in the final post-HRR ServerHello");
    _test_case.assert(nullptr != selected_server_psk, function_name, "include pre_shared_key after accepting the ClientHello2 PSK");
    _test_case.assert(1 == server.get_keyvalue().get(session_server_psk_key_exchange_mode), function_name,
                      "prefer psk_dhe_ke after HRR when ClientHello2 supplies the requested key share");
    if ((nullptr == selected_server_versions) || (nullptr == selected_server_key_share) || (nullptr == selected_server_psk)) {
        selected_server_hello->release();
        return;
    }

    auto selected_server_psk_extension = static_cast<tls_extension_server_psk*>(selected_server_psk);
    _test_case.assert(0 == selected_server_psk_extension->get_selected_identity(), function_name, "serialize selected_identity zero retained from ClientHello2");
    tls_record_handshake selected_server_hello_record(&server);
    selected_server_hello_record << selected_server_hello;
    ret = selected_server_hello_record.write(from_server, selected_server_hello_wire);
    _test_case.test(ret, function_name, "serialize the composer-built post-HRR ServerHello in a plaintext Handshake record");
    // tls_record_handshake takes ownership through operator<<; do not release
    // selected_server_hello here or the record container will release it twice.
    if (errorcode_t::success != ret) {
        return;
    }

    binary_t server_shared_secret = server.get_tls_protection().get_secrets().get(tls_secret_t::shared_secret);
    _test_case.assert(!server_shared_secret.empty(), function_name, "derive the server-side shared secret from the negotiated ClientHello2 key_share");

    tls_records selected_server_hello_records;
    ret = selected_server_hello_records.read(&client, from_server, selected_server_hello_wire);
    _test_case.test(ret, function_name, "client accepts the production-composed post-HRR ServerHello selecting identity zero through the record reader");
    if (errorcode_t::success == ret) {
        _test_case.assert(tls_flow_t::one_rtt == server.get_tls_protection().get_flow(), function_name,
                          "keep the post-HRR PSK handshake in one_rtt even when the resumption session marker is set");
        _test_case.assert(tls_flow_t::one_rtt == client.get_tls_protection().get_flow(), function_name, "retain one_rtt flow on the client while a PSK is selected");
        _test_case.assert(1 == client.get_keyvalue().get(session_server_psk_key_exchange_mode), function_name,
                          "record psk_dhe_ke on the client after the post-HRR ServerHello");
    }
    if (errorcode_t::success == ret) {
        _test_case.assert(1 == selected_server_hello_records.size(), function_name, "consume exactly one complete post-HRR ServerHello record");
        _test_case.assert(tls1_3 == client.get_tls_protection().get_tls_version(), function_name, "retain TLS 1.3 after accepting the post-HRR PSK selection");
        binary_t client_shared_secret = client.get_tls_protection().get_secrets().get(tls_secret_t::shared_secret);
        _test_case.assert(!client_shared_secret.empty(), function_name, "derive the client-side shared secret from the ServerHello key_share");
        _test_case.assert(server_shared_secret == client_shared_secret, function_name, "derive matching DHE shared secrets after HRR PSK resumption");
        const binary_t& server_early_secret = server.get_tls_protection().get_secrets().get(tls_secret_t::early_secret);
        const binary_t& server_resumption_early = server.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early);
        const binary_t& client_early_secret = client.get_tls_protection().get_secrets().get(tls_secret_t::early_secret);
        const binary_t& client_resumption_early = client.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early);
        _test_case.assert(!server_resumption_early.empty() && server_early_secret == server_resumption_early, function_name,
                          "use the selected PSK early secret for the server handshake even when the post-HRR flow is one_rtt");
        _test_case.assert(!client_resumption_early.empty() && client_early_secret == client_resumption_early, function_name,
                          "use the selected PSK early secret for the client handshake even when the post-HRR flow is one_rtt");
        _test_case.assert(server_early_secret == client_early_secret, function_name, "derive the same PSK-based Early Secret on both peers after HRR");
        _test_case.assert(
            server.get_tls_protection().get_secrets().get(tls_secret_t::c_hs_traffic) == client.get_tls_protection().get_secrets().get(tls_secret_t::c_hs_traffic),
            function_name, "derive matching client handshake traffic secrets for HRR PSK resumption");
        _test_case.assert(
            server.get_tls_protection().get_secrets().get(tls_secret_t::s_hs_traffic) == client.get_tls_protection().get_secrets().get(tls_secret_t::s_hs_traffic),
            function_name, "derive matching server handshake traffic secrets for HRR PSK resumption");

        // HRR rejects 0-RTT without discarding the selected PSK used by the
        // 1-RTT handshake. A post-HRR EncryptedExtensions early_data
        // indication must therefore remain ineligible.
        tls_handshake_encrypted_extensions post_hrr_encrypted_extensions(&server);
        auto post_hrr_early_data = new tls_extension_early_data(&post_hrr_encrypted_extensions);
        post_hrr_encrypted_extensions.get_extensions().add(post_hrr_early_data);
        binary_t post_hrr_early_data_wire;
        return_t post_hrr_early_data_ret = post_hrr_early_data->write(from_server, post_hrr_early_data_wire);
        _test_case.assert(errorcode_t::invalid_parameter == post_hrr_early_data_ret, function_name,
                          "reject EncryptedExtensions early_data after HRR even while retaining the selected PSK");
        _test_case.assert(post_hrr_early_data_wire.empty(), function_name, "emit no post-HRR early_data extension bytes");
        _test_case.assert(0 == server.get_session_info(from_server).get_keyvalue().get(session_early_data_accepted), function_name,
                          "leave 0-RTT unaccepted after the post-HRR PSK selection");
        _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_selected_identity), function_name,
                          "retain selected_identity zero after rejecting post-HRR early_data");
        _test_case.assert(server_early_secret == server.get_tls_protection().get_secrets().get(tls_secret_t::early_secret), function_name,
                          "preserve the selected PSK Early Secret for the 1-RTT key schedule");
    }

    // Complete the mandatory EncryptedExtensions flight before Finished.
    // The empty extension vector is valid here: the preceding direct extension
    // write above only checks that HRR rejects early_data; it is not a handshake
    // message and must not stand in for the actual EncryptedExtensions record.
    tls_record_application_data post_hrr_encrypted_extensions_record(&server);
    post_hrr_encrypted_extensions_record << new tls_handshake_encrypted_extensions(&server);
    binary_t post_hrr_encrypted_extensions_record_wire;
    ret = post_hrr_encrypted_extensions_record.write(from_server, post_hrr_encrypted_extensions_record_wire);
    _test_case.test(ret, function_name, "write EncryptedExtensions under the server handshake traffic key");
    if (errorcode_t::success == ret) {
        tls_records post_hrr_encrypted_extensions_records;
        ret = post_hrr_encrypted_extensions_records.read(&client, from_server, post_hrr_encrypted_extensions_record_wire);
        _test_case.test(ret, function_name, "read EncryptedExtensions under the server handshake traffic key");
    }
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(0 != (server.get_session_status() & session_status_encrypted_extensions), function_name, "record the server's EncryptedExtensions before Finished");
    _test_case.assert(0 != (client.get_session_status() & session_status_encrypted_extensions), function_name, "record the client's EncryptedExtensions before Finished");
    _test_case.assert(0 == (server.get_session_status() & session_status_server_cert_verified), function_name,
                      "do not invent certificate verification state for a PSK-authenticated handshake");
    _test_case.assert(0 == (client.get_session_status() & session_status_server_cert_verified), function_name,
                      "do not invent certificate verification state on the PSK client");

    // Complete both Finished messages on the selected-PSK HRR path. This
    // verifies that the post-HRR handshake traffic secrets authenticate the
    // transcript and transition independently into application/resumption
    // secrets.
    tls_record_application_data post_hrr_server_finished(&server);
    post_hrr_server_finished << new tls_handshake_finished(&server);
    binary_t post_hrr_server_finished_wire;
    ret = post_hrr_server_finished.write(from_server, post_hrr_server_finished_wire);
    _test_case.test(ret, function_name, "write Server Finished after HRR PSK selection");
    if (errorcode_t::success == ret) {
        tls_records post_hrr_server_finished_records;
        ret = post_hrr_server_finished_records.read(&client, from_server, post_hrr_server_finished_wire);
        _test_case.test(ret, function_name, "verify Server Finished against the post-HRR PSK handshake transcript");
    }
    if (errorcode_t::success == ret) {
        auto& server_secrets = server.get_tls_protection().get_secrets();
        auto& client_secrets = client.get_tls_protection().get_secrets();
        _test_case.assert(0 != (server.get_session_status() & session_status_server_finished), function_name, "record the server Finished after HRR PSK resumption");
        _test_case.assert(0 != (client.get_session_status() & session_status_server_finished), function_name, "verify and record the server Finished on the client");
        _test_case.assert(
            !server_secrets.get(tls_secret_t::s_ap_traffic).empty() && server_secrets.get(tls_secret_t::s_ap_traffic) == client_secrets.get(tls_secret_t::s_ap_traffic),
            function_name, "derive matching server application traffic secrets from the HRR PSK transcript");
        _test_case.assert(
            !server_secrets.get(tls_secret_t::c_ap_traffic).empty() && server_secrets.get(tls_secret_t::c_ap_traffic) == client_secrets.get(tls_secret_t::c_ap_traffic),
            function_name, "derive matching client application traffic secrets from the HRR PSK transcript");

        tls_record_application_data post_hrr_client_finished(&client);
        post_hrr_client_finished << new tls_handshake_finished(&client);
        binary_t post_hrr_client_finished_wire;
        ret = post_hrr_client_finished.write(from_client, post_hrr_client_finished_wire);
        _test_case.test(ret, function_name, "write Client Finished after the verified post-HRR Server Finished");
        if (errorcode_t::success == ret) {
            tls_records post_hrr_client_finished_records;
            ret = post_hrr_client_finished_records.read(&server, from_client, post_hrr_client_finished_wire);
            _test_case.test(ret, function_name, "verify Client Finished against the complete post-HRR transcript");
        }
        if (errorcode_t::success == ret) {
            _test_case.assert(0 != (server.get_session_status() & session_status_client_finished), function_name, "record the client Finished after HRR PSK resumption");
            _test_case.assert(0 != (client.get_session_status() & session_status_client_finished), function_name,
                              "record the locally generated client Finished after HRR PSK resumption");
            _test_case.assert(
                !server_secrets.get(tls_secret_t::res_master).empty() && server_secrets.get(tls_secret_t::res_master) == client_secrets.get(tls_secret_t::res_master),
                function_name, "derive matching resumption master secrets after the post-HRR client Finished");
        }
    }
}

static void test_tls13_hrr_selects_psk_and_completes_finished(tls_session& server, tls_session& client, const binary_t& client_hello1_wire,
                                                              const binary_t& client_hello2_wire, const binary_t& hrr_wire, const binary_t& in_flight_early_data_record,
                                                              binary_t& selected_server_hello_wire) {
    // Scenario under test: TLS 1.3 HRR selects PSK identity zero and completes both Finished messages.
    // Action: validate ClientHello2, compose and process the selected-PSK ServerHello, then exchange EncryptedExtensions and Finished.
    // Expected: both peers retain identity zero and derive matching handshake, application, and resumption secrets.
    _test_case.begin("TLS 1.3 HRR selects PSK identity zero and completes both Finished messages");

    test_tls13_hrr_validates_clienthello2_binder(__FUNCTION__, server, client, client_hello1_wire, client_hello2_wire, hrr_wire, in_flight_early_data_record,
                                                 selected_server_hello_wire);
    test_tls13_hrr_completes_selected_psk_finished_flight(__FUNCTION__, server, client, client_hello1_wire, client_hello2_wire, hrr_wire, in_flight_early_data_record,
                                                          selected_server_hello_wire);
}

template <typename PrepareRetryServer, typename ConfigureResumption>

static void test_tls13_hrr_psk_decline_after_binder(const binary_t& client_hello1_wire, PrepareRetryServer prepare_retry_server,
                                                    ConfigureResumption configure_resumption) {
    // Scenario: TLS 1.3 server declines PSK after validating the ClientHello2 binder.
    // Action: complete the real HRR exchange, validate ClientHello2, and send a final ServerHello without pre_shared_key.
    // Expected: derive matching zero-PSK Early Secrets while preserving the full HRR transcript.
    _test_case.begin("TLS 1.3 server declines PSK after validating the ClientHello2 binder");
    return_t ret = errorcode_t::success;
    // A valid ClientHello2 binder does not force the server to resume.
    // Exercise the final post-HRR ServerHello that declines PSK and verify
    // that the HRR transcript is retained while the key schedule uses a
    // zero-PSK Early Secret.
    {
        tls_session decline_hrr_server;
        binary_t decline_hrr_wire;
        ret = prepare_retry_server(decline_hrr_server, decline_hrr_wire);
        _test_case.test(ret, __FUNCTION__, "prepare an independent server through ClientHello1 and HRR for the PSK-decline path");
        tls_session decline_hrr_client;
        configure_resumption(decline_hrr_client);
        if (errorcode_t::success == ret) {
            tls_records decline_client_clienthello1_records;
            ret = decline_client_clienthello1_records.read(&decline_hrr_client, from_client, client_hello1_wire);
            _test_case.test(ret, __FUNCTION__, "restore a dedicated client from ClientHello1 for the PSK-decline path");
        }
        if (errorcode_t::success == ret) {
            tls_records decline_client_hrr_records;
            ret = decline_client_hrr_records.read(&decline_hrr_client, from_server, decline_hrr_wire);
            _test_case.test(ret, __FUNCTION__, "process the matching HRR on the dedicated PSK-decline client");
        }

        // Generate a fresh ClientHello2 on this client so its private key
        // remains paired with the public key_share sent to the independent
        // server. Keep the main client untouched for the production-composer
        // PSK-selection path below.
        binary_t decline_clienthello2_wire;
        if (errorcode_t::success == ret) {
            auto decline_clienthello2 = new tls_handshake_client_hello(&decline_hrr_client);
            decline_clienthello2->add_ciphersuite(0x1301);
            auto decline_versions = new tls_extension_client_supported_versions(decline_clienthello2);
            decline_versions->add(tls1_3);
            decline_clienthello2->get_extensions().add(decline_versions);
            auto decline_groups = new tls_extension_supported_groups(decline_clienthello2);
            decline_groups->add("x25519");
            decline_clienthello2->get_extensions().add(decline_groups);
            auto decline_key_share = new tls_extension_client_key_share(decline_clienthello2);
            decline_clienthello2->get_extensions().add(decline_key_share);
            auto decline_modes = new tls_extension_psk_key_exchange_modes(decline_clienthello2);
            decline_modes->add(0);  // psk_ke
            decline_modes->add(1);  // psk_dhe_ke
            decline_clienthello2->get_extensions().add(decline_modes);
            auto decline_psk = new tls_extension_client_psk(decline_clienthello2);
            decline_clienthello2->get_extensions().add(decline_psk);

            uint16 retry_group = t_narrow_cast(decline_hrr_client.get_session_info(from_server).get_keyvalue().get(session_key_share_group));
            ret = decline_key_share->add(static_cast<tls_group_t>(retry_group));
            _test_case.test(ret, __FUNCTION__, "generate a dedicated ClientHello2 key share for the PSK-decline client");
            if (errorcode_t::success == ret) {
                decline_key_share->clear();
                tls_record_handshake decline_clienthello2_record(&decline_hrr_client);
                decline_clienthello2_record << decline_clienthello2;
                ret = decline_clienthello2_record.write(from_client, decline_clienthello2_wire);
                _test_case.test(ret, __FUNCTION__, "serialize the dedicated ClientHello2 with its own private key state");
            }
        }
        if (errorcode_t::success == ret) {
            tls_records decline_server_clienthello2_records;
            ret = decline_server_clienthello2_records.read(&decline_hrr_server, from_client, decline_clienthello2_wire);
            _test_case.test(ret, __FUNCTION__, "validate the dedicated ClientHello2 binder before declining PSK in the final ServerHello");
        }

        if (errorcode_t::success == ret) {
            _test_case.assert(tls_flow_t::hello_retry_request == decline_hrr_server.get_tls_protection().get_flow(), __FUNCTION__,
                              "retain the server's HRR transcript state after ClientHello2");
            _test_case.assert(tls_flow_t::hello_retry_request == decline_hrr_client.get_tls_protection().get_flow(), __FUNCTION__,
                              "retain the client's HRR transcript state after ClientHello2");
            _test_case.assert(0 == decline_hrr_server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                              "recognize the valid ClientHello2 PSK candidate before the final server decision");

            auto decline_server_hello = new tls_handshake_server_hello(&decline_hrr_server);
            ret = decline_server_hello->set_cipher_suite(0x1301);
            _test_case.test(ret, __FUNCTION__, "select the HRR-negotiated TLS 1.3 cipher suite for a full handshake");
            if (errorcode_t::success == ret) {
                auto decline_versions = new tls_extension_server_supported_versions(decline_server_hello);
                decline_versions->set(tls1_3);
                decline_server_hello->get_extensions().add(decline_versions);
                auto decline_key_share = new tls_extension_server_key_share(decline_server_hello);
                ret = decline_key_share->add_keyshare();
                _test_case.test(ret, __FUNCTION__, "create the server key share requested by ClientHello2");
                if (errorcode_t::success == ret) {
                    decline_server_hello->get_extensions().add(decline_key_share);
                    _test_case.assert(nullptr == decline_server_hello->get_extensions().get(tls_extension_type_t::pre_shared_key), __FUNCTION__,
                                      "omit pre_shared_key from the final post-HRR ServerHello");

                    tls_record_handshake decline_server_hello_record(&decline_hrr_server);
                    decline_server_hello_record << decline_server_hello;
                    binary_t decline_server_hello_wire;
                    ret = decline_server_hello_record.write(from_server, decline_server_hello_wire);
                    _test_case.test(ret, __FUNCTION__, "serialize the final post-HRR ServerHello without selecting PSK");
                    if (errorcode_t::success == ret) {
                        auto& server_protection = decline_hrr_server.get_tls_protection();
                        auto& server_secrets = server_protection.get_secrets();
                        _test_case.assert(tls_flow_t::one_rtt == server_protection.get_flow(), __FUNCTION__,
                                          "leave the HRR transcript flow after calculating the non-PSK handshake");
                        _test_case.assert(0xffff == decline_hrr_server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                                          "clear the provisional PSK identity when the final post-HRR ServerHello declines it");
                        _test_case.assert(server_secrets.get(tls_secret_t::resumption_early).empty(), __FUNCTION__,
                                          "discard the verified resumption PSK before the post-HRR full-handshake key schedule");

                        binary_t expected_zero_psk_early_secret;
                        ret = server_protection.calc_resumption_early_secret(binary_t(32, 0), expected_zero_psk_early_secret);
                        _test_case.test(ret, __FUNCTION__, "derive the independent zero-PSK Early Secret for the post-HRR full handshake");
                        if (errorcode_t::success == ret) {
                            _test_case.assert(expected_zero_psk_early_secret == server_secrets.get(tls_secret_t::early_secret), __FUNCTION__,
                                              "use the zero-PSK Early Secret after HRR instead of the rejected ticket PSK");
                        }

                        tls_records decline_client_serverhello_records;
                        ret = decline_client_serverhello_records.read(&decline_hrr_client, from_server, decline_server_hello_wire);
                        _test_case.test(ret, __FUNCTION__, "accept the final post-HRR ServerHello that declines PSK");
                        if (errorcode_t::success == ret) {
                            auto& client_protection = decline_hrr_client.get_tls_protection();
                            auto& client_secrets = client_protection.get_secrets();
                            _test_case.assert(tls_flow_t::one_rtt == client_protection.get_flow(), __FUNCTION__,
                                              "leave the HRR transcript flow on the client after the non-PSK ServerHello");
                            _test_case.assert(0xffff == decline_hrr_client.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                                              "retain the no-selected-identity sentinel on the client");
                            _test_case.assert(client_secrets.get(tls_secret_t::resumption_early).empty(), __FUNCTION__,
                                              "discard the client's cached PSK after the final post-HRR ServerHello declines it");
                            _test_case.assert(expected_zero_psk_early_secret == client_secrets.get(tls_secret_t::early_secret), __FUNCTION__,
                                              "derive the same zero-PSK Early Secret on the client");
                            _test_case.assert(server_secrets.get(tls_secret_t::shared_secret) == client_secrets.get(tls_secret_t::shared_secret), __FUNCTION__,
                                              "derive matching DHE shared secrets for the post-HRR full handshake");
                            _test_case.assert(server_secrets.get(tls_secret_t::c_hs_traffic) == client_secrets.get(tls_secret_t::c_hs_traffic), __FUNCTION__,
                                              "derive matching client handshake traffic secrets after the PSK decline");
                            _test_case.assert(server_secrets.get(tls_secret_t::s_hs_traffic) == client_secrets.get(tls_secret_t::s_hs_traffic), __FUNCTION__,
                                              "derive matching server handshake traffic secrets after the PSK decline");

                            // Reconstruct the complete RFC transcript independently:
                            // message_hash(ClientHello1) || HRR || ClientHello2 || ServerHello.
                            binary_t client_hello1_handshake(client_hello1_wire.begin() + 5, client_hello1_wire.end());
                            binary_t client_hello1_hash;
                            openssl_digest independent_digest;
                            ret = independent_digest.digest("sha256", client_hello1_handshake, client_hello1_hash);
                            _test_case.test(ret, __FUNCTION__, "independently hash ClientHello1 for the post-HRR transcript");
                            if (errorcode_t::success == ret) {
                                binary_stream expected_transcript_builder;
                                expected_transcript_builder.append(uint8(tls_handshake_type_t::message_hash))
                                    .append24(static_cast<uint32>(client_hello1_hash.size()))
                                    .append(client_hello1_hash)
                                    .append(decline_hrr_wire.data() + 5, decline_hrr_wire.size() - 5)
                                    .append(decline_clienthello2_wire.data() + 5, decline_clienthello2_wire.size() - 5)
                                    .append(decline_server_hello_wire.data() + 5, decline_server_hello_wire.size() - 5);
                                binary_t expected_transcript = expected_transcript_builder.get();

                                binary_t expected_transcript_hash;
                                ret = independent_digest.digest("sha256", expected_transcript, expected_transcript_hash);
                                _test_case.test(ret, __FUNCTION__, "independently hash message_hash, HRR, ClientHello2, and the non-PSK ServerHello");
                                if (errorcode_t::success == ret) {
                                    auto server_transcript = server_protection.get_transcript_hash();
                                    auto client_transcript = client_protection.get_transcript_hash();
                                    binary_t server_transcript_hash;
                                    binary_t client_transcript_hash;
                                    if (server_transcript) {
                                        ret = server_transcript->digest(server_transcript_hash);
                                        server_transcript->release();
                                    } else {
                                        ret = errorcode_t::not_found;
                                    }
                                    _test_case.test(ret, __FUNCTION__, "read the server's post-HRR transcript hash");
                                    if (errorcode_t::success == ret && client_transcript) {
                                        ret = client_transcript->digest(client_transcript_hash);
                                        client_transcript->release();
                                    } else if (errorcode_t::success == ret) {
                                        ret = errorcode_t::not_found;
                                    }
                                    _test_case.test(ret, __FUNCTION__, "read the client's post-HRR transcript hash");
                                    if (errorcode_t::success == ret) {
                                        _test_case.assert(expected_transcript_hash == server_transcript_hash, __FUNCTION__,
                                                          "preserve the complete RFC HRR transcript on the server after PSK decline");
                                        _test_case.assert(expected_transcript_hash == client_transcript_hash, __FUNCTION__,
                                                          "preserve the complete RFC HRR transcript on the client after PSK decline");
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // Ownership is transferred to decline_server_hello_record by operator<<.
        }
    }
}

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

void test_tls13_clienthello2_psk_binder_hrr_roundtrip() {
    // Scenario under test: TLS 1.3 ClientHello1-HRR-ClientHello2 PSK binder and resumption integration.
    // Action: serialize ClientHello1, process a real HRR, create a rebound ClientHello2, and exercise PSK selection/decline,
    //         identity and mode continuity, early-data rejection, a second-HRR rejection, and Finished completion.
    // Expected: validate the binder against the HRR transcript, preserve only permitted retry state, complete the selected-PSK
    //           handshake, and reject malformed retry/selection inputs with the required fatal alerts and cleanup.
    _test_case.begin("TLS 1.3 ClientHello1-HRR-ClientHello2 PSK binder integration");

    constexpr uint32 ticket_age_add = 0x10203040;
    constexpr uint32 ticket_lifetime = 3600;
    const binary_t ticket = {0x11, 0x22, 0x33};
    const binary_t resumption_psk(32, 0x22);
    const binary_t hrr_random = {0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
                                 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};

    return_t ret = errorcode_t::success;

    // The transcript-hash switch is a separate focused testcase in the dispatcher.
    // Keep this integration testcase independent instead of starting another testcase here.

    auto configure_resumption = [&](tls_session& session) {
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        session.get_keyvalue().set(session_tls_version, tls1_3);
        session.update_session_status(session_status_server_finished);
        session.update_session_status(session_status_client_finished);
        // Model a cached session whose original handshake completed. After
        // HRR, ServerHello processing uses this flag to restore the resumption
        // flow instead of treating ClientHello2 as a fresh full handshake.
        session.get_keyvalue().set(session_handshake_finished, 1);
        session.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
        session.get_session_info(from_server).set_status(tls_handshake_type_t::finished);

        uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
        auto& ticket_kv = session.get_session_info(from_server).get_keyvalue();
        ticket_kv.set(session_ticket_lifetime, ticket_lifetime);
        ticket_kv.set(session_ticket_age_add, ticket_age_add);
        ticket_kv.set(session_ticket_timestamp, now_ms - 25);
        ticket_kv.set(session_ticket_max_early_data_size, 4096);
        protection.get_secrets().assign(tls_secret_t::new_session_ticket, ticket);
        protection.get_secrets().assign(tls_secret_t::resumption_early, resumption_psk);
    };

    test_tls13_hrr_declines_unoffered_cached_psk(__FUNCTION__, configure_resumption);
    test_tls13_hrr_declines_verified_psk_candidate(__FUNCTION__, configure_resumption);

    tls_session client;
    configure_resumption(client);
    client.get_tls_protection().set_flow(tls_flow_t::zero_rtt);
    client.get_session_info(from_server).get_keyvalue().set(session_early_data_limit, 4096);

    // ClientHello1 offers the group but deliberately omits its key share,
    // forcing the server to select the group through a real HelloRetryRequest.
    auto client_hello1 = new tls_handshake_client_hello(&client);
    client_hello1->add_ciphersuite(0x1301);

    auto supported_versions1 = new tls_extension_client_supported_versions(client_hello1);
    supported_versions1->add(tls1_3);
    client_hello1->get_extensions().add(supported_versions1);

    auto supported_groups1 = new tls_extension_supported_groups(client_hello1);
    supported_groups1->add("x25519");
    client_hello1->get_extensions().add(supported_groups1);

    auto psk_modes1 = new tls_extension_psk_key_exchange_modes(client_hello1);
    psk_modes1->add(0);  // psk_ke
    psk_modes1->add(1);  // psk_dhe_ke
    client_hello1->get_extensions().add(psk_modes1);

    client_hello1->get_extensions().add(new tls_extension_early_data(client_hello1));

    auto psk1 = new tls_extension_client_psk(client_hello1);
    client_hello1->get_extensions().add(psk1);

    tls_record_handshake client_hello1_record(&client);
    client_hello1_record << client_hello1;
    binary_t client_hello1_wire;
    ret = client_hello1_record.write(from_client, client_hello1_wire);
    _test_case.test(ret, __FUNCTION__, "serialize PSK ClientHello1 without a key share");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == client.get_keyvalue().get(session_client_psk_identity_count), __FUNCTION__, "record the PSK identity count from ClientHello1");

    tls_session server;
    configure_resumption(server);
    // Observe the two ClientHello-derived status values on this exact server
    // session. The callback filters by owner and key, so unrelated session maps
    // and unrelated key-value activity remain silent.
    server.get_keyvalue().set_hook(trace_tls_session_keyvalue_hook, &server.get_keyvalue());
    server.set_early_data_discard_limit(32);
    // ClientHello1 intentionally has no key_share, so the server must
    // explicitly select an offered group when constructing the HRR.
    auto tlsadvisor = tls_advisor::get_instance();
    server.get_keyvalue().set(session_conf_enforce_key_share_group, static_cast<uint16>(tlsadvisor->valueof_group("x25519")));
    tls_records server_clienthello1_records;
    ret = server_clienthello1_records.read(&server, from_client, client_hello1_wire);
    _test_case.test(ret, __FUNCTION__, "server validates the ClientHello1 PSK binder");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == server.get_keyvalue().get(session_client_psk_identity_count), __FUNCTION__, "record the PSK identity count received in ClientHello1");
    _test_case.assert(1 == server.get_session_info(from_server).get_keyvalue().get(session_early_data_offered_initial), __FUNCTION__,
                      "record the actual ClientHello1 early_data offer on the server");
    _test_case.assert(1 == server.get_session_info(from_server).get_keyvalue().get(session_early_data_offered), __FUNCTION__,
                      "retain the current early_data offer while processing ClientHello1");

    // Build and serialize a genuine HRR-form ServerHello. The server key_share
    // extension emits only selected_group because ClientHello1 had no share.
    auto server_hello = new tls_handshake_server_hello(&server);
    server_hello->set_random(hrr_random);
    ret = server_hello->set_cipher_suite(0x1301);
    _test_case.test(ret, __FUNCTION__, "select the TLS 1.3 cipher suite for HRR");
    if (errorcode_t::success != ret) {
        server_hello->release();
        return;
    }

    auto supported_versions2 = new tls_extension_server_supported_versions(server_hello);
    supported_versions2->set(tls1_3);
    server_hello->get_extensions().add(supported_versions2);

    auto server_key_share = new tls_extension_server_key_share(server_hello);
    ret = server_key_share->add_keyshare();
    _test_case.test(ret, __FUNCTION__, "select x25519 for the retry");
    if (errorcode_t::success != ret) {
        server_hello->release();
        return;
    }
    server_hello->get_extensions().add(server_key_share);

    tls_record_handshake server_hello_record(&server);
    server_hello_record << server_hello;
    binary_t hrr_wire;
    ret = server_hello_record.write(from_server, hrr_wire);
    _test_case.test(ret, __FUNCTION__, "serialize HelloRetryRequest from the live ClientHello1 state");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(tls_flow_t::hello_retry_request == server.get_tls_protection().get_flow(), __FUNCTION__,
                      "server enters the HRR flow after processing ClientHello1");

    tls_records client_hrr_records;
    ret = client_hrr_records.read(&client, from_server, hrr_wire);
    _test_case.test(ret, __FUNCTION__, "client processes the actual HelloRetryRequest message");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(tls_flow_t::hello_retry_request == client.get_tls_protection().get_flow(), __FUNCTION__, "client enters the HRR flow after receiving the retry");
    _test_case.assert(false == client.get_session_info(from_client).apply_protection(), __FUNCTION__,
                      "disable client-to-server early-data record protection after accepting HRR");

    // The server learned the initial offer from the serialized ClientHello1;
    // retain that state while skipping records already in flight after HRR.
    binary_stream in_flight_early_data_record_builder(binary_t{0x17, 0x03, 0x03, 0x00, 0x10});
    in_flight_early_data_record_builder.append_n(16, 0xaa);
    binary_t in_flight_early_data_record = in_flight_early_data_record_builder.get();
    tls_records early_data_before_clienthello2_records;
    ret = early_data_before_clienthello2_records.read(&server, from_client, in_flight_early_data_record);
    _test_case.test(ret, __FUNCTION__, "skip an in-flight ClientHello1 early-data record after HRR and before ClientHello2");
    _test_case.assert(16 == server.get_session_info(from_server).get_keyvalue().get(session_early_data_discarded), __FUNCTION__,
                      "count pre-ClientHello2 rejected ciphertext against the configured HRR skip budget");

    // ClientHello2 carries the requested key share and a binder over the
    // transcript produced by processing the real ClientHello1 and HRR messages.
    auto client_hello2 = new tls_handshake_client_hello(&client);
    client_hello2->add_ciphersuite(0x1301);

    auto supported_versions3 = new tls_extension_client_supported_versions(client_hello2);
    supported_versions3->add(tls1_3);
    client_hello2->get_extensions().add(supported_versions3);

    auto supported_groups2 = new tls_extension_supported_groups(client_hello2);
    supported_groups2->add("x25519");
    client_hello2->get_extensions().add(supported_groups2);

    auto client_key_share = new tls_extension_client_key_share(client_hello2);
    client_hello2->get_extensions().add(client_key_share);

    auto psk_modes2 = new tls_extension_psk_key_exchange_modes(client_hello2);
    psk_modes2->add(0);  // psk_ke
    psk_modes2->add(1);  // psk_dhe_ke
    client_hello2->get_extensions().add(psk_modes2);

    // Even if the caller attempts to carry early_data into ClientHello2, the
    // writer must suppress it after HRR.
    client_hello2->get_extensions().add(new tls_extension_early_data(client_hello2));

    auto psk2 = new tls_extension_client_psk(client_hello2);
    client_hello2->get_extensions().add(psk2);

    // Probe the HRR-selected group separately so a key-generation failure
    // is distinguishable from the subsequent ClientHello2 binder serialization.
    uint16 retry_group = t_narrow_cast(client.get_session_info(from_server).get_keyvalue().get(session_key_share_group));
    _test_case.assert(static_cast<uint16>(tlsadvisor->valueof_group("x25519")) == retry_group, __FUNCTION__, "retain the HRR-selected x25519 group on the client");
    ret = client_key_share->add(static_cast<tls_group_t>(retry_group));
    _test_case.test(ret, __FUNCTION__, "generate the ClientHello2 key share for the HRR-selected group");
    if (errorcode_t::success != ret) {
        return;
    }
    client_key_share->clear();

    tls_record_handshake client_hello2_record(&client);
    client_hello2_record << client_hello2;
    binary_t client_hello2_wire;
    ret = client_hello2_record.write(from_client, client_hello2_wire);
    _test_case.test(ret, __FUNCTION__, "serialize ClientHello2 with the selected key share and HRR binder");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == client.get_keyvalue().get(session_client_psk_identity_count), __FUNCTION__, "refresh the PSK identity count from ClientHello2 after HRR");

    auto prepare_retry_server = [&](tls_session& retry_server, binary_t& retry_wire) -> return_t {
        configure_resumption(retry_server);
        retry_server.get_keyvalue().set(session_conf_enforce_key_share_group, static_cast<uint16>(tlsadvisor->valueof_group("x25519")));
        tls_records initial_clienthello_records;
        return_t prepare_ret = initial_clienthello_records.read(&retry_server, from_client, client_hello1_wire);
        if (errorcode_t::success != prepare_ret) {
            return prepare_ret;
        }

        auto retry_hello = new tls_handshake_server_hello(&retry_server);
        retry_hello->set_random(hrr_random);
        prepare_ret = retry_hello->set_cipher_suite(0x1301);
        if (errorcode_t::success != prepare_ret) {
            retry_hello->release();
            return prepare_ret;
        }
        auto retry_versions = new tls_extension_server_supported_versions(retry_hello);
        retry_versions->set(tls1_3);
        retry_hello->get_extensions().add(retry_versions);
        auto retry_key_share = new tls_extension_server_key_share(retry_hello);
        prepare_ret = retry_key_share->add_keyshare();
        if (errorcode_t::success != prepare_ret) {
            retry_hello->release();
            return prepare_ret;
        }
        retry_hello->get_extensions().add(retry_key_share);
        tls_record_handshake retry_record(&retry_server);
        retry_record << retry_hello;
        return retry_record.write(from_server, retry_wire);
    };

    testcase_gpt_psk_hrr_binder_flow_rejections_early_data_budget(client_hello2_wire, in_flight_early_data_record, prepare_retry_server);

    size_t client_hello2_early_data_pos = 0;
    size_t client_hello2_early_data_size = 0;
    bool client_hello2_has_early_data = test_find_client_hello_extension(client_hello2_wire, 0x002a, client_hello2_early_data_pos, client_hello2_early_data_size);
    _test_case.assert(false == client_hello2_has_early_data, __FUNCTION__, "omit early_data from ClientHello2 after HRR");
    _test_case.assert(0 == client.get_session_info(from_server).get_keyvalue().get(session_early_data_offered), __FUNCTION__,
                      "do not mark early data as offered when its ClientHello2 extension is suppressed");

    testcase_gpt_psk_hrr_binder_flow_rejections_before_selection(client_hello1_wire, hrr_wire, client_hello2_wire, in_flight_early_data_record, configure_resumption,
                                                                 prepare_retry_server);

    test_tls13_hrr_psk_decline_after_binder(client_hello1_wire, prepare_retry_server, configure_resumption);

    testcase_gpt_psk_hrr_binder_flow_rejections_after_decline(client_hello1_wire, hrr_wire, client_hello2_wire, configure_resumption);

    binary_t selected_server_hello_wire;
    test_tls13_hrr_selects_psk_and_completes_finished(server, client, client_hello1_wire, client_hello2_wire, hrr_wire, in_flight_early_data_record,
                                                      selected_server_hello_wire);

    testcase_gpt_psk_hrr_binder_flow_rejections_after_selection(client_hello1_wire, hrr_wire, client_hello2_wire, selected_server_hello_wire, hrr_random, __FUNCTION__,
                                                                configure_resumption);
}