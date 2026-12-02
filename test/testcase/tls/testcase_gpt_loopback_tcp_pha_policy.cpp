/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp_pha_policy.cpp
 * @author GPT
 * @desc   TLS 1.3 PHA ClientHello version and ticket-provenance policy checks.
 */

#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <utility>

#include "testcase_gpt_common.hpp"

void test_tls13_post_handshake_auth_clienthello_version_gate() {
    // Scenario under test: the post_handshake_auth ClientHello extension is restricted to TLS 1.3.
    // Action: construct ClientHello messages with TLS 1.2-only and TLS 1.3-only version ranges while the option is enabled.
    // Expected: omit the extension for TLS 1.2 and include it for TLS 1.3.
    const char* function_name = __FUNCTION__;
    _test_case.begin("post_handshake_auth ClientHello extension is limited to TLS 1.3");

    auto verify_case = [&](tls_version_t minver, tls_version_t maxver, bool expected_offer, const char* description) {
        tls_session client;
        client.get_keyvalue().set(session_conf_enable_post_handshake_auth, 1);

        tls_handshake* client_hello = nullptr;
        return_t ret = tls_composer::construct_client_hello(
            &client_hello, &client, [](tls_handshake*, tls_direction_t) -> return_t { return errorcode_t::success; }, minver, maxver);
        _test_case.test(ret, function_name, description);
        _test_case.assert(nullptr != client_hello, function_name, "construct a ClientHello for the version-gate case");
        if ((errorcode_t::success == ret) && (nullptr != client_hello)) {
            const bool offered = (nullptr != client_hello->get_extensions().get(tls_extension_type_t::post_handshake_auth));
            _test_case.assert(expected_offer == offered, function_name, description);

            tls_record_handshake record(&client);
            record << client_hello;
            binary_t wire;
            ret = record.write(from_client, wire);
            _test_case.test(ret, function_name, "serialize the version-gated ClientHello");
        }
    };

    verify_case(tls1_2, tls1_2, false, "omit post_handshake_auth from a TLS 1.2-only ClientHello");
    verify_case(tls1_3, tls1_3, true, "include post_handshake_auth in a TLS 1.3 ClientHello when enabled");
}

static return_t test_configure_tls13_pha_socket_session(tls_session& session) {
    session.set_type(session_type_t::tls);
    test_configure_tls13_inner_plaintext_session(session, true, true);
    session.update_session_status(session_status_server_cert_verified);
    session.update_session_status(session_status_client_hello);
    session.update_session_status(session_status_encrypted_extensions);
    session.get_keyvalue().set(session_client_post_handshake_auth, 1);
    session.get_tls_protection().get_secrets().assign(tls_secret_t::c_ap_traffic, binary_t(32, 0x5a));
    return errorcode_t::success;
}

void test_tls13_pha_request_composer_psk_provenance_gate() {
    // Scenario under test: the TLS 1.3 PHA request composer requires ticket-backed PSK provenance and a client PHA offer.
    // Action: vary offered PSK count, selected identity, resumption provenance, and the client's post_handshake_auth offer.
    // Expected: emit CertificateRequest only for an eligible ticket-resumed session whose ClientHello offered PHA.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.3 PHA request composer requires ticket-backed PSK provenance");

    auto verify_case = [&](const char* description, uint16 offered_psk_count, uint16 selected_psk_identity, uint16 resumption_marker, bool client_offered_pha,
                           return_t expected) {
        tls_session session;
        return_t ret = test_configure_tls13_pha_socket_session(session);
        _test_case.assert(errorcode_t::success == ret, function_name, "configure the established TLS 1.3 PHA session");
        if (errorcode_t::success != ret) {
            return;
        }

        auto& values = session.get_keyvalue();
        values.set(session_client_psk_identity_count, offered_psk_count);
        values.set(session_server_psk_selected_identity, selected_psk_identity);
        values.set(session_server_psk_is_resumption, resumption_marker);
        values.set(session_client_post_handshake_auth, client_offered_pha ? 1 : 0);

        const binary_t request_context{0x70, 0x68, 0x61, 0x50};
        bool send_called = false;
        ret = session.get_tls_composer()->request_post_handshake_auth(
            request_context,
            [](tls_handshake_certificate_request* request) -> return_t {
                auto algorithms = new tls_extension_signature_algorithms(request);
                algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                request->get_extensions().add(algorithms);
                return errorcode_t::success;
            },
            [&](tls_session*, binary_t&) -> return_t {
                send_called = true;
                return errorcode_t::success;
            });

        _test_case.assert(expected == ret, function_name, description);
        const bool expected_success = (errorcode_t::success == expected);
        _test_case.assert(expected_success == send_called, function_name, "invoke the transport callback only for an eligible PHA request");
        _test_case.assert(expected_success == session.has_pending_certificate_request_context(request_context), function_name,
                          "register a PHA request context only for an eligible PSK state");
        _test_case.assert(false == session.is_terminal(), function_name, "keep the session active after an eligibility decision");
        _test_case.assert(expected_success ? (1 == session.get_recordno(from_server)) : (0 == session.get_recordno(from_server)), function_name,
                          "advance the server record number only when the PHA request is composed");
    };

    verify_case("allow a selected ticket-backed resumption PSK when PHA was offered", 1, 0, 1, true, errorcode_t::success);
    verify_case("require the client post_handshake_auth offer for a ticket-backed resumption PSK", 1, 0, 1, false, errorcode_t::bad_request);
    verify_case("reject a selected PSK without ticket-resumption provenance", 1, 0, 0, true, errorcode_t::not_supported);
    verify_case("reject a resumption marker without a selected PSK identity", 0, 0xffff, 1, true, errorcode_t::not_supported);
    verify_case("preserve the certificate-authenticated full-handshake path", 0, 0xffff, 0, true, errorcode_t::success);
}
