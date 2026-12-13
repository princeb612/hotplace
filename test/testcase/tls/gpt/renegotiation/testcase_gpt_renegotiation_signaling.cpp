/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_renegotiation_signaling.cpp
 * @author GPT
 * @desc   TLS 1.2 RFC 5746 policy, SCSV/renegotiation_info signaling, HelloRequest, and server-initiated negotiation.
 */

#include <algorithm>
#include <functional>
#include <thread>
#include <utility>

#include "testcase_gpt_common.hpp"
#include "testcase_gpt_renegotiation_negotiation_helpers.hpp"

void test_tls12_initial_secure_renegotiation_scsv() {
    // Scenario under test: initial TLS 1.2 ClientHello uses SCSV to signal secure renegotiation and validates the server response.
    // Scenario: an initial TLS 1.2 handshake negotiates secure renegotiation
    // with a peer that may or may not signal RFC 5746 support.
    // Action: inspect the ClientHello SCSV, the ServerHello renegotiation_info
    // response, and behavior for unsolicited or missing responses.
    // Expected: SCSV is used only as a signal (not a negotiable suite), the
    // initial empty renegotiation_info response is validated, and TLS 1.3
    // ClientHello generation does not use the TLS 1.2 SCSV.
    _test_case.begin("TLS 1.2 ClientHello signals secure renegotiation with SCSV");

    tls_session client;
    client.get_tls_protection().set_tls_version(tls1_2);
    client.get_keyvalue().set(session_tls_version, tls1_2);
    tls_handshake_client_hello hello(&client);
    hello.add_ciphersuite(0xc02f);
    auto versions = new tls_extension_client_supported_versions(&hello);
    versions->add(tls1_2);
    hello.get_extensions().add(versions);

    binary_t wire;
    return_t ret = hello.write(from_client, wire);
    _test_case.test(ret, __FUNCTION__, "serialize an initial TLS 1.2 ClientHello");
    if (errorcode_t::success == ret) {
        const size_t session_id_length_offset = 4 + 2 + 32;
        size_t cipher_suite_length_offset = session_id_length_offset + 1;
        if (wire.size() > session_id_length_offset) {
            cipher_suite_length_offset += wire[session_id_length_offset];
        }
        bool has_scsv =
            (wire.size() >= cipher_suite_length_offset + 6) && (wire[cipher_suite_length_offset + 4] == 0x00) && (wire[cipher_suite_length_offset + 5] == 0xff);
        uint16 cipher_suite_length =
            (wire.size() >= cipher_suite_length_offset + 2) ? static_cast<uint16>((wire[cipher_suite_length_offset] << 8) | wire[cipher_suite_length_offset + 1]) : 0;
        _test_case.assert(4 == cipher_suite_length, __FUNCTION__, "append one two-byte SCSV after the offered TLS 1.2 cipher suite");
        _test_case.assert(has_scsv, __FUNCTION__, "encode TLS_EMPTY_RENEGOTIATION_INFO_SCSV as 0x00ff");
        _test_case.assert(1 == client.get_keyvalue().get(session_tls12_secure_renegotiation_offered), __FUNCTION__,
                          "remember that the client signaled secure renegotiation");

        tls_session server;
        server.get_tls_protection().set_tls_version(tls1_2);
        server.get_keyvalue().set(session_tls_version, tls1_2);
        tls_handshake_client_hello peer_hello(&server);
        size_t pos = 0;
        ret = peer_hello.read(from_client, wire.data(), wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "parse the peer ClientHello carrying the SCSV");
        _test_case.assert(wire.size() == pos, __FUNCTION__, "consume the complete ClientHello");
        _test_case.assert(1 == server.get_keyvalue().get(session_tls12_secure_renegotiation_offered), __FUNCTION__, "recognize the peer's secure-renegotiation signal");

        bool scsv_in_negotiation_list = false;
        server.get_tls_protection().get_protection_context().for_each_cipher_suites([&](uint16 offered, bool* stop) -> void {
            if (0x00ff == offered) {
                scsv_in_negotiation_list = true;
                *stop = true;
            }
        });
        _test_case.assert(false == scsv_in_negotiation_list, __FUNCTION__, "exclude the signaling value from cipher-suite negotiation");

        {
            tls_session server_hello_session;
            server_hello_session.get_tls_protection().set_tls_version(tls1_2);
            server_hello_session.get_keyvalue().set(session_tls_version, tls1_2);
            server_hello_session.get_keyvalue().set(session_tls12_secure_renegotiation_offered, 1);
            server_hello_session.update_session_status(session_status_client_hello);
            tls_handshake_server_hello server_hello(&server_hello_session);
            server_hello.set_version(tls1_2);
            ret = server_hello.set_cipher_suite(0xc02f);
            _test_case.test(ret, __FUNCTION__, "select a TLS 1.2 suite for the secure-renegotiation response");
            binary_t server_hello_wire;
            if (errorcode_t::success == ret) {
                ret = server_hello.write(from_server, server_hello_wire);
                _test_case.test(ret, __FUNCTION__, "write ServerHello after the peer signaled secure renegotiation");
                if (errorcode_t::success == ret) {
                    const binary_t renegotiation_info_wire{0xff, 0x01, 0x00, 0x01, 0x00};
                    bool has_renegotiation_info = (std::search(server_hello_wire.begin(), server_hello_wire.end(), renegotiation_info_wire.begin(),
                                                               renegotiation_info_wire.end()) != server_hello_wire.end());
                    _test_case.assert(has_renegotiation_info, __FUNCTION__, "echo an empty renegotiation_info extension in the initial ServerHello");
                    _test_case.assert(1 == server_hello_session.get_keyvalue().get(session_tls12_secure_renegotiation), __FUNCTION__,
                                      "record that secure renegotiation was established");

                    tls_session client_peer;
                    client_peer.get_tls_protection().set_tls_version(tls1_2);
                    client_peer.get_keyvalue().set(session_tls_version, tls1_2);
                    client_peer.get_keyvalue().set(session_tls12_secure_renegotiation_offered, 1);
                    client_peer.get_tls_protection().get_protection_context().add_supported_version(tls1_2);
                    client_peer.update_session_status(session_status_client_hello);
                    tls_handshake_server_hello parsed_server_hello(&client_peer);
                    size_t client_pos = 0;
                    return_t client_ret = parsed_server_hello.read(from_server, server_hello_wire.data(), server_hello_wire.size(), client_pos);
                    _test_case.test(client_ret, __FUNCTION__, "accept the empty renegotiation_info response after signaling support");
                    _test_case.assert(1 == client_peer.get_keyvalue().get(session_tls12_secure_renegotiation), __FUNCTION__,
                                      "record secure renegotiation on the client after ServerHello validation");

                    tls_session unsolicited_peer;
                    unsolicited_peer.get_tls_protection().set_tls_version(tls1_2);
                    unsolicited_peer.get_keyvalue().set(session_tls_version, tls1_2);
                    unsolicited_peer.get_tls_protection().get_protection_context().add_supported_version(tls1_2);
                    unsolicited_peer.update_session_status(session_status_client_hello);
                    tls_handshake_server_hello unsolicited_server_hello(&unsolicited_peer);
                    size_t unsolicited_pos = 0;
                    client_ret = unsolicited_server_hello.read(from_server, server_hello_wire.data(), server_hello_wire.size(), unsolicited_pos);
                    _test_case.assert(errorcode_t::handshake_failure == client_ret, __FUNCTION__, "reject renegotiation_info when the client did not signal support");
                    _test_case.assert(1 == test_count_fatal_alert(unsolicited_peer, from_server, tls_alertdesc_t::unsupported_extension), __FUNCTION__,
                                      "queue fatal unsupported_extension for an unsolicited response");
                }
            }
        }

        binary_t legacy_server_hello_wire;
        {
            tls_session legacy_server;
            legacy_server.get_tls_protection().set_tls_version(tls1_2);
            legacy_server.get_keyvalue().set(session_tls_version, tls1_2);
            legacy_server.update_session_status(session_status_client_hello);
            tls_handshake_server_hello legacy_server_hello(&legacy_server);
            legacy_server_hello.set_version(tls1_2);
            ret = legacy_server_hello.set_cipher_suite(0xc02f);
            _test_case.test(ret, __FUNCTION__, "select a TLS 1.2 suite without a secure-renegotiation offer");
            if (errorcode_t::success == ret) {
                ret = legacy_server_hello.write(from_server, legacy_server_hello_wire);
                _test_case.test(ret, __FUNCTION__, "write ServerHello without a secure-renegotiation offer");
                if (errorcode_t::success == ret) {
                    const binary_t renegotiation_info_wire{0xff, 0x01, 0x00, 0x01, 0x00};
                    bool has_renegotiation_info = (std::search(legacy_server_hello_wire.begin(), legacy_server_hello_wire.end(), renegotiation_info_wire.begin(),
                                                               renegotiation_info_wire.end()) != legacy_server_hello_wire.end());
                    _test_case.assert(false == has_renegotiation_info, __FUNCTION__, "do not send an unsolicited renegotiation_info extension");
                    _test_case.assert(0 == legacy_server.get_keyvalue().get(session_tls12_secure_renegotiation), __FUNCTION__,
                                      "leave secure renegotiation unestablished without a peer signal");
                }
            }
        }

        tls_session missing_response_peer;
        missing_response_peer.get_tls_protection().set_tls_version(tls1_2);
        missing_response_peer.get_keyvalue().set(session_tls_version, tls1_2);
        missing_response_peer.get_keyvalue().set(session_tls12_secure_renegotiation_offered, 1);
        missing_response_peer.get_tls_protection().get_protection_context().add_supported_version(tls1_2);
        missing_response_peer.update_session_status(session_status_client_hello);
        tls_handshake_server_hello missing_response(&missing_response_peer);
        size_t missing_response_pos = 0;
        return_t missing_response_ret = missing_response.read(from_server, legacy_server_hello_wire.data(), legacy_server_hello_wire.size(), missing_response_pos);
        _test_case.assert(errorcode_t::handshake_failure == missing_response_ret, __FUNCTION__,
                          "reject an initial ServerHello that omits renegotiation_info after the client signaled support");
        _test_case.assert(0 == missing_response_peer.get_keyvalue().get(session_tls12_secure_renegotiation), __FUNCTION__,
                          "do not establish secure renegotiation when the server omits the required response");
        _test_case.assert(1 == test_count_fatal_alert(missing_response_peer, from_server, tls_alertdesc_t::handshake_failure), __FUNCTION__,
                          "queue one fatal handshake_failure for the missing initial response");
    }

    {
        tls_session tls13_client;
        tls13_client.get_tls_protection().set_tls_version(tls1_3);
        tls13_client.get_keyvalue().set(session_tls_version, tls1_3);
        tls_handshake_client_hello tls13_hello(&tls13_client);
        tls13_hello.add_ciphersuite(0x1301);
        auto tls13_versions = new tls_extension_client_supported_versions(&tls13_hello);
        tls13_versions->add(tls1_3);
        tls13_hello.get_extensions().add(tls13_versions);
        binary_t tls13_wire;
        ret = tls13_hello.write(from_client, tls13_wire);
        _test_case.test(ret, __FUNCTION__, "serialize a TLS 1.3-only ClientHello");
        if (errorcode_t::success == ret) {
            const size_t cipher_suite_length_offset = 4 + 2 + 32 + 1;
            uint16 cipher_suite_length = (tls13_wire.size() >= cipher_suite_length_offset + 2)
                                             ? static_cast<uint16>((tls13_wire[cipher_suite_length_offset] << 8) | tls13_wire[cipher_suite_length_offset + 1])
                                             : 0;
            _test_case.assert(2 == cipher_suite_length, __FUNCTION__, "do not append the TLS 1.2 renegotiation SCSV to a TLS 1.3-only offer");
            _test_case.assert(0 == tls13_client.get_keyvalue().get(session_tls12_secure_renegotiation_offered), __FUNCTION__,
                              "do not mark TLS 1.3 as secure-renegotiation capable");
        }
    }
}

void test_tls12_hello_request_secure_renegotiation() {
    // Scenario under test: a TLS 1.2 client receives HelloRequest with and without permission to renegotiate.
    // Scenario: a server requests renegotiation from a client with an
    // established TLS 1.2 connection, both with and without secure-renegotiation
    // permission and the RFC 5746 binding.
    // Action: serialize and parse HelloRequest, then inspect flow restoration
    // and the warning sent when the client declines the request.
    // Expected: an enabled, securely negotiated connection enters renegotiation;
    // a client without the required permission stays in the established flow
    // and sends no_renegotiation.
    // RFC 5746: HelloRequest is not part of the handshake transcript.
    _test_case.begin("TLS 1.2 HelloRequest starts secure renegotiation");

    const binary_t hello_request_wire{0x00, 0x00, 0x00, 0x00};

    {
        // A ClientHello milestone without both Finished milestones means the
        // current handshake has not completed. HelloRequest must be ignored.
        tls_session client;
        client.get_tls_protection().set_tls_version(tls1_2);
        client.get_keyvalue().set(session_tls_version, tls1_2);
        client.update_session_status(session_status_client_hello);
        client.update_session_status(session_status_server_hello);

        const uint32 status_before = client.get_session_status();
        const tls_flow_t flow_before = client.get_tls_protection().get_flow();

        tls_handshake_builder builder;
        auto request = builder.set(tls_handshake_type_t::hello_request).set(&client).build();
        _test_case.assert(nullptr != request, __FUNCTION__, "construct the in-progress handshake HelloRequest parser");
        if (nullptr != request) {
            size_t pos = 0;
            return_t ret = request->read(from_server, hello_request_wire.data(), hello_request_wire.size(), pos);
            _test_case.test(ret, __FUNCTION__, "ignore HelloRequest while a TLS 1.2 handshake is in progress");
            _test_case.assert(hello_request_wire.size() == pos, __FUNCTION__, "consume the ignored HelloRequest");
            _test_case.assert(status_before == client.get_session_status(), __FUNCTION__, "preserve handshake milestones when ignoring HelloRequest");
            _test_case.assert(flow_before == client.get_tls_protection().get_flow(), __FUNCTION__, "preserve the current flow when ignoring HelloRequest");
            size_t alert_count = 0;
            client.get_alert(from_server, [&](tls_alertlevel_t, tls_alertdesc_t) -> void { ++alert_count; });
            _test_case.assert(0 == alert_count, __FUNCTION__, "do not queue an alert for an ignored HelloRequest");
            request->release();
        }
    }

    {
        tls_session server;
        server.get_tls_protection().set_tls_version(tls1_2);
        server.get_keyvalue().set(session_tls_version, tls1_2);
        server.get_keyvalue().set(session_conf_enable_tls12_renegotiation, 1);
        server.get_keyvalue().set(session_tls12_secure_renegotiation, 1);
        server.update_session_status(session_status_client_finished);
        server.update_session_status(session_status_server_finished);

        tls_handshake_builder builder;
        auto request = builder.set(tls_handshake_type_t::hello_request).set(&server).build();
        _test_case.assert(nullptr != request, __FUNCTION__, "construct the server HelloRequest");
        if (nullptr != request) {
            binary_t wire;
            return_t ret = request->write(from_server, wire);
            _test_case.test(ret, __FUNCTION__, "write HelloRequest after a secure TLS 1.2 handshake");
            _test_case.assert(hello_request_wire == wire, __FUNCTION__, "encode HelloRequest with an empty body");
            _test_case.assert(tls_flow_t::renegotiation == server.get_tls_protection().get_flow(), __FUNCTION__, "start the server-side renegotiation flow");
            request->release();
        }
    }

    {
        tls_session client;
        client.get_tls_protection().set_tls_version(tls1_2);
        client.get_keyvalue().set(session_tls_version, tls1_2);
        client.get_keyvalue().set(session_conf_enable_tls12_renegotiation, 1);
        client.get_keyvalue().set(session_tls12_secure_renegotiation, 1);
        client.update_session_status(session_status_client_finished);
        client.update_session_status(session_status_server_finished);

        tls_handshake_builder builder;
        auto request = builder.set(tls_handshake_type_t::hello_request).set(&client).build();
        _test_case.assert(nullptr != request, __FUNCTION__, "construct the client HelloRequest parser");
        if (nullptr != request) {
            size_t pos = 0;
            return_t ret = request->read(from_server, hello_request_wire.data(), hello_request_wire.size(), pos);
            _test_case.test(ret, __FUNCTION__, "accept the server HelloRequest after a secure TLS 1.2 handshake");
            _test_case.assert(hello_request_wire.size() == pos, __FUNCTION__, "consume the complete HelloRequest");
            _test_case.assert(tls_flow_t::renegotiation == client.get_tls_protection().get_flow(), __FUNCTION__, "start the client-side renegotiation flow");
            request->release();
        }
    }

    {
        tls_session client;
        client.get_tls_protection().set_tls_version(tls1_2);
        client.get_keyvalue().set(session_tls_version, tls1_2);
        client.update_session_status(session_status_client_finished);
        client.update_session_status(session_status_server_finished);

        tls_handshake_builder builder;
        auto request = builder.set(tls_handshake_type_t::hello_request).set(&client).build();
        _test_case.assert(nullptr != request, __FUNCTION__, "construct the disabled-policy HelloRequest parser");
        if (nullptr != request) {
            size_t pos = 0;
            return_t ret = request->read(from_server, hello_request_wire.data(), hello_request_wire.size(), pos);
            _test_case.test(ret, __FUNCTION__, "decline HelloRequest when secure renegotiation is not enabled");
            _test_case.assert(tls_flow_t::one_rtt == client.get_tls_protection().get_flow(), __FUNCTION__, "keep the established flow when renegotiation is declined");
            size_t warning_count = 0;
            client.get_alert(from_server, [&](tls_alertlevel_t level, tls_alertdesc_t desc) -> void {
                if ((tls_alertlevel_t::warning == level) && (tls_alertdesc_t::no_renegotiation == desc)) {
                    ++warning_count;
                }
            });
            _test_case.assert(1 == warning_count, __FUNCTION__, "queue one warning no_renegotiation alert");
            request->release();

            tls_session server;
            server.get_tls_protection().set_tls_version(tls1_2);
            server.get_tls_protection().set_flow(tls_flow_t::renegotiation);
            tls_record_alert warning(&client, tls_alertlevel_t::warning, tls_alertdesc_t::no_renegotiation);
            binary_t warning_wire;
            ret = warning.write(from_client, warning_wire);
            _test_case.test(ret, __FUNCTION__, "serialize the client's no_renegotiation warning");
            tls_record_alert peer_warning(&server);
            pos = 0;
            ret = peer_warning.read(from_client, warning_wire.data(), warning_wire.size(), pos);
            _test_case.test(ret, __FUNCTION__, "receive the client's no_renegotiation warning");
            _test_case.assert(tls_flow_t::one_rtt == server.get_tls_protection().get_flow(), __FUNCTION__,
                              "restore the server's established flow after the client declines");
            const uint32 completed_status = session_status_client_finished | session_status_server_finished;
            _test_case.assert(completed_status == (server.get_session_status() & completed_status), __FUNCTION__,
                              "restore the completed-handshake status after the client declines");
            _test_case.assert(tls_handshake_type_t::finished == server.get_session_info(from_client).get_status(), __FUNCTION__,
                              "restore the client handshake cursor after the client declines");
        }
    }
}

void test_tls12_server_initiated_renegotiation() {
    // Scenario under test: a TLS 1.2 server initiates renegotiation after both peers established secure-renegotiation support.
    // Scenario: client and server have completed a secure TLS 1.2 handshake and
    // both permit renegotiation; the server initiates the next handshake.
    // Action: send HelloRequest, receive it at the client, and exchange the
    // renegotiation ClientHello.
    // Expected: both peers enter the renegotiation flow and preserve the prior
    // connection state until the new handshake advances it.
    _test_case.begin("TLS 1.2 server-initiated renegotiation completes the HelloRequest and ClientHello exchange");

    tls_session server;
    tls_session client;
    configure_tls12_completed_secure_session(server, true);
    configure_tls12_completed_secure_session(client, true);

    tls_handshake_builder builder;
    auto request = builder.set(tls_handshake_type_t::hello_request).set(&server).build();
    _test_case.assert(nullptr != request, __FUNCTION__, "construct server HelloRequest");
    if (nullptr == request) {
        return;
    }

    binary_t request_wire;
    return_t ret = request->write(from_server, request_wire);
    _test_case.test(ret, __FUNCTION__, "write HelloRequest after secure TLS 1.2 handshake");
    request->release();
    if (errorcode_t::success != ret) {
        return;
    }

    auto peer_request = builder.set(tls_handshake_type_t::hello_request).set(&client).build();
    _test_case.assert(nullptr != peer_request, __FUNCTION__, "construct client HelloRequest parser");
    if (nullptr == peer_request) {
        return;
    }
    size_t request_pos = 0;
    ret = peer_request->read(from_server, request_wire.data(), request_wire.size(), request_pos);
    _test_case.test(ret, __FUNCTION__, "receive server HelloRequest");
    _test_case.assert(request_wire.size() == request_pos, __FUNCTION__, "consume complete HelloRequest");
    peer_request->release();
    if (errorcode_t::success != ret) {
        return;
    }

    _test_case.assert(tls_flow_t::renegotiation == server.get_tls_protection().get_flow(), __FUNCTION__, "server enters renegotiation flow");
    _test_case.assert(tls_flow_t::renegotiation == client.get_tls_protection().get_flow(), __FUNCTION__, "client enters renegotiation flow");

    binary_t client_hello_wire;
    ret = write_tls12_renegotiation_client_hello(client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "client answers HelloRequest with a bound renegotiation ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_handshake_client_hello peer_hello(&server);
    size_t client_hello_pos = 0;
    ret = peer_hello.read(from_client, client_hello_wire.data(), client_hello_wire.size(), client_hello_pos);
    _test_case.test(ret, __FUNCTION__, "server accepts the ClientHello response to HelloRequest");
    _test_case.assert(client_hello_wire.size() == client_hello_pos, __FUNCTION__, "consume complete server-initiated renegotiation ClientHello");
}
