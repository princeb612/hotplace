/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_handshake_flight.cpp
 * @author GPT
 * @desc   TLS 1.3 PSK-selected server-flight omission of Certificate and CertificateVerify.
 */

#include <algorithm>
#include <chrono>
#include <utility>

#include "testcase_gpt_common.hpp"
static void test_tls13_psk_server_flight_omits_certificate_authentication() {
    // Scenario under test: the server selects a ticket-backed TLS 1.3 PSK.
    // Action: compose the complete server handshake flight and parse it on the client.
    // Expected: EncryptedExtensions is followed directly by Finished, without Certificate or CertificateVerify.
    _test_case.begin("TLS 1.3 PSK server flight omits Certificate and CertificateVerify");

    tls_resumption_ticket ticket;
    ticket.identity = {0xa1, 0xb2, 0xc3};
    ticket.psk = binary_t(32, 0x5a);
    ticket.cipher_suite = 0x1301;
    ticket.version = static_cast<uint16>(tls1_3);
    ticket.lifetime = 3600;
    ticket.age_add = 0x10203040;
    ticket.timestamp = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count()) - 25;

    openssl_digest digest;
    binary_t empty;
    binary_t empty_hash;
    return_t ret = digest.digest("sha256", empty, empty_hash);
    _test_case.test(ret, __FUNCTION__, "prepare the empty transcript hash for a fresh PSK handshake");
    if (errorcode_t::success != ret) {
        return;
    }

    auto configure_resumption = [&](tls_session& session) -> void {
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        protection.get_secrets().assign(tls_secret_t::empty_hash, empty_hash);
        session.get_keyvalue().set(session_tls_version, tls1_3);
        session.store_resumption_ticket(ticket);
    };

    tls_session client;
    tls_session server;
    configure_resumption(client);
    configure_resumption(server);
    client.get_tls_protection().set_flow(tls_flow_t::zero_rtt);

    auto client_hello = new tls_handshake_client_hello(&client);
    client_hello->add_ciphersuite(0x1301);
    auto versions = new tls_extension_client_supported_versions(client_hello);
    versions->add(tls1_3);
    client_hello->get_extensions().add(versions);
    auto modes = new tls_extension_psk_key_exchange_modes(client_hello);
    modes->add(0);  // psk_ke: no key_share is required.
    client_hello->get_extensions().add(modes);
    client_hello->get_extensions().add(new tls_extension_client_psk(client_hello));

    tls_record_handshake client_hello_record(&client);
    client_hello_record << client_hello;
    binary_t client_hello_wire;
    ret = client_hello_record.write(from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "serialize the ticket-backed PSK ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records server_client_hello_records;
    ret = server_client_hello_records.read(&server, from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "validate the ClientHello binder against the server ticket");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__, "select the offered ticket identity");
    _test_case.assert(1 == server.get_keyvalue().get(session_server_psk_is_resumption), __FUNCTION__, "record verified ticket-resumption provenance");

    binary_t server_flight_wire;
    size_t send_count = 0;
    ret = server.get_tls_composer()->session_status_changed(session_status_client_hello, from_server, 3000, [&](tls_session*, binary_t& output) -> return_t {
        server_flight_wire.insert(server_flight_wire.end(), output.begin(), output.end());
        ++send_count;
        return errorcode_t::success;
    });
    _test_case.test(ret, __FUNCTION__, "compose the ServerHello and complete PSK-authenticated server flight");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(2 == send_count, __FUNCTION__, "send ServerHello and the protected server flight as separate composer batches");
    _test_case.assert(false == server_flight_wire.empty(), __FUNCTION__, "produce the complete server handshake flight");

    const uint32 server_status = server.get_session_status();
    _test_case.assert(0 != (server_status & session_status_server_finished), __FUNCTION__, "complete the server Finished after composing the PSK flight");
    _test_case.assert(0 == (server_status & session_status_server_cert), __FUNCTION__, "do not mark a server Certificate as sent for PSK authentication");
    _test_case.assert(0 == (server_status & session_status_server_cert_verified), __FUNCTION__, "do not mark server certificate verification for PSK authentication");

    tls_records client_server_flight_records;
    ret = client_server_flight_records.read(&client, from_server, server_flight_wire);
    _test_case.test(ret, __FUNCTION__, "parse and authenticate the complete PSK server flight on the client");
    if (errorcode_t::success != ret) {
        return;
    }

    const uint32 client_status = client.get_session_status();
    _test_case.assert(0 != (client_status & session_status_server_finished), __FUNCTION__, "accept the server Finished immediately after EncryptedExtensions");
    _test_case.assert(0 == (client_status & session_status_server_cert), __FUNCTION__, "parse no server Certificate in the PSK flight");
    _test_case.assert(0 == (client_status & session_status_server_cert_verified), __FUNCTION__, "do not require server certificate verification for the selected PSK");
    _test_case.assert(tls_flow_t::one_rtt == server.get_tls_protection().get_flow(), __FUNCTION__, "finish the server PSK flight in one-RTT");
    _test_case.assert(tls_flow_t::one_rtt == client.get_tls_protection().get_flow(), __FUNCTION__, "finish client parsing in one-RTT");
    _test_case.assert(1 == client.get_keyvalue().get(session_server_psk_is_resumption), __FUNCTION__,
                      "retain ticket provenance after the client accepts the PSK ServerHello");
}

void testcase_gpt_psk_handshake_flight() { test_tls13_psk_server_flight_omits_certificate_authentication(); }
