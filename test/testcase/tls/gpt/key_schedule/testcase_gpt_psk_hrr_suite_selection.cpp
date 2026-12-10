/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_hrr_suite_selection.cpp
 * @author GPT
 * @desc   TLS 1.3 HRR selected cipher-suite preservation and final ServerHello consistency tests.
 */

#include <algorithm>
#include <chrono>
#include <utility>

#include "testcase_gpt_common.hpp"

void test_tls13_hrr_preserves_selected_cipher_suite_with_same_hash_ticket() {
    // Scenario under test: TLS 1.3 HRR preserves its selected cipher suite when a ticket uses another suite with the same hash.
    // Action: prepare the SHA-256 transcript hash.
    // Expected: retain the compatible cached ticket in ClientHello2.
    _test_case.begin("TLS 1.3 HRR preserves its selected cipher suite when a ticket uses another suite with the same hash");

    openssl_digest digest;
    binary_t empty;
    binary_t empty_hash;
    return_t ret = digest.digest("sha256", empty, empty_hash);
    _test_case.test(ret, __FUNCTION__, "prepare the SHA-256 transcript hash");
    if (errorcode_t::success != ret) {
        return;
    }

    uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    tls13_resumption_ticket ticket;
    ticket.identity = binary_t{0x71, 0x72, 0x73};
    ticket.psk = binary_t(32, 0x44);
    ticket.version = static_cast<uint16>(tls1_3);
    ticket.cipher_suite = 0x1303;  // TLS_CHACHA20_POLY1305_SHA256
    ticket.lifetime = 3600;
    ticket.age_add = 0x10203040;
    ticket.timestamp = now_ms - 25;

    // ClientHello2 must retain the exact suite selected by HRR, even though
    // the cached ticket was established with a different AEAD using SHA-256.
    tls_session client;
    client.set_type(session_type_t::tls);
    auto& client_protection = client.get_tls_protection();
    client_protection.set_tls_version(tls1_3);
    client_protection.set_cipher_suite(0x1301);  // HRR selected AES-128-GCM-SHA256
    client_protection.set_flow(tls_flow_t::hello_retry_request);
    client_protection.get_secrets().assign(tls_secret_t::empty_hash, empty_hash);
    client.store_resumption_ticket(ticket);

    tls_handshake_client_hello client_hello(&client);
    client_hello.add_ciphersuite(0x1301);
    auto client_modes = new tls_extension_psk_key_exchange_modes(&client_hello);
    client_modes->add(1);  // psk_dhe_ke
    client_hello.get_extensions().add(client_modes);
    auto client_psk = new tls_extension_client_psk(&client_hello);
    client_hello.get_extensions().add(client_psk);

    binary_t psk_extension_wire;
    ret = client_psk->write(from_client, psk_extension_wire);
    _test_case.test(ret, __FUNCTION__, "serialize a SHA-256-compatible PSK extension after HRR");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == client_psk->get_identity_count(), __FUNCTION__, "retain the compatible cached ticket in ClientHello2");
    _test_case.assert(0x1301 == client_protection.get_cipher_suite(), __FUNCTION__, "do not replace the HRR-selected AES-128-GCM suite with the ticket's ChaCha20 suite");

    // The server may select this PSK because the ticket hash matches the HRR
    // suite. Its binder is deliberately left as the writer's placeholder so
    // parsing reaches binder verification and fails; suite state must still
    // remain fixed even on that terminal negative path.
    tls_session server;
    server.set_type(session_type_t::tls);
    auto& server_protection = server.get_tls_protection();
    server_protection.set_tls_version(tls1_3);
    server_protection.set_cipher_suite(0x1301);
    server_protection.set_flow(tls_flow_t::hello_retry_request);
    server_protection.get_secrets().assign(tls_secret_t::empty_hash, empty_hash);
    // Model the transcript state immediately after HRR. The PSK parser hashes
    // the complete ClientHello prefix (after the TLS record header), so a bare
    // extension buffer cannot exercise binder verification correctly.
    binary_t client_hello1_hash(32, 0x66);
    const binary_t hrr_message = {0x02, 0x00, 0x00, 0x04, 0x03, 0x03, 0xaa, 0xbb};
    binary_stream transcript_stream;
    transcript_stream.append(static_cast<uint8>(tls_handshake_type_t::message_hash))
        .append24(static_cast<uint32>(client_hello1_hash.size()))
        .append(client_hello1_hash)
        .append(hrr_message);
    binary_t transcript_prefix = transcript_stream.get();
    ret = server_protection.reset_transcript_hash(&server);
    _test_case.test(ret, __FUNCTION__, "reset the server transcript for the synthetic HRR");
    ret = server_protection.update_transcript_hash(&server, transcript_prefix.data(), transcript_prefix.size());
    _test_case.test(ret, __FUNCTION__, "seed the server transcript with message_hash and HRR");
    server_protection.get_secrets().assign(tls_secret_t::hello_retry_request_transcript_prefix, transcript_prefix);
    server.store_resumption_ticket(ticket);

    // Wrap the extension in a complete TLS record and ClientHello prefix. The
    // binder transcript ends immediately before the binders vector length;
    // this lets the parser reach calc_psk() and reject the zero placeholder
    // with decrypt_error rather than failing while reconstructing the hash.
    binary_stream client_hello_record_stream;
    client_hello_record_stream
        .append(binary_t{0x16, 0x03, 0x03, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,  // ClientHello handshake header
                         0x03, 0x03})                                           // legacy_version
        .append_n(32, 0x42)                                                     // random
        .append(binary_t{0x00,                                                  // legacy_session_id length
                         0x00, 0x02, 0x13, 0x01,                                // cipher_suites
                         0x01, 0x00,                                            // compression methods
                         0x00, 0x00});                                          // extensions length
    const size_t extension_offset = client_hello_record_stream.size();
    client_hello_record_stream.append(psk_extension_wire);
    binary_t client_hello_record = client_hello_record_stream.get();
    const size_t handshake_length = client_hello_record.size() - 9;
    client_hello_record[6] = static_cast<byte_t>((handshake_length >> 16) & 0xff);
    client_hello_record[7] = static_cast<byte_t>((handshake_length >> 8) & 0xff);
    client_hello_record[8] = static_cast<byte_t>(handshake_length & 0xff);
    const size_t record_length = client_hello_record.size() - 5;
    client_hello_record[3] = static_cast<byte_t>((record_length >> 8) & 0xff);
    client_hello_record[4] = static_cast<byte_t>(record_length & 0xff);
    const size_t extensions_length = client_hello_record.size() - extension_offset;
    client_hello_record[extension_offset - 2] = static_cast<byte_t>((extensions_length >> 8) & 0xff);
    client_hello_record[extension_offset - 1] = static_cast<byte_t>(extensions_length & 0xff);

    tls_handshake_client_hello server_hello(&server);
    tls_extension_client_psk server_psk(&server_hello);
    size_t pos = extension_offset;
    ret = server_psk.read(from_client, client_hello_record.data(), client_hello_record.size(), pos);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject the zero placeholder binder after selecting the matching ticket");
    _test_case.assert(0x1301 == server_protection.get_cipher_suite(), __FUNCTION__, "preserve the HRR-selected suite while validating a same-hash ticket binder");
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_ticket_cipher_suite), __FUNCTION__,
                      "clear provisional ticket cipher-suite metadata after binder verification fails");
    _test_case.assert(0xffff == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                      "do not commit a selected identity when binder verification fails");

    size_t decrypt_error_count = 0;
    decrypt_error_count = test_count_fatal_alert(server, from_client, tls_alertdesc_t::decrypt_error);
    _test_case.assert(1 == decrypt_error_count, __FUNCTION__, "report exactly one fatal decrypt_error for the placeholder binder");
}

void test_tls13_hrr_final_server_hello_reuses_selected_cipher_suite() {
    // Scenario under test: TLS 1.3 final ServerHello after HRR must reuse the selected cipher suite.
    // Action: attempt to change the selected cipher suite through both the server API and a peer ServerHello.
    // Expected: refuse a final ServerHello suite different from the HRR selection.
    _test_case.begin("TLS 1.3 final ServerHello after HRR must reuse the selected cipher suite");

    // The server API must not allow a final ServerHello to replace the suite
    // selected by HRR. Set a normal ServerHello random before choosing the
    // suite; a second HRR remains a separate unexpected_message case.
    tls_session server;
    server.set_type(session_type_t::tls);
    auto& server_protection = server.get_tls_protection();
    server_protection.set_tls_version(tls1_3);
    server_protection.set_cipher_suite(0x1301);
    server_protection.set_flow(tls_flow_t::hello_retry_request);
    tls_handshake_server_hello server_hello(&server);
    server_hello.set_random(binary_t(32, 0x42));
    return_t ret = server_hello.set_cipher_suite(0x1303);
    _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "refuse a final ServerHello suite different from the HRR selection");
    _test_case.assert(0x1301 == server_protection.get_cipher_suite(), __FUNCTION__, "preserve the server's HRR-selected cipher suite");
    ret = server_hello.set_cipher_suite("TLS_CHACHA20_POLY1305_SHA256");
    _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "refuse a different named cipher suite after HRR as well");
    _test_case.assert(0x1301 == server_protection.get_cipher_suite(), __FUNCTION__, "keep the HRR suite after both setter overloads reject a change");

    // A peer that sends a different final suite must be rejected before the
    // rest of the ServerHello extensions can mask the required alert.
    tls_session client;
    client.set_type(session_type_t::tls);
    auto& client_protection = client.get_tls_protection();
    client_protection.set_tls_version(tls1_3);
    client_protection.set_cipher_suite(0x1301);
    client_protection.set_flow(tls_flow_t::hello_retry_request);
    client.update_session_status(session_status_client_hello);
    client.update_session_status(session_status_hello_retry_request);
    client.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);

    // TLS record + ServerHello with a normal random, suite 0x1303, and an
    // empty extension vector. The suite mismatch must be diagnosed first.
    binary_stream server_hello_stream;
    server_hello_stream.append(binary_t{0x16, 0x03, 0x03, 0x00, 0x2c, 0x02, 0x00, 0x00, 0x28, 0x03, 0x03})
        .append_n(32, 0x42)
        .append(binary_t{0x00, 0x13, 0x03, 0x00, 0x00, 0x00});
    binary_t server_hello_wire = server_hello_stream.get();

    tls_records records;
    ret = records.read(&client, from_server, server_hello_wire);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a final ServerHello that changes the HRR-selected suite");
    _test_case.assert(0x1301 == client_protection.get_cipher_suite(), __FUNCTION__, "do not commit the mismatched final suite");

    size_t illegal_parameter_count = 0;
    illegal_parameter_count = test_count_fatal_alert(client, from_server, tls_alertdesc_t::illegal_parameter);
    _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "report exactly one fatal illegal_parameter for the suite change after HRR");
}
