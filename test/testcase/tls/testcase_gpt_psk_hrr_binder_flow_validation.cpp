/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_hrr_binder_flow_validation.cpp
 * @author GPT
 * @desc   ClientHello2 PSK binder validation helper.
 */

#include <algorithm>
#include <chrono>
#include <utility>

#include "testcase_gpt_common.hpp"
#include "testcase_gpt_psk_hrr_binder_flow_helpers.hpp"

void test_tls13_hrr_validates_clienthello2_binder(const char* function_name, tls_session& server, tls_session& client, const binary_t& client_hello1_wire,
                                                  const binary_t& client_hello2_wire, const binary_t& hrr_wire, const binary_t& in_flight_early_data_record,
                                                  binary_t& selected_server_hello_wire) {
    // Scenario under test: server validates the ClientHello2 PSK binder against the live HRR transcript.
    // Action: process ClientHello2, account for late in-flight early data, and independently reconstruct the binder transcript.
    // Expected: match client and server binder hashes to the RFC 8446 message_hash(ClientHello1), HRR, and truncated ClientHello2 transcript.
    return_t ret = errorcode_t::success;
    tls_records server_clienthello2_records;
    ret = server_clienthello2_records.read(&server, from_client, client_hello2_wire);
    _test_case.test(ret, function_name, "server validates ClientHello2 binder against its live HRR transcript");
    if (errorcode_t::success == ret) {
        const auto& early_state = server.get_session_info(from_server).get_keyvalue();
        _test_case.assert(0 == early_state.get(session_early_data_offered), function_name, "record that ClientHello2 did not re-offer early_data");
        _test_case.assert(1 == early_state.get(session_early_data_offered_initial), function_name, "retain ClientHello1 early-data state for late in-flight records");
        _test_case.assert(16 == early_state.get(session_early_data_discarded), function_name, "preserve the pre-ClientHello2 rejected-data skip count");
        _test_case.assert(32 == early_state.get(session_early_data_discard_limit), function_name, "preserve the configured HRR rejected-data skip budget");
        tls_records early_data_after_clienthello2_records;
        return_t late_early_data_ret = early_data_after_clienthello2_records.read(&server, from_client, in_flight_early_data_record);
        _test_case.test(late_early_data_ret, function_name, "skip a late ClientHello1 early-data record after ClientHello2");
        _test_case.assert(1 == early_data_after_clienthello2_records.size(), function_name, "consume the late in-flight early-data record");
        _test_case.assert(32 == early_state.get(session_early_data_discarded), function_name, "keep the HRR skip count cumulative across ClientHello2");
        _test_case.assert(1 == server.get_keyvalue().get(session_client_psk_identity_count), function_name, "refresh the server's PSK identity count from ClientHello2");
        _test_case.assert(tls_flow_t::hello_retry_request == server.get_tls_protection().get_flow(), function_name,
                          "preserve the HRR transcript flow after accepting the ClientHello2 PSK");
        _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_selected_identity), function_name, "retain selected_identity zero for the final ServerHello");
        const binary_t& client_binder_hash = client.get_tls_protection().get_secrets().get(tls_secret_t::resumption_binder_hash);
        const binary_t& server_binder_hash = server.get_tls_protection().get_secrets().get(tls_secret_t::resumption_binder_hash);
        _test_case.assert(!client_binder_hash.empty() && client_binder_hash == server_binder_hash, function_name,
                          "client and server derive the same binder transcript hash from the real HRR exchange");

        // Independently reconstruct the RFC 8446 HRR binder transcript from
        // the captured TLS records. This avoids relying only on client/server
        // agreement, which could hide a shared truncation-offset defect.
        constexpr size_t tls_record_header_size = 5;
        size_t actual_psk_body_pos = 0;
        size_t actual_psk_body_size = 0;
        bool actual_psk_found =
            test_find_client_hello_extension(client_hello2_wire, static_cast<uint16>(tls_extension_type_t::pre_shared_key), actual_psk_body_pos, actual_psk_body_size);
        bool actual_wire_valid = (client_hello1_wire.size() > tls_record_header_size + 4) && (hrr_wire.size() > tls_record_header_size + 4) &&
                                 (client_hello2_wire.size() > tls_record_header_size + 4) && (0x01 == client_hello1_wire[tls_record_header_size]) &&
                                 (0x02 == hrr_wire[tls_record_header_size]) && (0x01 == client_hello2_wire[tls_record_header_size]) && actual_psk_found &&
                                 (actual_psk_body_size >= 4);
        size_t actual_binder_list_offset = 0;
        if (actual_wire_valid) {
            uint16 actual_identities_length = test_read_u16(client_hello2_wire, actual_psk_body_pos);
            actual_binder_list_offset = actual_psk_body_pos + sizeof(uint16) + actual_identities_length;
            actual_wire_valid =
                (actual_binder_list_offset + sizeof(uint16) <= actual_psk_body_pos + actual_psk_body_size) && (actual_binder_list_offset <= client_hello2_wire.size());
        }
        _test_case.assert(actual_wire_valid, function_name, "locate the exact ClientHello2 binder truncation boundary in the captured wire message");
        if (actual_wire_valid) {
            binary_t client_hello1_handshake(client_hello1_wire.begin() + tls_record_header_size, client_hello1_wire.end());
            binary_t client_hello1_hash;
            openssl_digest independent_digest;
            ret = independent_digest.digest("sha256", client_hello1_handshake, client_hello1_hash);
            _test_case.test(ret, function_name, "independently hash the complete ClientHello1 handshake message");
            if (errorcode_t::success == ret) {
                binary_stream expected_hrr_transcript_builder;
                expected_hrr_transcript_builder.append(uint8(tls_handshake_type_t::message_hash))
                    .append24(static_cast<uint32>(client_hello1_hash.size()))
                    .append(client_hello1_hash)
                    .append(hrr_wire.data() + tls_record_header_size, hrr_wire.size() - tls_record_header_size)
                    .append(client_hello2_wire.data() + tls_record_header_size, actual_binder_list_offset - tls_record_header_size);
                binary_t expected_hrr_transcript = expected_hrr_transcript_builder.get();
                binary_t independent_binder_hash;
                ret = independent_digest.digest("sha256", expected_hrr_transcript, independent_binder_hash);
                _test_case.test(ret, function_name, "independently hash message_hash(ClientHello1), HRR, and truncated ClientHello2");
                if (errorcode_t::success == ret) {
                    _test_case.assert(independent_binder_hash == client_binder_hash, function_name,
                                      "match the independently reconstructed HRR binder transcript against the client value");
                    _test_case.assert(independent_binder_hash == server_binder_hash, function_name,
                                      "match the independently reconstructed HRR binder transcript against the server value");

                    // RFC 9846 permits the PSK-associated hash to differ from
                    // the HRR-selected suite hash. The synthetic message_hash
                    // above remains SHA-256, but the outer binder transcript
                    // must be re-hashed with the PSK hash (SHA-384 here).
                    binary_t expected_psk_hash_binder_transcript_hash;
                    ret = independent_digest.digest("sha384", expected_hrr_transcript, expected_psk_hash_binder_transcript_hash);
                    _test_case.test(ret, function_name, "independently hash the HRR binder transcript with the PSK-associated SHA-384 hash");
                    if (errorcode_t::success == ret) {
                        binary_t calculated_psk_hash_binder_transcript_hash;
                        ret =
                            client.get_tls_protection().calc_context_hash(&client, hash_algorithm_t::sha2_384, client_hello2_wire.data() + tls_record_header_size,
                                                                          actual_binder_list_offset - tls_record_header_size, calculated_psk_hash_binder_transcript_hash);
                        _test_case.test(ret, function_name, "calculate the HRR binder transcript with a PSK hash different from the negotiated SHA-256 hash");
                        if (errorcode_t::success == ret) {
                            _test_case.assert(48 == calculated_psk_hash_binder_transcript_hash.size(), function_name,
                                              "produce a SHA-384-sized binder transcript hash when the PSK hash differs from the HRR hash");
                            _test_case.assert(expected_psk_hash_binder_transcript_hash == calculated_psk_hash_binder_transcript_hash, function_name,
                                              "use SHA-256 only inside synthetic message_hash and SHA-384 for the outer binder transcript");

                            binary_t server_psk_hash_binder_transcript_hash;
                            ret =
                                server.get_tls_protection().calc_context_hash(&server, hash_algorithm_t::sha2_384, client_hello2_wire.data() + tls_record_header_size,
                                                                              actual_binder_list_offset - tls_record_header_size, server_psk_hash_binder_transcript_hash);
                            _test_case.test(ret, function_name, "calculate the same distinct-hash HRR binder transcript on the server");
                            if (errorcode_t::success == ret) {
                                _test_case.assert(expected_psk_hash_binder_transcript_hash == server_psk_hash_binder_transcript_hash, function_name,
                                                  "match the independently reconstructed SHA-384 transcript on the server");
                            }
                        }
                    }
                }
            }
        }
    }
}
