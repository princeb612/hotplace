/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_early_data_buffer_hrr.cpp
 * @author GPT
 * @desc   TLS 1.3 HelloRetryRequest early-data carry-over, discard accounting, and ClientHello counter lifecycle.
 */

#include <algorithm>
#include <atomic>
#include <chrono>
#include <thread>
#include <utility>

#include "testcase_gpt_common.hpp"

class test_tls13_client_hello_preprocess_probe : public tls_handshake_client_hello {
   public:
    using tls_handshake_client_hello::tls_handshake_client_hello;
    return_t preprocess(tls_direction_t dir, tls_io_operation_t opdir = tls_io_operation_t::read) { return do_preprocess(dir, opdir); }
};

static void test_tls13_fresh_client_hello_resets_rejected_early_data_counters(const char* test_name) {
    // Scenario under test: a fresh ClientHello starts a new rejected-early-data accounting epoch.
    // Action: seed discard byte and record counters, then process a fresh ClientHello.
    // Expected: reset counters and establish the new discard budget.
    tls_session fresh_session;
    fresh_session.set_type(session_type_t::tls);
    fresh_session.get_tls_protection().set_tls_version(tls1_3);
    fresh_session.get_tls_protection().set_flow(tls_flow_t::one_rtt);
    auto& fresh_state = fresh_session.get_session_info(from_server).get_keyvalue();
    fresh_state.set(session_early_data_discard_limit, 4096);
    fresh_state.set(session_early_data_discarded, 1024);
    fresh_state.set(session_early_data_discarded_records, 7);

    test_tls13_client_hello_preprocess_probe fresh_client_hello(&fresh_session);
    return_t ret = fresh_client_hello.preprocess(from_client);
    _test_case.test(ret, test_name, "start a fresh ClientHello processing epoch");
    _test_case.assert(0 == fresh_state.get(session_early_data_discard_limit), test_name, "clear the prior rejected-ciphertext byte limit");
    _test_case.assert(0 == fresh_state.get(session_early_data_discarded), test_name, "clear the prior rejected-ciphertext byte count");
    _test_case.assert(0 == fresh_state.get(session_early_data_discarded_records), test_name, "clear the prior rejected-record count together with its byte count");
}

static void test_tls13_client_hello2_preserves_rejected_early_data_counters(const char* test_name) {
    // Scenario under test: ClientHello2 preserves rejected-early-data accounting from ClientHello1.
    // Action: process ClientHello2 after HelloRetryRequest with existing discard counters.
    // Expected: retain the accumulated byte and record counts across the retry.
    tls_session hrr_session;
    hrr_session.set_type(session_type_t::tls);
    hrr_session.get_tls_protection().set_tls_version(tls1_3);
    hrr_session.get_tls_protection().set_flow(tls_flow_t::hello_retry_request);
    auto& hrr_state = hrr_session.get_session_info(from_server).get_keyvalue();
    hrr_state.set(session_early_data_discard_limit, 4096);
    hrr_state.set(session_early_data_discarded, 1024);
    hrr_state.set(session_early_data_discarded_records, 7);

    test_tls13_client_hello_preprocess_probe client_hello2(&hrr_session);
    return_t ret = client_hello2.preprocess(from_client);
    _test_case.test(ret, test_name, "process ClientHello2 after HelloRetryRequest");
    _test_case.assert(4096 == hrr_state.get(session_early_data_discard_limit), test_name, "preserve the original HRR discard byte limit");
    _test_case.assert(1024 == hrr_state.get(session_early_data_discarded), test_name, "preserve ciphertext already discarded after HRR");
    _test_case.assert(7 == hrr_state.get(session_early_data_discarded_records), test_name, "preserve the cumulative HRR record count");
}

void test_tls13_client_hello_resets_rejected_early_data_counters() {
    // Scenario under test: TLS 1.3 fresh ClientHello resets rejected early-data counters but ClientHello2 preserves them.
    // Action: compare a fresh ClientHello with ClientHello2 after HelloRetryRequest.
    // Expected: clear counters only for the fresh ClientHello processing epoch.
    _test_case.begin("TLS 1.3 fresh ClientHello resets rejected early-data counters but ClientHello2 preserves them");

    test_tls13_fresh_client_hello_resets_rejected_early_data_counters(__FUNCTION__);
    test_tls13_client_hello2_preserves_rejected_early_data_counters(__FUNCTION__);
}

static void test_tls13_hrr_drains_fragmented_early_data(const binary_t& hrr_random, const binary_t& in_flight_record) {
    // Scenario under test: drain fragmented in-flight 0-RTT records after committing HelloRetryRequest.
    // Action: split a pending early-data record at representative header and body boundaries before HRR.
    // Expected: account the rejected ciphertext exactly once as one record after the HRR decision.
    _test_case.begin("TLS 1.3 HelloRetryRequest drains fragmented in-flight early data");

    return_t ret = errorcode_t::success;

    const size_t hrr_record_split_sizes[] = {1, 4, 5, 6, in_flight_record.size() / 2};
    for (size_t i = 0; i < RTL_NUMBER_OF(hrr_record_split_sizes); ++i) {
        const size_t split_size = hrr_record_split_sizes[i];
        tls_session partitioned_hrr_session;
        partitioned_hrr_session.set_type(session_type_t::tls);
        auto& partitioned_protection = partitioned_hrr_session.get_tls_protection();
        partitioned_protection.set_tls_version(tls1_3);
        partitioned_protection.set_cipher_suite(0x1301);
        partitioned_protection.set_flow(tls_flow_t::zero_rtt);
        partitioned_protection.get_secrets().assign(tls_secret_t::server_hello_random, hrr_random);
        partitioned_protection.get_protection_context().add_supported_version(tls1_3);
        partitioned_hrr_session.update_session_status(session_status_client_hello);
        partitioned_hrr_session.get_keyvalue().set(session_server_psk_selected_identity, 0xffff);
        auto& partitioned_early_state = partitioned_hrr_session.get_session_info(from_server).get_keyvalue();
        partitioned_early_state.set(session_early_data_offered, 1);
        partitioned_early_state.set(session_early_data_offered_initial, 1);
        partitioned_early_state.set(session_early_data_discard_limit, 4096);
        auto partitioned_prosumer = partitioned_hrr_session.get_secure_prosumer();

        ret = partitioned_prosumer->produce(&partitioned_hrr_session, from_client, in_flight_record.data(), split_size);
        _test_case.test(ret, __FUNCTION__, "buffer the first fragment of an in-flight record before HRR");
        if (errorcode_t::success != ret) {
            return;
        }
        ret = partitioned_prosumer->produce(&partitioned_hrr_session, from_client, in_flight_record.data() + split_size, in_flight_record.size() - split_size);
        _test_case.test(ret, __FUNCTION__, "retain the complete fragmented 0-RTT record until HRR");
        if (errorcode_t::success != ret) {
            return;
        }
        _test_case.assert(0 == partitioned_early_state.get(session_early_data_discarded), __FUNCTION__, "do not account fragmented early data before the HRR decision");

        test_tls13_server_hello_postprocess_probe partitioned_hrr(&partitioned_hrr_session);
        partitioned_hrr.set_version(tls1_3);
        ret = partitioned_hrr.postprocess_write();
        _test_case.test(ret, __FUNCTION__, "drain fragmented in-flight 0-RTT after committing HRR");
        _test_case.assert(16 == partitioned_early_state.get(session_early_data_discarded), __FUNCTION__, "account fragmented HRR-rejected ciphertext exactly once");
        _test_case.assert(1 == partitioned_early_state.get(session_early_data_discarded_records), __FUNCTION__,
                          "count one fragmented record against the HRR discard ceiling");
    }
}
template <typename TProsumer, typename TEarlyState>
static void test_tls13_hrr_clienthello2_preserves_rejected_early_data_counters(tls_session& session, const TProsumer& prosumer, TEarlyState& early_state,
                                                                               const binary_t& in_flight_record, const char* test_name) {
    // Scenario under test: ClientHello2 does not reset the rejected 0-RTT discard ceiling.
    // Action: process the retry ClientHello while rejected early-data records remain buffered.
    // Expected: preserve the first flight's discard counters and configured limits.
    return_t ret = errorcode_t::success;
    // ClientHello2 still carries pre_shared_key, but it must not reset the
    // rejected-record ceiling accumulated for ClientHello1's 0-RTT flight.
    tls_handshake_client_hello client_hello2(&session);
    tls_extension_client_psk client_hello2_psk(&client_hello2);
    binary_stream client_hello2_psk_wire_builder(binary_t{0x00, 0x29, 0x00, 0x2c, 0x00, 0x07, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0x20});
    client_hello2_psk_wire_builder.append_n(32, 0x00);
    binary_t client_hello2_psk_wire = client_hello2_psk_wire_builder.get();
    size_t client_hello2_psk_pos = 0;
    ret = client_hello2_psk.read(from_client, client_hello2_psk_wire.data(), client_hello2_psk_wire.size(), client_hello2_psk_pos);
    _test_case.test(ret, test_name, "parse ClientHello2 pre_shared_key without resetting the HRR discard counter");
    _test_case.assert(1 == early_state.get(session_early_data_discarded_records), test_name, "preserve the rejected-record count across ClientHello2 PSK parsing");
    _test_case.assert(16 == early_state.get(session_early_data_discarded), test_name, "preserve the rejected-ciphertext byte count across ClientHello2 PSK parsing");

    binary_stream remaining_hrr_records_builder;
    for (size_t i = 0; i < 63; ++i) {
        remaining_hrr_records_builder.append(in_flight_record);
    }
    binary_t remaining_hrr_records = remaining_hrr_records_builder.get();
    ret = prosumer->produce(&session, from_client, remaining_hrr_records.data(), remaining_hrr_records.size());
    _test_case.test(ret, test_name, "accept the remaining rejected records up to the connection-wide 64-record ceiling");
    _test_case.assert(64 == early_state.get(session_early_data_discarded_records), test_name, "retain one cumulative 64-record ceiling across HRR and ClientHello2");

    ret = prosumer->produce(&session, from_client, in_flight_record.data(), in_flight_record.size());
    _test_case.assert(errorcode_t::overflow == ret, test_name, "reject the 65th rejected early-data record after ClientHello2");
    _test_case.assert(0 == session.get_session_status(), test_name, "abort after the cumulative rejected-record ceiling is exceeded");
    size_t hrr_overflow_alert_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::unexpected_message);
    _test_case.assert(1 == hrr_overflow_alert_count, test_name, "queue one fatal alert when the post-ClientHello2 record ceiling is exceeded");

    char output[32] = {};
    size_t consumed = 0;
    ret = prosumer->consume(0, 0, output, sizeof(output), &consumed);
    _test_case.assert(0 == consumed, test_name, "never deliver HRR-rejected early-data plaintext to the application");
}

static void test_tls13_hrr_rejects_buffered_early_data_over_discard_limit(const binary_t& hrr_random, const binary_t& in_flight_record, const char* test_name) {
    // Scenario under test: HelloRetryRequest rejects buffered early data beyond the discard limit.
    // Action: buffer more rejected ciphertext than the configured discard budget before HRR.
    // Expected: reject the over-limit flight without exceeding the configured bound.
    return_t ret = errorcode_t::success;
    tls_session over_limit_session;
    over_limit_session.set_type(session_type_t::tls);
    auto& over_limit_protection = over_limit_session.get_tls_protection();
    over_limit_protection.set_tls_version(tls1_3);
    over_limit_protection.set_cipher_suite(0x1301);
    over_limit_protection.set_flow(tls_flow_t::zero_rtt);
    over_limit_protection.get_secrets().assign(tls_secret_t::server_hello_random, hrr_random);
    over_limit_protection.get_protection_context().add_supported_version(tls1_3);
    over_limit_session.update_session_status(session_status_client_hello);
    over_limit_session.get_keyvalue().set(session_server_psk_selected_identity, 0xffff);
    auto& over_limit_state = over_limit_session.get_session_info(from_server).get_keyvalue();
    over_limit_state.set(session_early_data_offered, 1);
    over_limit_state.set(session_early_data_offered_initial, 1);
    over_limit_state.set(session_early_data_discard_limit, 8);
    auto over_limit_prosumer = over_limit_session.get_secure_prosumer();
    ret = over_limit_prosumer->produce(&over_limit_session, from_client, in_flight_record.data(), in_flight_record.size());
    _test_case.test(ret, test_name, "buffer the over-budget record before the HRR decision");

    test_tls13_server_hello_postprocess_probe over_limit_hrr(&over_limit_session);
    over_limit_hrr.set_version(tls1_3);
    ret = over_limit_hrr.postprocess_write();
    _test_case.assert(errorcode_t::overflow == ret, test_name, "enforce the rejected-ciphertext budget while committing HRR");
    _test_case.assert(0 == over_limit_session.get_session_status(), test_name, "abort the handshake when buffered HRR data exceeds the discard budget");
    size_t fatal_unexpected_message_count = test_count_fatal_alert(over_limit_session, from_client, tls_alertdesc_t::unexpected_message);
    _test_case.assert(1 == fatal_unexpected_message_count, test_name, "queue one fatal unexpected_message for over-budget HRR data");
}

void test_tls13_hrr_drains_buffered_early_data() {
    // Scenario under test: TLS 1.3 HelloRetryRequest drains already-buffered rejected early data.
    // Action: buffer in-flight 0-RTT while the early-data decision is pending.
    // Expected: drain the first flight after HRR and preserve its discard limits.
    _test_case.begin("TLS 1.3 HelloRetryRequest drains already-buffered rejected early data");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    protection.set_flow(tls_flow_t::zero_rtt);
    // The probe bypasses ServerHello serialization; provide the RFC-defined
    // HRR random so postprocess recognizes HRR before key-schedule processing.
    const binary_t hrr_random{0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
                              0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};
    protection.get_secrets().assign(tls_secret_t::server_hello_random, hrr_random);
    protection.get_protection_context().add_supported_version(tls1_3);
    session.update_session_status(session_status_client_hello);
    // HRR does not select a PSK identity. Keep the synthetic ServerHello
    // state explicit so calc() derives the zero-PSK early secret.
    session.get_keyvalue().set(session_server_psk_selected_identity, 0xffff);
    auto& early_state = session.get_session_info(from_server).get_keyvalue();
    early_state.set(session_early_data_offered, 1);
    early_state.set(session_early_data_offered_initial, 1);
    early_state.set(session_early_data_discard_limit, 4096);

    // Simulate a complete 0-RTT record coalesced after ClientHello1 while the
    // server has not yet committed its response.
    binary_stream in_flight_record_builder(binary_t{0x17, 0x03, 0x03, 0x00, 0x10});
    in_flight_record_builder.append_n(16, 0xaa);
    binary_t in_flight_record = in_flight_record_builder.get();
    auto prosumer = session.get_secure_prosumer();
    return_t ret = prosumer->produce(&session, from_client, in_flight_record.data(), in_flight_record.size());
    _test_case.test(ret, __FUNCTION__, "buffer in-flight 0-RTT while the early-data decision is pending");
    _test_case.assert(0 == early_state.get(session_early_data_discarded), __FUNCTION__, "do not discard the record before the server chooses its HRR response");

    test_tls13_server_hello_postprocess_probe hrr(&session);
    hrr.set_version(tls1_3);
    ret = hrr.postprocess_write();
    _test_case.test(ret, __FUNCTION__, "commit HelloRetryRequest and drain pending first-flight records");
    _test_case.assert(tls_flow_t::hello_retry_request == protection.get_flow(), __FUNCTION__, "enter HRR flow before processing buffered records");
    _test_case.assert(16 == early_state.get(session_early_data_discarded), __FUNCTION__,
                      "account for the buffered ciphertext as rejected early data immediately after HRR");
    _test_case.assert(1 == early_state.get(session_early_data_discarded_records), __FUNCTION__,
                      "count the drained HRR early-data record against the independent record ceiling");

    test_tls13_hrr_clienthello2_preserves_rejected_early_data_counters(session, prosumer, early_state, in_flight_record, __FUNCTION__);

    test_tls13_hrr_drains_fragmented_early_data(hrr_random, in_flight_record);

    test_tls13_hrr_rejects_buffered_early_data_over_discard_limit(hrr_random, in_flight_record, __FUNCTION__);
}

void test_tls13_hrr_rejected_early_data_discard_bounds() {
    // Scenario under test: TLS 1.3 HRR bounds discarded in-flight 0-RTT records.
    // Action: skip an in-flight rejected 0-RTT record during HRR.
    // Expected: consume one rejected record without exposing an error.
    _test_case.begin("TLS 1.3 HRR bounds discarded in-flight 0-RTT records");

    tls_session server;
    server.set_type(session_type_t::tls);
    auto& protection = server.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    protection.set_flow(tls_flow_t::hello_retry_request);
    server.update_session_status(session_status_hello_retry_request);
    server.set_early_data_discard_limit(1024);

    auto& early_state = server.get_session_info(from_server).get_keyvalue();
    early_state.set(session_early_data_offered_initial, 1);
    early_state.set(session_early_data_offered, 1);
    early_state.set(session_early_data_accepted, 0);
    early_state.set(session_early_data_discard_limit, 1024);
    early_state.set(session_early_data_discarded, 0);
    early_state.set(session_early_data_discarded_records, 0);

    // An opaque application_data record is intentionally not decryptable.
    // During HRR it must be skipped without attempting 0-RTT authentication.
    binary_stream rejected_record_builder(binary_t{0x17, 0x03, 0x03, 0x00, 0x10});
    rejected_record_builder.append_n(16, 0xa5);
    binary_t rejected_record = rejected_record_builder.get();

    for (size_t i = 0; i < 64; ++i) {
        tls_records records;
        return_t ret = records.read(&server, from_client, rejected_record);
        _test_case.test(ret, __FUNCTION__, "skip an in-flight rejected 0-RTT record during HRR");
        if (errorcode_t::success != ret) {
            break;
        }
        _test_case.assert(1 == records.size(), __FUNCTION__, "consume one rejected record without exposing an error");
        if (records.size()) {
            auto decoded = static_cast<tls_record_application_data*>(records.getat(0));
            _test_case.assert(decoded->get_binary().empty(), __FUNCTION__, "do not expose rejected 0-RTT ciphertext as plaintext");
        }
    }

    _test_case.assert(1024 == early_state.get(session_early_data_discarded), __FUNCTION__, "account the ciphertext bytes skipped during HRR");
    _test_case.assert(64 == early_state.get(session_early_data_discarded_records), __FUNCTION__, "account each skipped TLS record during HRR");

    tls_records over_limit_records;
    return_t over_limit_ret = over_limit_records.read(&server, from_client, rejected_record);
    _test_case.assert(errorcode_t::success != over_limit_ret, __FUNCTION__, "reject the sixty-fifth in-flight 0-RTT record");
    _test_case.assert(1024 == early_state.get(session_early_data_discarded), __FUNCTION__, "do not increase the discarded-byte counter after the record-count limit");
    _test_case.assert(64 == early_state.get(session_early_data_discarded_records), __FUNCTION__,
                      "do not increase the discarded-record counter after the record-count limit");

    // A separate session verifies that the configured byte budget is enforced
    // independently of the 64-record ceiling.
    tls_session byte_limited_server;
    byte_limited_server.set_type(session_type_t::tls);
    auto& byte_limited_protection = byte_limited_server.get_tls_protection();
    byte_limited_protection.set_tls_version(tls1_3);
    byte_limited_protection.set_cipher_suite(0x1301);
    byte_limited_protection.set_flow(tls_flow_t::hello_retry_request);
    byte_limited_server.update_session_status(session_status_hello_retry_request);
    byte_limited_server.set_early_data_discard_limit(15);
    auto& byte_limited_state = byte_limited_server.get_session_info(from_server).get_keyvalue();
    byte_limited_state.set(session_early_data_offered_initial, 1);
    byte_limited_state.set(session_early_data_discard_limit, 15);

    tls_records byte_limited_records;
    return_t byte_limited_ret = byte_limited_records.read(&byte_limited_server, from_client, rejected_record);
    _test_case.assert(errorcode_t::success != byte_limited_ret, __FUNCTION__, "reject a record larger than the configured ciphertext budget");
    _test_case.assert(0 == byte_limited_state.get(session_early_data_discarded), __FUNCTION__,
                      "leave the discarded-byte counter unchanged when the byte budget is exceeded");
    _test_case.assert(0 == byte_limited_state.get(session_early_data_discarded_records), __FUNCTION__,
                      "leave the discarded-record counter unchanged when the byte budget is exceeded");
}