/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_early_data_buffer_rejected.cpp
 * @author GPT
 * @desc   TLS 1.3 rejected 0-RTT discard limits, trial decryption, and handshake-key record continuation.
 */

#include <algorithm>
#include <atomic>
#include <chrono>
#include <thread>
#include <utility>

#include "testcase_gpt_common.hpp"

static void test_tls13_rejected_early_data_precedes_client_finished() {
    // Scenario under test: rejected 0-RTT data is followed by a valid Client Finished record.
    // Action: trial-decrypt the rejected record, then authenticate Client Finished with handshake keys.
    // Expected: restore the handshake record sequence and advance the handshake without a fatal alert.
    _test_case.begin("TLS 1.3 rejected early data precedes valid Client Finished");

    return_t ret = errorcode_t::success;
    // A rejected 0-RTT record may be followed immediately by the
    // client's first handshake-key-protected record. Exercise both records
    // through the real writer/reader so a failed trial decrypt must restore
    // the sequence number before Client Finished is authenticated.
    {
        auto configure_handshake = [](tls_session& endpoint) -> void {
            endpoint.set_type(session_type_t::tls);
            auto& endpoint_protection = endpoint.get_tls_protection();
            endpoint_protection.set_tls_version(tls1_3);
            endpoint_protection.set_cipher_suite(0x1301);
            endpoint_protection.set_flow(tls_flow_t::one_rtt);
            endpoint_protection.use_pre_master_secret(true);
            auto& secrets = endpoint_protection.get_secrets();
            secrets.assign(tls_secret_t::s_hs_traffic, binary_t(32, 0x11));
            secrets.assign(tls_secret_t::c_hs_traffic, binary_t(32, 0x22));
            secrets.assign(tls_secret_t::s_ap_traffic, binary_t(32, 0x33));
            secrets.assign(tls_secret_t::c_ap_traffic, binary_t(32, 0x44));
            secrets.assign(tls_secret_t::application, binary_t(32, 0x99));
            secrets.assign(tls_secret_t::handshake_server_key, binary_t(16, 0x55));
            secrets.assign(tls_secret_t::handshake_server_iv, binary_t(12, 0x66));
            secrets.assign(tls_secret_t::handshake_client_key, binary_t(16, 0x77));
            secrets.assign(tls_secret_t::handshake_client_iv, binary_t(12, 0x88));
            endpoint.update_session_status(session_status_server_hello);
            endpoint.update_session_status(session_status_encrypted_extensions);
            endpoint.update_session_status(session_status_server_cert_verified);
            endpoint.get_session_info(from_server).set_status(tls_handshake_type_t::certificate_verify);
            endpoint.get_session_info(from_server).begin_protection();
            endpoint.get_session_info(from_client).set_status(tls_handshake_type_t::server_hello);
            endpoint.get_session_info(from_client).begin_protection();
            endpoint.update_session_status(session_status_server_finished);
        };

        tls_session writer;
        tls_session reader;
        configure_handshake(writer);
        configure_handshake(reader);

        auto& reader_early_state = reader.get_session_info(from_server).get_keyvalue();
        reader_early_state.set(session_early_data_offered, 1);
        reader_early_state.set(session_early_data_offered_initial, 1);
        reader_early_state.set(session_early_data_accepted, 0);
        reader_early_state.set(session_early_data_discard_limit, 4096);
        reader_early_state.set(session_early_data_discarded, 0);
        reader_early_state.set(session_early_data_discarded_records, 0);

        tls_record_application_data outgoing_finished(&writer);
        outgoing_finished << new tls_handshake_finished(&writer);
        binary_t finished_wire;
        ret = outgoing_finished.write(from_client, finished_wire);
        _test_case.test(ret, __FUNCTION__, "write a valid Client Finished with the handshake traffic key");
        if (errorcode_t::success == ret) {
            binary_stream coalesced_wire_builder(binary_t{0x17, 0x03, 0x03, 0x00, 0x10});
            coalesced_wire_builder.append_n(16, 0xaa).append(finished_wire);
            binary_t coalesced_wire = coalesced_wire_builder.get();

            tls_records coalesced_records;
            ret = coalesced_records.read(&reader, from_client, coalesced_wire);
            _test_case.test(ret, __FUNCTION__, "discard rejected 0-RTT then authenticate the following Client Finished");
            _test_case.assert(2 == coalesced_records.size(), __FUNCTION__, "consume both the rejected record and the valid handshake record");
            if (2 == coalesced_records.size()) {
                auto rejected = static_cast<tls_record_application_data*>(coalesced_records.getat(0));
                _test_case.assert(rejected->get_binary().empty(), __FUNCTION__, "do not deliver rejected early-data plaintext");
                auto accepted = static_cast<tls_record_application_data*>(coalesced_records.getat(1));
                _test_case.assert(1 == accepted->get_handshakes().size(), __FUNCTION__, "parse Client Finished from the following record");
            }
            _test_case.assert(16 == reader_early_state.get(session_early_data_discarded), __FUNCTION__, "account for only the rejected ciphertext");
            _test_case.assert(1 == reader_early_state.get(session_early_data_discarded_records), __FUNCTION__, "count exactly one rejected record");
            _test_case.assert(0 != (reader.get_session_status() & session_status_client_finished), __FUNCTION__,
                              "advance the handshake after authenticating Client Finished");
            _test_case.assert(0 == reader.get_recordno(from_client), __FUNCTION__, "apply the Client Finished traffic-key transition after the successful trial decrypt");
            _test_case.assert(false == reader.has_alert(from_client, tls_alertlevel_t::fatal), __FUNCTION__,
                              "do not raise a fatal alert for the rejected record preceding valid Client Finished");
        }
    }
}

static void test_tls13_rejected_early_data_before_server_hello() {
    // Scenario under test: rejected 0-RTT data arrives before ServerHello.
    // Action: read the record before handshake traffic keys are established.
    // Expected: account for the rejected ciphertext without attempting handshake-key trial decryption.
    _test_case.begin("TLS 1.3 rejected early data arrives before ServerHello");

    return_t ret = errorcode_t::success;

    binary_stream rejected_record_builder(binary_t{0x17, 0x03, 0x03, 0x00, 0x10});
    rejected_record_builder.append_n(16, 0xaa);
    binary_t rejected_record = rejected_record_builder.get();
    tls_session pre_server_hello_session;
    pre_server_hello_session.set_type(session_type_t::tls);
    auto& pre_server_hello_protection = pre_server_hello_session.get_tls_protection();
    pre_server_hello_protection.set_tls_version(tls1_3);
    pre_server_hello_protection.set_cipher_suite(0x1301);
    pre_server_hello_protection.set_flow(tls_flow_t::one_rtt);
    pre_server_hello_session.update_session_status(session_status_client_hello);
    pre_server_hello_session.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    pre_server_hello_session.get_session_info(from_client).begin_protection();
    auto& pre_server_hello_state = pre_server_hello_session.get_session_info(from_server).get_keyvalue();
    pre_server_hello_state.set(session_early_data_offered, 1);
    pre_server_hello_state.set(session_early_data_accepted, 0);
    pre_server_hello_state.set(session_early_data_discard_limit, 4096);
    tls_records pre_server_hello_records;
    ret = pre_server_hello_records.read(&pre_server_hello_session, from_client, rejected_record);
    _test_case.test(ret, __FUNCTION__, "discard rejected 0-RTT records that arrive before ServerHello");
    _test_case.assert(16 == pre_server_hello_state.get(session_early_data_discarded), __FUNCTION__,
                      "account for rejected data received before handshake traffic keys exist");
}

static void test_tls13_hrr_skips_inflight_rejected_early_data_records(const char* test_name) {
    // Scenario under test: HelloRetryRequest drains in-flight rejected early-data records.
    // Action: process a fragmented 0-RTT record after the retry decision.
    // Expected: skip the rejected record and account for its ciphertext once.
    tls_session hrr_session;
    hrr_session.set_type(session_type_t::tls);
    auto& hrr_protection = hrr_session.get_tls_protection();
    hrr_protection.set_tls_version(tls1_3);
    hrr_protection.set_cipher_suite(0x1301);
    hrr_protection.set_flow(tls_flow_t::hello_retry_request);
    hrr_session.update_session_status(session_status_client_hello);
    hrr_session.update_session_status(session_status_hello_retry_request);
    hrr_session.get_session_info(from_client).begin_protection();
    auto& hrr_early_state = hrr_session.get_session_info(from_server).get_keyvalue();
    hrr_early_state.set(session_early_data_offered, 1);
    hrr_early_state.set(session_early_data_accepted, 0);
    hrr_early_state.set(session_early_data_discard_limit, 4096);
    binary_stream rejected_record_builder(binary_t{0x17, 0x03, 0x03, 0x00, 0x10});
    rejected_record_builder.append_n(16, 0xaa);
    binary_t rejected_record = rejected_record_builder.get();
    tls_records hrr_records;
    return_t ret = hrr_records.read(&hrr_session, from_client, rejected_record);
    _test_case.test(ret, test_name, "skip already-in-flight 0-RTT records after HelloRetryRequest");
    _test_case.assert(16 == hrr_early_state.get(session_early_data_discarded), test_name, "bound HRR early-data skipping by the configured ciphertext discard limit");
}

static void test_tls13_rejected_early_data_discard_limit_overflow(const char* test_name) {
    // Scenario under test: rejected TLS 1.3 early data exceeds the configured discard byte limit.
    // Action: deliver ciphertext whose cumulative size exceeds the discard budget.
    // Expected: stop consuming rejected records at the configured limit.
    tls_session over_limit_session;
    over_limit_session.set_type(session_type_t::tls);
    auto& over_limit_protection = over_limit_session.get_tls_protection();
    over_limit_protection.set_tls_version(tls1_3);
    over_limit_protection.set_cipher_suite(0x1301);
    over_limit_protection.set_flow(tls_flow_t::one_rtt);
    over_limit_session.update_session_status(session_status_client_hello);
    over_limit_session.update_session_status(session_status_server_hello);
    over_limit_session.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    over_limit_session.get_session_info(from_client).begin_protection();
    auto& over_limit_state = over_limit_session.get_session_info(from_server).get_keyvalue();
    over_limit_state.set(session_early_data_offered, 1);
    over_limit_state.set(session_early_data_accepted, 0);
    over_limit_state.set(session_early_data_discard_limit, 8);
    binary_stream rejected_record_builder(binary_t{0x17, 0x03, 0x03, 0x00, 0x10});
    rejected_record_builder.append_n(16, 0xaa);
    binary_t rejected_record = rejected_record_builder.get();
    tls_records over_limit_records;
    return_t ret = over_limit_records.read(&over_limit_session, from_client, rejected_record);
    _test_case.assert(errorcode_t::overflow == ret, test_name, "abort when rejected early-data ciphertext exceeds the configured skip limit");
    _test_case.assert(over_limit_session.has_alert(from_client, tls_alertlevel_t::fatal), test_name, "raise a fatal alert when the rejection skip bound is exceeded");
}

static void test_tls13_rejected_early_data_default_discard_limit(const char* test_name) {
    // Scenario under test: default rejected-early-data ciphertext discard budget.
    // Action: inspect the default limit and process a record within that bound.
    // Expected: use a bounded default budget independent of the accepted early-data limit.
    tls_session default_limit_session;
    _test_case.assert(1024 * 1024 == default_limit_session.get_early_data_discard_limit(), test_name, "use an independent bounded ciphertext discard budget by default");

    default_limit_session.set_type(session_type_t::tls);
    auto& default_protection = default_limit_session.get_tls_protection();
    default_protection.set_tls_version(tls1_3);
    default_protection.set_cipher_suite(0x1301);
    default_protection.set_flow(tls_flow_t::one_rtt);
    default_limit_session.update_session_status(session_status_client_hello);
    default_limit_session.update_session_status(session_status_server_hello);
    default_limit_session.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    default_limit_session.get_session_info(from_client).begin_protection();
    auto& default_state = default_limit_session.get_session_info(from_server).get_keyvalue();
    default_state.set(session_early_data_offered, 1);
    default_state.set(session_early_data_accepted, 0);
    default_state.set(session_early_data_discard_limit, default_limit_session.get_early_data_discard_limit());
    binary_stream rejected_record_builder(binary_t{0x17, 0x03, 0x03, 0x00, 0x10});
    rejected_record_builder.append_n(16, 0xaa);
    binary_t rejected_record = rejected_record_builder.get();
    tls_records default_records;
    return_t ret = default_records.read(&default_limit_session, from_client, rejected_record);
    _test_case.test(ret, test_name, "discard rejected ciphertext using the independent default budget without a per-session override");
    _test_case.assert(16 == default_state.get(session_early_data_discarded), test_name, "count the encrypted record body rather than the ticket plaintext allowance");
    _test_case.assert(1 == default_state.get(session_early_data_discarded_records), test_name, "count rejected records independently from ciphertext bytes");
}

static void test_tls13_rejected_early_data_record_count_limit(const char* test_name) {
    // Scenario under test: rejected TLS 1.3 early data is bounded by record count.
    // Action: exceed the configured number of discarded early-data records.
    // Expected: reject additional records after the count limit is reached.
    tls_session record_count_session;
    record_count_session.set_type(session_type_t::tls);
    auto& count_protection = record_count_session.get_tls_protection();
    count_protection.set_tls_version(tls1_3);
    count_protection.set_cipher_suite(0x1301);
    count_protection.set_flow(tls_flow_t::one_rtt);
    record_count_session.update_session_status(session_status_client_hello);
    record_count_session.update_session_status(session_status_server_hello);
    record_count_session.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    record_count_session.get_session_info(from_client).begin_protection();
    auto& count_state = record_count_session.get_session_info(from_server).get_keyvalue();
    count_state.set(session_early_data_offered, 1);
    count_state.set(session_early_data_accepted, 0);
    count_state.set(session_early_data_discard_limit, record_count_session.get_early_data_discard_limit());
    binary_stream rejected_record_builder(binary_t{0x17, 0x03, 0x03, 0x00, 0x10});
    rejected_record_builder.append_n(16, 0xaa);
    binary_t rejected_record = rejected_record_builder.get();
    return_t ret = errorcode_t::success;
    bool discarded_64_records = true;
    for (size_t i = 0; i < 64; ++i) {
        tls_records one_record;
        ret = one_record.read(&record_count_session, from_client, rejected_record);
        if (errorcode_t::success != ret) {
            discarded_64_records = false;
            break;
        }
    }
    _test_case.assert(discarded_64_records, test_name, "allow at most 64 rejected TLS records within the discard budget");
    _test_case.assert(64 == count_state.get(session_early_data_discarded_records), test_name, "account for all discarded records");
    tls_records sixty_fifth_record;
    ret = sixty_fifth_record.read(&record_count_session, from_client, rejected_record);
    _test_case.assert(errorcode_t::overflow == ret, test_name, "reject the 65th discarded early-data record");
}

static void test_tls13_rejected_early_data_empty_ciphertext_fragment(const char* test_name) {
    // Scenario under test: empty ciphertext fragments during rejected early-data processing.
    // Action: submit an empty protected-record fragment while early data is being discarded.
    // Expected: reject the empty fragment without changing discard counters or exposing plaintext.
    tls_session empty_record_session;
    empty_record_session.set_type(session_type_t::tls);
    auto& empty_protection = empty_record_session.get_tls_protection();
    empty_protection.set_tls_version(tls1_3);
    empty_protection.set_cipher_suite(0x1301);
    empty_protection.set_flow(tls_flow_t::zero_rtt);
    empty_record_session.update_session_status(session_status_client_hello);
    auto& empty_state = empty_record_session.get_session_info(from_server).get_keyvalue();
    empty_state.set(session_early_data_offered, 1);
    empty_state.set(session_early_data_accepted, 0);
    empty_state.set(session_early_data_discard_limit, empty_record_session.get_early_data_discard_limit());
    const binary_t empty_record_wire{0x17, 0x03, 0x03, 0x00, 0x00};
    tls_records empty_record;
    return_t ret = empty_record.read(&empty_record_session, from_client, empty_record_wire);
    _test_case.assert(errorcode_t::overflow == ret, test_name, "reject an empty ciphertext fragment instead of counting it as discarded early data");
}

void test_tls13_server_discards_rejected_early_data_records() {
    // Scenario under test: TLS 1.3 server discards rejected early-data records before Server Finished.
    // Action: trial-decrypt rejected 0-RTT with handshake keys and discard failed records.
    // Expected: consume the rejected early-data record.
    _test_case.begin("TLS 1.3 server discards rejected early-data records before Server Finished");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    protection.set_flow(tls_flow_t::one_rtt);
    session.update_session_status(session_status_client_hello);
    session.update_session_status(session_status_server_hello);
    session.get_session_info(from_client).begin_protection();
    auto& early_state = session.get_session_info(from_server).get_keyvalue();
    early_state.set(session_early_data_offered, 1);
    early_state.set(session_early_data_accepted, 0);
    early_state.set(session_early_data_discard_limit, 4096);
    early_state.set(session_early_data_discarded, 0);
    session.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);

    binary_stream rejected_record_builder(binary_t{0x17, 0x03, 0x03, 0x00, 0x10});
    rejected_record_builder.append_n(16, 0xaa);
    binary_t rejected_record = rejected_record_builder.get();
    tls_records records;
    return_t ret = records.read(&session, from_client, rejected_record);
    _test_case.test(ret, __FUNCTION__, "trial-decrypt rejected 0-RTT with handshake keys and discard failed records");
    _test_case.assert(1 == records.size(), __FUNCTION__, "consume the rejected early-data record");
    if (records.size()) {
        auto decoded = static_cast<tls_record_application_data*>(records.getat(0));
        _test_case.assert(decoded->get_binary().empty(), __FUNCTION__, "do not deliver rejected early-data plaintext");
    }
    _test_case.assert(false == session.has_alert(from_client, tls_alertlevel_t::fatal), __FUNCTION__,
                      "do not raise bad_record_mac for intentionally rejected 0-RTT data");
    _test_case.assert(16 == early_state.get(session_early_data_discarded), __FUNCTION__, "count discarded ciphertext against the configured early-data skip bound");
    uint64 recordno_after_rejected_record = session.get_session_info(from_client).get_recordno();
    _test_case.assert(0 == recordno_after_rejected_record, __FUNCTION__, "restore the handshake record sequence after failed trial decryption");

    test_tls13_rejected_early_data_precedes_client_finished();

    test_tls13_rejected_early_data_before_server_hello();

    test_tls13_hrr_skips_inflight_rejected_early_data_records(__FUNCTION__);

    test_tls13_rejected_early_data_discard_limit_overflow(__FUNCTION__);

    test_tls13_rejected_early_data_default_discard_limit(__FUNCTION__);

    test_tls13_rejected_early_data_record_count_limit(__FUNCTION__);

    test_tls13_rejected_early_data_empty_ciphertext_fragment(__FUNCTION__);
}

void test_tls13_rejected_early_data_trial_decrypt_success() {
    // Scenario under test: TLS 1.3 rejected early-data trial decryption accepts the first handshake-key record.
    // Action: write Server Finished under server handshake traffic keys.
    // Expected: successfully decoded Client Finished after rejecting 0-RTT.
    _test_case.begin("TLS 1.3 rejected early-data trial decryption accepts the first handshake-key record");

    auto configure = [](tls_session& session) -> void {
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);  // TLS_AES_128_GCM_SHA256
        protection.use_pre_master_secret(true);

        auto& secrets = protection.get_secrets();
        secrets.assign(tls_secret_t::s_hs_traffic, binary_t(32, 0x11));
        secrets.assign(tls_secret_t::c_hs_traffic, binary_t(32, 0x22));
        secrets.assign(tls_secret_t::s_ap_traffic, binary_t(32, 0x33));
        secrets.assign(tls_secret_t::c_ap_traffic, binary_t(32, 0x44));
        secrets.assign(tls_secret_t::application, binary_t(32, 0x99));
        secrets.assign(tls_secret_t::handshake_server_key, binary_t(16, 0x55));
        secrets.assign(tls_secret_t::handshake_server_iv, binary_t(12, 0x66));
        secrets.assign(tls_secret_t::handshake_client_key, binary_t(16, 0x77));
        secrets.assign(tls_secret_t::handshake_client_iv, binary_t(12, 0x88));

        session.update_session_status(session_status_server_hello);
        session.update_session_status(session_status_encrypted_extensions);
        session.update_session_status(session_status_server_cert_verified);
        session.get_session_info(from_server).set_status(tls_handshake_type_t::certificate_verify);
        session.get_session_info(from_server).begin_protection();
        session.get_session_info(from_client).set_status(tls_handshake_type_t::server_hello);
        session.get_session_info(from_client).begin_protection();
        session.set_recordno(from_server, 7);
        session.set_recordno(from_client, 9);
    };

    tls_session writer;
    tls_session reader;
    configure(writer);
    configure(reader);

    // Follow the TLS 1.3 handshake order: the client sends Finished only after
    // it has received and verified the server's Finished.
    tls_record_application_data outgoing_server_finished(&writer);
    outgoing_server_finished << new tls_handshake_finished(&writer);
    binary_t server_finished_wire;
    return_t ret = outgoing_server_finished.write(from_server, server_finished_wire);
    _test_case.test(ret, __FUNCTION__, "write Server Finished under server handshake traffic keys");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records decoded_server_finished;
    ret = decoded_server_finished.read(&reader, from_server, server_finished_wire);
    _test_case.test(ret, __FUNCTION__, "read Server Finished before client handshake completion");
    if (errorcode_t::success != ret) {
        return;
    }

    // The server has rejected the early-data offer and has not yet received
    // Client Finished. The next client record must therefore be trial-decrypted
    // with handshake traffic keys, not treated as a rejected 0-RTT fragment.
    auto& early_state = reader.get_session_info(from_server).get_keyvalue();
    early_state.set(session_early_data_offered, 1);
    early_state.set(session_early_data_accepted, 0);
    early_state.set(session_early_data_discard_limit, 4096);

    tls_record_application_data outgoing_finished(&writer);
    outgoing_finished << new tls_handshake_finished(&writer);
    binary_t finished_wire;
    ret = outgoing_finished.write(from_client, finished_wire);
    _test_case.test(ret, __FUNCTION__, "write Client Finished under client handshake traffic keys");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records decoded_finished;
    ret = decoded_finished.read(&reader, from_client, finished_wire);
    _test_case.test(ret, __FUNCTION__, "trial-decrypt and process the first valid post-rejection handshake record");
    if (errorcode_t::success != ret || 1 != decoded_finished.size()) {
        _test_case.assert(false, __FUNCTION__, "successfully decoded Client Finished after rejecting 0-RTT");
        return;
    }

    _test_case.assert(0 != (reader.get_session_status() & session_status_client_finished), __FUNCTION__, "record Client Finished after successful trial decryption");
    _test_case.assert(0 == early_state.get(session_early_data_discarded), __FUNCTION__,
                      "do not charge a successfully authenticated handshake record to the rejected-early-data discard budget");
    _test_case.assert(0 == early_state.get(session_early_data_discarded_records), __FUNCTION__,
                      "do not count a successfully authenticated handshake record as a discarded 0-RTT record");
    _test_case.assert(0 == reader.get_recordno(from_client), __FUNCTION__, "reset the client record sequence for the application epoch after Client Finished");
}

void test_tls13_rejected_early_data_trial_decryption_sequence() {
    // Scenario under test: TLS 1.3 rejected 0-RTT trial decryption restores record sequence.
    // Action: serialize a real client 0-RTT application_data record.
    // Expected: emit a protected 0-RTT record with the complete AES-GCM authentication tag.
    _test_case.begin("TLS 1.3 rejected 0-RTT trial decryption restores record sequence");

    constexpr uint16 cipher_suite = 0x1301;
    const binary_t early_key(16, 0x31);
    const binary_t early_iv(12, 0x32);
    const binary_t handshake_key(16, 0x41);
    const binary_t handshake_iv(12, 0x42);
    const binary_t application_data = {0x70, 0x69, 0x6e, 0x67};

    auto configure_writer = [&](tls_session& writer, tls_flow_t flow, tls_secret_t key_type, tls_secret_t iv_type, const binary_t& key, const binary_t& iv) {
        writer.set_type(session_type_t::tls);
        auto& protection = writer.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(cipher_suite);
        protection.set_flow(flow);
        protection.get_secrets().assign(key_type, key);
        protection.get_secrets().assign(iv_type, iv);
        writer.update_session_status(session_status_client_hello);
        writer.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
        if (tls_flow_t::zero_rtt == flow) {
            auto& early_state = writer.get_session_info(from_server).get_keyvalue();
            early_state.set(session_early_data_offered, 1);
            early_state.set(session_early_data_limit, 1024);
            early_state.set(session_early_data_sent, 0);
        } else {
            writer.update_session_status(session_status_server_hello);
        }
        // Record protection is an explicit session-info state; installing
        // traffic secrets and advancing handshake status alone is not enough.
        writer.get_session_info(from_client).begin_protection();
    };

    tls_session early_writer;
    configure_writer(early_writer, tls_flow_t::zero_rtt, tls_secret_t::c_e_traffic_key, tls_secret_t::c_e_traffic_iv, early_key, early_iv);
    tls_record_application_data early_record(&early_writer, application_data);
    binary_t rejected_early_wire;
    return_t ret = early_record.write(from_client, rejected_early_wire);
    _test_case.test(ret, __FUNCTION__, "serialize a real client 0-RTT application_data record");
    _test_case.assert(5 + application_data.size() + 1 + 16 == rejected_early_wire.size(), __FUNCTION__,
                      "emit a protected 0-RTT record with the complete AES-GCM authentication tag");

    tls_session handshake_writer;
    configure_writer(handshake_writer, tls_flow_t::one_rtt, tls_secret_t::handshake_client_key, tls_secret_t::handshake_client_iv, handshake_key, handshake_iv);
    // The writer must have sent Finished before ordinary application data can
    // be serialized. The receiver intentionally has not processed client
    // Finished, so this authenticated record must be rejected by message order.
    handshake_writer.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
    // The writer's Finished state selects the application-key slots for
    // serialization. Alias those slots to the handshake traffic key so the
    // deliberately premature application_data record is still authenticated
    // with the handshake key that the receiver is trial-decrypting.
    handshake_writer.get_tls_protection().get_secrets().assign(tls_secret_t::application_client_key, handshake_key);
    handshake_writer.get_tls_protection().get_secrets().assign(tls_secret_t::application_client_iv, handshake_iv);
    tls_record_application_data handshake_record(&handshake_writer, application_data);
    binary_t handshake_wire;
    ret = handshake_record.write(from_client, handshake_wire);
    _test_case.test(ret, __FUNCTION__, "serialize application_data with the handshake traffic key after the writer's Finished state");
    _test_case.assert(5 + application_data.size() + 1 + 16 == handshake_wire.size(), __FUNCTION__,
                      "emit TLSInnerPlaintext ciphertext plus the complete AES-GCM authentication tag");

    tls_session server;
    server.set_type(session_type_t::tls);
    auto& server_protection = server.get_tls_protection();
    server_protection.set_tls_version(tls1_3);
    server_protection.set_cipher_suite(cipher_suite);
    server_protection.set_flow(tls_flow_t::one_rtt);
    server_protection.get_secrets().assign(tls_secret_t::handshake_client_key, handshake_key);
    server_protection.get_secrets().assign(tls_secret_t::handshake_client_iv, handshake_iv);
    server.update_session_status(session_status_server_hello);
    server.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    server.get_session_info(from_client).begin_protection();

    auto& early_state = server.get_session_info(from_server).get_keyvalue();
    early_state.set(session_early_data_offered_initial, 1);
    early_state.set(session_early_data_offered, 1);
    early_state.set(session_early_data_accepted, 0);
    early_state.set(session_early_data_discard_limit, 4096);
    early_state.set(session_early_data_discarded, 0);
    early_state.set(session_early_data_discarded_records, 0);
    server.get_keyvalue().set(session_server_psk_selected_identity, 0xffff);

    if (errorcode_t::success == ret && false == rejected_early_wire.empty()) {
        tls_records rejected_records;
        ret = rejected_records.read(&server, from_client, rejected_early_wire);
        _test_case.test(ret, __FUNCTION__, "discard a real 0-RTT record that fails handshake-key trial decryption");
        uint64 recordno_after_rejected_early_data = server.get_session_info(from_client).get_recordno();
        _test_case.assert(0 == recordno_after_rejected_early_data, __FUNCTION__, "restore the client record number after failed trial decryption");
        _test_case.assert(1 == early_state.get(session_early_data_discarded_records), __FUNCTION__, "count the rejected 0-RTT record after authentication failure");
        _test_case.assert(rejected_early_wire.size() - 5 == early_state.get(session_early_data_discarded), __FUNCTION__, "account only the rejected ciphertext fragment");
        size_t bad_record_mac_count = test_count_fatal_alert(server, from_client, tls_alertdesc_t::bad_record_mac);
        _test_case.assert(0 == bad_record_mac_count, __FUNCTION__, "suppress bad_record_mac while probing rejected early data");
    }

    if (errorcode_t::success == ret && false == handshake_wire.empty()) {
        tls_records handshake_records;
        ret = handshake_records.read(&server, from_client, handshake_wire);
        _test_case.assert(errorcode_t::success != ret, __FUNCTION__,
                          "reject application_data before the client's Finished after successful handshake-key authentication");
        uint64 recordno_after_handshake_trial = server.get_session_info(from_client).get_recordno();
        _test_case.assert(1 == recordno_after_handshake_trial, __FUNCTION__, "keep the record number consumed by successful handshake-key trial decryption");
        _test_case.assert(1 == early_state.get(session_early_data_discarded_records), __FUNCTION__,
                          "do not count an authenticated handshake-key record as discarded early data");
        size_t unexpected_message_count = test_count_fatal_alert(server, from_client, tls_alertdesc_t::unexpected_message);
        _test_case.assert(1 == unexpected_message_count, __FUNCTION__, "report unexpected_message for application_data sent before the client's Finished");
    }
}

void test_tls13_rejected_early_data_ccm_authentication() {
    // Scenario under test: TLS 1.3 rejected 0-RTT CCM records distinguish authentication failure from handshake-key success.
    // Action: serialize a real TLS 1.3 AES-CCM 0-RTT record.
    // Expected: emit the CCM record with its complete 16-byte authentication tag.
    _test_case.begin("TLS 1.3 rejected 0-RTT CCM records distinguish authentication failure from handshake-key success");

    constexpr uint16 cipher_suite = 0x1304;  // TLS_AES_128_CCM_SHA256
    const binary_t early_key(16, 0x31);
    const binary_t early_iv(12, 0x32);
    const binary_t handshake_key(16, 0x41);
    const binary_t handshake_iv(12, 0x42);
    const binary_t application_data = {0x70, 0x69, 0x6e, 0x67};

    auto configure_writer = [&](tls_session& writer, tls_flow_t flow, tls_secret_t key_type, tls_secret_t iv_type, const binary_t& key, const binary_t& iv) {
        writer.set_type(session_type_t::tls);
        auto& protection = writer.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(cipher_suite);
        protection.set_flow(flow);
        protection.get_secrets().assign(key_type, key);
        protection.get_secrets().assign(iv_type, iv);
        writer.update_session_status(session_status_client_hello);
        writer.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
        if (tls_flow_t::zero_rtt == flow) {
            auto& early_state = writer.get_session_info(from_server).get_keyvalue();
            early_state.set(session_early_data_offered, 1);
            early_state.set(session_early_data_limit, 1024);
            early_state.set(session_early_data_sent, 0);
        } else {
            writer.update_session_status(session_status_server_hello);
        }
        writer.get_session_info(from_client).begin_protection();
    };

    tls_session early_writer;
    configure_writer(early_writer, tls_flow_t::zero_rtt, tls_secret_t::c_e_traffic_key, tls_secret_t::c_e_traffic_iv, early_key, early_iv);
    tls_record_application_data early_record(&early_writer, application_data);
    binary_t rejected_early_wire;
    return_t ret = early_record.write(from_client, rejected_early_wire);
    _test_case.test(ret, __FUNCTION__, "serialize a real TLS 1.3 AES-CCM 0-RTT record");
    _test_case.assert(5 + application_data.size() + 1 + 16 == rejected_early_wire.size(), __FUNCTION__,
                      "emit the CCM record with its complete 16-byte authentication tag");

    tls_session handshake_writer;
    configure_writer(handshake_writer, tls_flow_t::one_rtt, tls_secret_t::handshake_client_key, tls_secret_t::handshake_client_iv, handshake_key, handshake_iv);
    handshake_writer.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
    handshake_writer.get_tls_protection().get_secrets().assign(tls_secret_t::application_client_key, handshake_key);
    handshake_writer.get_tls_protection().get_secrets().assign(tls_secret_t::application_client_iv, handshake_iv);
    tls_record_application_data handshake_record(&handshake_writer, application_data);
    binary_t handshake_wire;
    ret = handshake_record.write(from_client, handshake_wire);
    _test_case.test(ret, __FUNCTION__, "serialize a handshake-key-protected AES-CCM record");
    _test_case.assert(5 + application_data.size() + 1 + 16 == handshake_wire.size(), __FUNCTION__,
                      "emit a handshake-key CCM record with its complete authentication tag");

    tls_session server;
    server.set_type(session_type_t::tls);
    auto& server_protection = server.get_tls_protection();
    server_protection.set_tls_version(tls1_3);
    server_protection.set_cipher_suite(cipher_suite);
    server_protection.set_flow(tls_flow_t::one_rtt);
    server_protection.get_secrets().assign(tls_secret_t::handshake_client_key, handshake_key);
    server_protection.get_secrets().assign(tls_secret_t::handshake_client_iv, handshake_iv);
    server.update_session_status(session_status_server_hello);
    server.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    server.get_session_info(from_client).begin_protection();

    auto& early_state = server.get_session_info(from_server).get_keyvalue();
    early_state.set(session_early_data_offered_initial, 1);
    early_state.set(session_early_data_offered, 1);
    early_state.set(session_early_data_accepted, 0);
    early_state.set(session_early_data_discard_limit, 4096);
    early_state.set(session_early_data_discarded, 0);
    early_state.set(session_early_data_discarded_records, 0);
    server.get_keyvalue().set(session_server_psk_selected_identity, 0xffff);

    if (errorcode_t::success == ret && false == rejected_early_wire.empty()) {
        tls_records rejected_records;
        ret = rejected_records.read(&server, from_client, rejected_early_wire);
        _test_case.test(ret, __FUNCTION__, "discard rejected 0-RTT ciphertext after CCM handshake-key authentication fails");
        uint64 recordno_after_failed_ccm_trial = server.get_session_info(from_client).get_recordno();
        _test_case.assert(0 == recordno_after_failed_ccm_trial, __FUNCTION__, "restore the record number after failed CCM trial authentication");
        _test_case.assert(1 == early_state.get(session_early_data_discarded_records), __FUNCTION__, "count the rejected CCM 0-RTT record");
        _test_case.assert(rejected_early_wire.size() - 5 == early_state.get(session_early_data_discarded), __FUNCTION__, "account the rejected CCM ciphertext fragment");
        size_t bad_record_mac_count = test_count_fatal_alert(server, from_client, tls_alertdesc_t::bad_record_mac);
        _test_case.assert(0 == bad_record_mac_count, __FUNCTION__, "suppress bad_record_mac for rejected CCM 0-RTT probing");
    }

    if (errorcode_t::success == ret && false == handshake_wire.empty()) {
        tls_records handshake_records;
        ret = handshake_records.read(&server, from_client, handshake_wire);
        _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "authenticate a handshake-key CCM record before rejecting its premature application_data message");
        uint64 recordno_after_successful_ccm_trial = server.get_session_info(from_client).get_recordno();
        _test_case.assert(1 == recordno_after_successful_ccm_trial, __FUNCTION__, "consume the record number after successful CCM handshake-key authentication");
        _test_case.assert(1 == early_state.get(session_early_data_discarded_records), __FUNCTION__,
                          "do not count authenticated CCM handshake ciphertext as discarded early data");
    }
}