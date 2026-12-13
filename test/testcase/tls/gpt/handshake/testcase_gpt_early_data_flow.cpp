/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_early_data_flow.cpp
 * @author GPT
 * @desc   TLS 1.3 early-data flow, EndOfEarlyData, and Finished-direction scenarios.
 */

#include "testcase_gpt_common.hpp"

void test_tls13_fatal_reset_clears_hrr_flow() {
    // Scenario under test: TLS 1.3 fatal reset clears HelloRetryRequest flow.
    // Action: trigger a fatal reset while the session is in HRR flow.
    // Expected: clear aggregate handshake status after fatal failure.
    _test_case.begin("TLS 1.3 fatal reset clears HelloRetryRequest flow");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_flow(tls_flow_t::hello_retry_request);
    session.update_session_status(session_status_hello_retry_request);
    session.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    session.get_session_info(from_server).set_status(tls_handshake_type_t::server_hello);

    session.reset_session_status();

    _test_case.assert(0 == session.get_session_status(), __FUNCTION__, "clear aggregate handshake status after fatal failure");
    _test_case.assert(tls_flow_t::one_rtt == protection.get_flow(), __FUNCTION__, "do not retain HRR flow for a fresh handshake");
    _test_case.assert(tls_handshake_type_t::client_hello == session.get_session_info(from_client).get_status(), __FUNCTION__, "reset the client handshake cursor");
    _test_case.assert(tls_handshake_type_t::client_hello == session.get_session_info(from_server).get_status(), __FUNCTION__, "reset the server handshake cursor");

    protection.set_flow(tls_flow_t::zero_rtt);
    session.reset_session_status();
    _test_case.assert(tls_flow_t::zero_rtt == protection.get_flow(), __FUNCTION__, "preserve the active zero-RTT flow during status reset");

    protection.set_flow(tls_flow_t::one_rtt);
    session.reset_session_status();
    _test_case.assert(tls_flow_t::one_rtt == protection.get_flow(), __FUNCTION__, "preserve the active one-RTT flow during status reset");
}

void test_tls13_end_of_early_data_usage_reset() {
    // Scenario under test: TLS 1.3 EndOfEarlyData directional usage reset.
    // Action: serialize EndOfEarlyData and switch the client traffic key.
    // Expected: serialize exactly the empty EndOfEarlyData handshake message.
    _test_case.begin("TLS 1.3 EndOfEarlyData directional usage reset");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    protection.set_flow(tls_flow_t::zero_rtt);

    const binary_t client_handshake_secret(32, 0x11);
    const binary_t server_handshake_secret(32, 0x22);
    protection.get_secrets().assign(tls_secret_t::c_hs_traffic, client_handshake_secret);
    protection.get_secrets().assign(tls_secret_t::s_hs_traffic, server_handshake_secret);
    protection.reset_transcript_hash(&session);

    session.set_recordno(from_client, 5);
    session.set_recordno(from_server, 7);
    auto& client_usage = session.get_session_info(from_client).get_keyvalue();
    auto& server_usage = session.get_session_info(from_server).get_keyvalue();
    // Before Server Finished, client records still use early traffic keys.
    tls_secret_t client_key;
    tls_secret_t client_iv;
    return_t key_ret = protection.get_aead_key(&session, from_client, protection_space_t::tls, client_key, client_iv);
    _test_case.test(key_ret, __FUNCTION__, "select client early traffic keys before Server Finished");
    _test_case.assert(tls_secret_t::c_e_traffic_key == client_key, __FUNCTION__, "use the early traffic key before Server Finished");

    // Model the EncryptedExtensions acceptance and the preceding Server Finished.
    server_usage.set(session_early_data_offered, 1);
    server_usage.set(session_early_data_accepted, 1);
    client_usage.set(session_tls13_key_usage_bytes, 100);
    server_usage.set(session_tls13_key_usage_bytes, 200);
    session.update_session_status(session_status_server_finished);
    // Server Finished does not end the client's early-data record epoch.
    // EndOfEarlyData is still protected with the early traffic key.
    key_ret = protection.get_aead_key(&session, from_client, protection_space_t::tls, client_key, client_iv);
    _test_case.test(key_ret, __FUNCTION__, "select client early traffic keys after Server Finished and before EndOfEarlyData");
    _test_case.assert(tls_secret_t::c_e_traffic_key == client_key, __FUNCTION__, "protect EndOfEarlyData with the early traffic key");
    _test_case.assert(5 == session.get_recordno(from_client), __FUNCTION__, "preserve the early-data sequence until EndOfEarlyData is consumed");
    tls_handshake_end_of_early_data end_of_early_data(&session);
    binary_t handshake;
    return_t ret = end_of_early_data.write(from_client, handshake);
    _test_case.test(ret, __FUNCTION__, "serialize EndOfEarlyData and switch the client traffic key");
    const binary_t expected_end_of_early_data{(byte_t)tls_handshake_type_t::end_of_early_data, 0, 0, 0};
    _test_case.assert(expected_end_of_early_data == handshake, __FUNCTION__, "serialize exactly the empty EndOfEarlyData handshake message");

    if (errorcode_t::success == ret) {
        uint64 client_recordno = session.get_recordno(from_client);
        uint64 server_recordno = session.get_recordno(from_server);
        uint64 client_usage_bytes = client_usage.get(session_tls13_key_usage_bytes);
        uint64 server_usage_bytes = server_usage.get(session_tls13_key_usage_bytes);
        _test_case.assert(0 == client_recordno, __FUNCTION__, "reset the client sequence after EndOfEarlyData for handshake traffic keys");
        _test_case.assert(7 == server_recordno, __FUNCTION__, "preserve the server sequence because its traffic key did not change");
        _test_case.assert(0 == client_usage_bytes, __FUNCTION__, "reset client key usage when leaving early data");
        _test_case.assert(200 == server_usage_bytes, __FUNCTION__, "preserve server key usage across the client EndOfEarlyData message");
    }
}

void test_tls13_end_of_early_data_requires_server_finished() {
    // Scenario under test: TLS 1.3 EndOfEarlyData requires Server Finished.
    // Action: read EndOfEarlyData before the server Finished message.
    // Expected: reject EndOfEarlyData before Server Finished.
    _test_case.begin("TLS 1.3 EndOfEarlyData requires Server Finished");

    tls_session session;
    session.set_type(session_type_t::tls);
    session.get_tls_protection().set_tls_version(tls1_3);
    session.get_tls_protection().set_cipher_suite(0x1301);
    session.get_tls_protection().set_flow(tls_flow_t::zero_rtt);
    session.get_session_info(from_server).get_keyvalue().set(session_early_data_accepted, 1);

    tls_handshake_end_of_early_data end_of_early_data(&session);
    binary_t wire;
    return_t ret = end_of_early_data.write(from_client, wire);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject EndOfEarlyData before Server Finished");
    _test_case.assert(wire.empty(), __FUNCTION__, "emit no EndOfEarlyData bytes before Server Finished");

    size_t fatal_alert_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::unexpected_message);
    _test_case.assert(1 == fatal_alert_count, __FUNCTION__, "queue one fatal unexpected_message before Server Finished");
}

void test_tls13_end_of_early_data_read_validation() {
    // Scenario under test: TLS 1.3 EndOfEarlyData read validation.
    // Action: accept an empty EndOfEarlyData after server Finished.
    // Expected: mark the client early-data phase complete after a valid EndOfEarlyData.
    _test_case.begin("TLS 1.3 EndOfEarlyData read validation");

    auto prepare_session = [](tls_session& session, bool accepted, bool server_finished) {
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        protection.set_flow(tls_flow_t::zero_rtt);
        protection.get_secrets().assign(tls_secret_t::c_hs_traffic, binary_t(32, 0x11));
        protection.get_secrets().assign(tls_secret_t::s_hs_traffic, binary_t(32, 0x22));
        protection.reset_transcript_hash(&session);
        if (accepted) {
            session.get_session_info(from_server).get_keyvalue().set(session_early_data_accepted, 1);
        }
        if (server_finished) {
            session.update_session_status(session_status_server_finished);
        }
    };

    {
        tls_session session;
        prepare_session(session, true, true);
        tls_handshake_end_of_early_data end_of_early_data(&session);
        binary_t wire{(byte_t)tls_handshake_type_t::end_of_early_data, 0, 0, 0};
        size_t pos = 0;
        return_t ret = end_of_early_data.read(from_client, wire.data(), wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "accept an empty EndOfEarlyData after server Finished");
        _test_case.assert(1 == session.get_session_info(from_server).get_keyvalue().get(session_early_data_finished), __FUNCTION__,
                          "mark the client early-data phase complete after a valid EndOfEarlyData");
    }

    {
        tls_session session;
        prepare_session(session, true, true);
        tls_handshake_end_of_early_data end_of_early_data(&session);
        binary_t wire{(byte_t)tls_handshake_type_t::end_of_early_data, 0, 0, 1, 0};
        size_t pos = 0;
        return_t ret = end_of_early_data.read(from_client, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject a non-empty EndOfEarlyData body");
        size_t fatal_decode_error_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::decode_error);
        _test_case.assert(1 == fatal_decode_error_count, __FUNCTION__, "send one fatal decode_error for a non-empty EndOfEarlyData");
        _test_case.assert(0 == session.get_session_status(), __FUNCTION__, "reset handshake state after malformed EndOfEarlyData");
        _test_case.assert(0 == session.get_session_info(from_server).get_keyvalue().get(session_early_data_finished), __FUNCTION__,
                          "do not mark early data complete when EndOfEarlyData is malformed");
    }

    {
        tls_session session;
        prepare_session(session, true, true);
        session.update_session_status(session_status_client_cert);
        tls_handshake_end_of_early_data end_of_early_data(&session);
        binary_t wire;
        return_t ret = end_of_early_data.write(from_client, wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject EndOfEarlyData after client Certificate has already started the client flight");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no EndOfEarlyData after client authentication has started");
    }

    {
        tls_session session;
        prepare_session(session, true, true);
        session.update_session_status(session_status_client_cert_verified);
        tls_handshake_end_of_early_data end_of_early_data(&session);
        binary_t wire{(byte_t)tls_handshake_type_t::end_of_early_data, 0, 0, 0};
        size_t pos = 0;
        return_t ret = end_of_early_data.read(from_client, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject received EndOfEarlyData after client CertificateVerify");
        size_t fatal_unexpected_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::unexpected_message);
        _test_case.assert(1 == fatal_unexpected_count, __FUNCTION__, "send fatal unexpected_message for late EndOfEarlyData");
    }

    {
        tls_session session;
        prepare_session(session, false, true);
        tls_handshake_end_of_early_data end_of_early_data(&session);
        binary_t wire;
        return_t ret = end_of_early_data.write(from_client, wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject EndOfEarlyData when the server did not accept early data");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no EndOfEarlyData when early data was rejected");
        size_t fatal_unexpected_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::unexpected_message);
        _test_case.assert(1 == fatal_unexpected_count, __FUNCTION__, "send one fatal unexpected_message when EndOfEarlyData was not negotiated");
    }

    {
        tls_session session;
        prepare_session(session, true, true);
        tls_handshake_end_of_early_data end_of_early_data(&session);
        binary_t wire;
        return_t ret = end_of_early_data.write(from_server, wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject EndOfEarlyData in the server-to-client direction");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no server-to-client EndOfEarlyData");
    }

    {
        tls_session session;
        prepare_session(session, true, true);
        session.get_session_info(from_server).get_keyvalue().set(session_early_data_finished, 1);
        tls_handshake_end_of_early_data end_of_early_data(&session);
        binary_t wire;
        return_t ret = end_of_early_data.write(from_client, wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a duplicate EndOfEarlyData");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no bytes for a duplicate EndOfEarlyData");
    }

    {
        tls_session session;
        prepare_session(session, true, false);
        session.update_session_status(session_status_client_hello);
        session.update_session_status(session_status_server_hello);
        session.update_session_status(session_status_encrypted_extensions);
        tls_handshake_finished finished(&session);
        binary_t wire;
        return_t ret = finished.write(from_client, wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "require EndOfEarlyData before client Finished when early data was accepted");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no client Finished when accepted early data has not ended");
    }
}

void test_tls13_application_data_finished_direction_policy() {
    // Scenario under test: TLS 1.3 Application Data Finished direction policy.
    // Action: accept server Application Data after Server Finished but before Client Finished.
    // Expected: deliver server Application Data.
    _test_case.begin("TLS 1.3 Application Data Finished direction policy");

    {
        tls_session reader;
        tls_records records;
        return_t ret = test_read_tls13_application_data_with_finished_status(from_server, true, false, reader, records);
        _test_case.test(ret, __FUNCTION__, "accept server Application Data after Server Finished but before Client Finished");
        if (errorcode_t::success == ret && 1 == records.size()) {
            auto decoded = (tls_record_application_data*)records.getat(0);
            _test_case.assert(binary_t{'a', 'p', 'p'} == decoded->get_binary(), __FUNCTION__, "deliver server Application Data");
        } else {
            _test_case.assert(false, __FUNCTION__, "server Application Data record is available");
        }
    }

    {
        tls_session reader;
        tls_records records;
        return_t ret = test_read_tls13_application_data_with_finished_status(from_server, false, true, reader, records);
        _test_case.assert(errorcode_t::unexpected == ret, __FUNCTION__, "reject server Application Data before Server Finished");
        size_t fatal_alert_count = 0;
        fatal_alert_count = test_count_fatal_alert(reader, from_server, tls_alertdesc_t::unexpected_message);
        _test_case.assert(1 == fatal_alert_count, __FUNCTION__, "queue one fatal unexpected_message for early server Application Data");
        _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "reset state after early server Application Data");
    }

    {
        tls_session reader;
        tls_records records;
        return_t ret = test_read_tls13_application_data_with_finished_status(from_client, true, false, reader, records);
        _test_case.assert(errorcode_t::unexpected == ret, __FUNCTION__, "reject client Application Data before Client Finished");
        size_t fatal_alert_count = 0;
        fatal_alert_count = test_count_fatal_alert(reader, from_client, tls_alertdesc_t::unexpected_message);
        _test_case.assert(1 == fatal_alert_count, __FUNCTION__, "queue one fatal unexpected_message for early client Application Data");
        _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "reset state after early client Application Data");
    }

    {
        tls_session reader;
        tls_records records;
        return_t ret = test_read_tls13_application_data_with_finished_status(from_client, false, true, reader, records);
        _test_case.test(ret, __FUNCTION__, "accept client Application Data after Client Finished");
        if (errorcode_t::success == ret && 1 == records.size()) {
            auto decoded = (tls_record_application_data*)records.getat(0);
            _test_case.assert(binary_t{'a', 'p', 'p'} == decoded->get_binary(), __FUNCTION__, "deliver client Application Data");
        } else {
            _test_case.assert(false, __FUNCTION__, "client Application Data record is available");
        }
    }
}

void test_tls13_end_of_early_data_read_prerequisite_boundaries() {
    // Scenario under test: inbound EndOfEarlyData must satisfy every negotiated-flow prerequisite.
    // Action: read EndOfEarlyData with one prerequisite deliberately absent or already passed.
    // Expected: reject the message before decoding/post-processing and queue unexpected_message.
    _test_case.begin("TLS 1.3 inbound EndOfEarlyData enforces all flow prerequisites");

    auto verify_rejected = [](tls_version_t version, tls_flow_t flow, bool accepted, bool server_finished, uint32 client_status, bool already_finished,
                              tls_direction_t dir, const char* message) -> void {
        tls_session session;
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(version);
        protection.set_cipher_suite(0x1301);
        protection.set_flow(flow);
        auto& early_state = session.get_session_info(from_server).get_keyvalue();
        early_state.set(session_early_data_accepted, accepted ? 1 : 0);
        early_state.set(session_early_data_finished, already_finished ? 1 : 0);
        if (server_finished) {
            session.update_session_status(session_status_server_finished);
        }
        if (0 != client_status) {
            session.update_session_statuses(client_status);
        }

        tls_handshake_end_of_early_data end_of_early_data(&session);
        binary_t wire{(byte_t)tls_handshake_type_t::end_of_early_data, 0, 0, 0};
        size_t pos = 0;
        return_t ret = end_of_early_data.read(dir, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, message);
        _test_case.assert(1 == test_count_fatal_alert(session, dir, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue exactly one fatal unexpected_message for an invalid EndOfEarlyData position");
    };

    verify_rejected(tls1_3, tls_flow_t::zero_rtt, false, true, static_cast<session_status_t>(0), false, from_client,
                    "reject inbound EndOfEarlyData when the server did not accept early data");
    verify_rejected(tls1_3, tls_flow_t::zero_rtt, true, false, static_cast<session_status_t>(0), false, from_client,
                    "reject inbound EndOfEarlyData before Server Finished");
    verify_rejected(tls1_3, tls_flow_t::zero_rtt, true, true, session_status_client_cert, false, from_client, "reject inbound EndOfEarlyData after client Certificate");
    verify_rejected(tls1_3, tls_flow_t::zero_rtt, true, true, session_status_client_cert_verified, false, from_client,
                    "reject inbound EndOfEarlyData after client CertificateVerify");
    verify_rejected(tls1_3, tls_flow_t::zero_rtt, true, true, static_cast<session_status_t>(0), true, from_client, "reject duplicate inbound EndOfEarlyData");
    verify_rejected(tls1_3, tls_flow_t::one_rtt, true, true, static_cast<session_status_t>(0), false, from_client,
                    "reject inbound EndOfEarlyData outside the zero-RTT flow");
    verify_rejected(tls1_2, tls_flow_t::zero_rtt, true, true, static_cast<session_status_t>(0), false, from_client, "reject EndOfEarlyData for TLS 1.2");
    verify_rejected(tls1_3, tls_flow_t::zero_rtt, true, true, static_cast<session_status_t>(0), false, from_server, "reject server-to-client EndOfEarlyData");
}

void test_tls13_finished_requires_end_of_early_data_on_read() {
    // Scenario under test: a client Finished received during accepted 0-RTT must follow EndOfEarlyData.
    // Action: evaluate the inbound Finished prerequisite before and after EndOfEarlyData completion.
    // Expected: reject an unfinished early-data phase and accept the completed phase.
    _test_case.begin("TLS 1.3 inbound Finished requires EndOfEarlyData after accepted early data");

    class finished_preprocess_probe : public tls_handshake_finished {
       public:
        explicit finished_preprocess_probe(tls_session* session) : tls_handshake_finished(session) {}
        return_t run_preprocess(tls_direction_t dir) { return do_preprocess(dir, tls_io_operation_t::read); }
    };

    auto verify = [](bool early_data_finished) -> void {
        tls_session session;
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        protection.set_flow(tls_flow_t::zero_rtt);
        session.update_session_statuses(session_status_client_hello | session_status_server_hello | session_status_encrypted_extensions);
        session.get_session_info(from_server).get_keyvalue().set(session_early_data_accepted, 1);
        session.get_session_info(from_server).get_keyvalue().set(session_early_data_finished, early_data_finished ? 1 : 0);

        finished_preprocess_probe finished(&session);
        return_t ret = finished.run_preprocess(from_client);
        if (early_data_finished) {
            _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "accept inbound Client Finished after EndOfEarlyData");
            _test_case.assert(0 == test_count_fatal_alert(session, from_client, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                              "do not queue an alert after the accepted early-data phase has ended");
        } else {
            _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject inbound Client Finished before EndOfEarlyData");
            _test_case.assert(1 == test_count_fatal_alert(session, from_client, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                              "queue one fatal unexpected_message when EndOfEarlyData is missing");
        }
    };

    verify(false);
    verify(true);
}
