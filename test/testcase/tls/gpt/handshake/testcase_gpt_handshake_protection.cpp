/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_handshake_protection.cpp
 * @author GPT
 * @desc   TLS 1.3 handshake protection transition and plaintext-window tests.
 */

#include <atomic>
#include <chrono>
#include <thread>

#include "testcase_gpt_common.hpp"

static void test_tls13_handshake_protection_duplicate_server_hello_guards() {
    // Scenario under test: TLS 1.3 rejects duplicate or out-of-phase ServerHello messages.
    // Action: exercise the plaintext reader, writer, and phase-validation paths.
    // Expected: reject duplicate ServerHello messages and roll back partial record output.

    _test_case.begin("TLS 1.3 rejects duplicate or out-of-phase ServerHello messages");
    {
        tls_session writer;
        writer.set_type(session_type_t::tls);
        writer.get_tls_protection().set_tls_version(tls1_3);
        writer.update_session_status(session_status_client_hello);
        writer.update_session_status(session_status_server_hello);
        writer.get_session_info(from_client).set_status(tls_handshake_type_t::server_hello);
        writer.get_session_info(from_server).set_status(tls_handshake_type_t::server_hello);
        writer.get_session_info(from_client).begin_protection();

        tls_record_handshake record(&writer);
        record << new tls_handshake_client_hello(&writer);
        binary_t wire;
        return_t ret = record.write(from_client, wire);
        _test_case.assert(errorcode_t::unexpected == ret, __FUNCTION__, "reject plaintext ClientHello writer after ServerHello");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no plaintext ClientHello after ServerHello");
        _test_case.assert(writer.get_session_info(from_client).apply_protection(), __FUNCTION__, "retain client protection after rejected plaintext ClientHello write");
    }

    {
        // Exercise the real record reader with two ServerHello messages in one
        // plaintext Handshake record. The first message advances the session;
        // the second must be rejected by its message-level phase guard.
        tls_session client;
        binary_t client_hello;
        return_t ret = test_client_supportedversion_clienthello(&client, tls1_3, tls1_3, client_hello);
        _test_case.test(ret, __FUNCTION__, "construct ClientHello state for coalesced ServerHello reader test");
        if (errorcode_t::success == ret) {
            // The ClientHello advertises TLS 1.3, but the negotiated version
            // is not committed until ServerHello is parsed. Seed the selected
            // version here because this fixture specifically exercises the
            // TLS 1.3 plaintext-record pre-scan before parsing either message.
            client.get_tls_protection().set_tls_version(tls1_3);

            size_t pos = 9 + 2 + 32;
            uint8 session_id_len = client_hello[pos++];
            binary_t session_id(client_hello.begin() + pos, client_hello.begin() + pos + session_id_len);
            pos += session_id_len;
            uint16 cipher_suites_len = test_read_u16(client_hello, pos);
            _test_case.assert(cipher_suites_len >= 2 && pos + 2 + cipher_suites_len <= client_hello.size(), __FUNCTION__, "ClientHello contains an offered cipher suite");
            pos += 2;
            uint16 cipher_suite = test_read_u16(client_hello, pos);

            binary_stream body_builder;
            body_builder.set_endian(true)
                .append(uint8(0x03))
                .append(uint8(0x03))
                .append_n(32, 0x00)
                .append(session_id_len)
                .append(session_id)
                .append(cipher_suite)
                .append(uint8(0))
                .append(uint8(0))
                .append(uint8(6))
                .append(uint8(0))
                .append(uint8(0x2b))
                .append(uint8(0))
                .append(uint8(2))
                .append(uint8(0x03))
                .append(uint8(0x04));
            const binary_t& body = body_builder.get();

            binary_stream handshake_builder;
            handshake_builder.set_endian(true).append(uint8(0x02)).append24(t_narrow_cast<uint32>(body.size())).append(body);
            const binary_t& handshake = handshake_builder.get();

            binary_stream coalesced_builder;
            coalesced_builder.append(handshake).append(handshake);
            const binary_t& coalesced = coalesced_builder.get();

            binary_stream wire_builder;
            wire_builder.set_endian(true).append(uint8(0x16)).append(uint8(0x03)).append(uint8(0x03)).append(t_narrow_cast<uint16>(coalesced.size())).append(coalesced);
            binary_t wire = wire_builder.get();

            tls_records records;
            ret = records.read(&client, from_server, wire);
            _test_case.assert(errorcode_t::unexpected == ret, __FUNCTION__, "reject duplicate ServerHello in one plaintext Handshake record");
            _test_case.assert(0 == client.get_session_status(), __FUNCTION__, "reset session state after coalesced duplicate ServerHello");
            _test_case.assert(0 == records.size(), __FUNCTION__, "do not publish a partially parsed coalesced Handshake record");

            size_t fatal_alert_count = 0;
            std::set<tls_alertdesc_t> fatal_alerts;
            fatal_alert_count = test_collect_fatal_alerts(client, from_server, fatal_alerts);
            _test_case.assert(1 == fatal_alert_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                              "queue exactly one fatal unexpected_message for duplicate ServerHello");
        }
    }

    {
        // Disable the default distinct-type constraint only for this test so the
        // writer can be given two ServerHello objects in one record collection.
        // Both messages use the production ServerHello body serializer; only the
        // postprocess hook is isolated from key-schedule setup.
        tls_session writer;
        writer.set_type(session_type_t::tls);
        writer.get_tls_protection().set_tls_version(tls1_3);
        writer.get_tls_protection().set_cipher_suite(0x1301);  // TLS_AES_128_GCM_SHA256
        writer.update_session_status(session_status_client_hello);
        writer.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
        writer.get_session_info(from_server).set_status(tls_handshake_type_t::client_hello);

        auto first = new test_tls13_server_hello_writer_probe(&writer);
        first->set_version(tls1_2);  // TLS 1.3 ServerHello legacy_version
        auto first_version = new tls_extension_server_supported_versions(first);
        first_version->set(tls1_3);
        first->get_extensions().add(first_version);

        auto second = new test_tls13_server_hello_writer_probe(&writer);
        second->set_version(tls1_2);
        auto second_version = new tls_extension_server_supported_versions(second);
        second_version->set(tls1_3);
        second->get_extensions().add(second_version);

        tls_record_handshake record(&writer);
        record.get_handshakes().get_container().set_flags(0);
        record << first;
        record << second;

        binary_t wire;
        return_t ret = record.write(from_server, wire);
        _test_case.assert(errorcode_t::unexpected == ret, __FUNCTION__, "reject duplicate ServerHello during record serialization");
        _test_case.assert(first->postprocessed() && (false == second->postprocessed()), __FUNCTION__,
                          "serialize and postprocess the first ServerHello before rejecting the second");
        _test_case.assert(first->serialized_body_valid(), __FUNCTION__,
                          "emit a structurally valid TLS 1.3 ServerHello with legacy_version, cipher suite, and supported_versions");
        _test_case.assert(wire.empty(), __FUNCTION__, "roll back the partially serialized duplicate ServerHello record");
        _test_case.assert(0 == writer.get_session_status(), __FUNCTION__, "reset session state after duplicate ServerHello writer rejection");

        size_t fatal_alert_count = 0;
        std::set<tls_alertdesc_t> fatal_alerts;
        fatal_alert_count = test_collect_fatal_alerts(writer, from_server, fatal_alerts);
        _test_case.assert(1 == fatal_alert_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                          "queue exactly one fatal unexpected_message for duplicate ServerHello writer");
    }

    {
        tls_session writer;
        writer.set_type(session_type_t::tls);
        writer.get_tls_protection().set_tls_version(tls1_3);
        writer.update_session_status(session_status_client_hello);
        writer.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
        writer.get_session_info(from_server).set_status(tls_handshake_type_t::client_hello);

        test_tls13_server_hello_phase_probe server_hello(&writer);
        return_t ret = server_hello.validate_phase(from_server);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "allow the first ServerHello after ClientHello");

        // Model the state transition performed by the first ServerHello.
        writer.get_session_info(from_client).set_status(tls_handshake_type_t::server_hello);
        writer.get_session_info(from_server).set_status(tls_handshake_type_t::server_hello);
        writer.update_session_status(session_status_server_hello);

        ret = server_hello.validate_phase(from_server);
        _test_case.assert(errorcode_t::unexpected == ret, __FUNCTION__, "reject a second ServerHello in the same plaintext flight");
    }

    {
        tls_session retry;
        retry.set_type(session_type_t::tls);
        retry.get_tls_protection().set_tls_version(tls1_3);
        retry.get_tls_protection().set_flow(tls_flow_t::hello_retry_request);
        retry.update_session_status(session_status_client_hello);
        retry.update_session_status(session_status_hello_retry_request);
        retry.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
        retry.get_session_info(from_server).set_status(tls_handshake_type_t::server_hello);

        test_tls13_server_hello_phase_probe server_hello(&retry);
        return_t ret = server_hello.validate_phase(from_server);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "allow the final ServerHello after the retry ClientHello");

        // The final ServerHello advances the client-side handshake cursor.
        retry.get_session_info(from_client).set_status(tls_handshake_type_t::server_hello);
        retry.get_session_info(from_server).set_status(tls_handshake_type_t::server_hello);
        retry.update_session_status(session_status_server_hello);
        ret = server_hello.validate_phase(from_server);
        _test_case.assert(errorcode_t::unexpected == ret, __FUNCTION__, "reject another ServerHello after the final ServerHello in an HRR handshake");
    }

    {
        tls_session writer;
        writer.set_type(session_type_t::tls);
        writer.get_tls_protection().set_tls_version(tls1_3);
        writer.update_session_status(session_status_client_hello);
        writer.update_session_status(session_status_server_hello);
        writer.get_session_info(from_client).set_status(tls_handshake_type_t::server_hello);
        writer.get_session_info(from_server).set_status(tls_handshake_type_t::server_hello);
        writer.get_session_info(from_server).begin_protection();

        tls_record_handshake record(&writer);
        record << new tls_handshake_server_hello(&writer);
        binary_t wire;
        return_t ret = record.write(from_server, wire);
        _test_case.assert(errorcode_t::unexpected == ret, __FUNCTION__, "reject duplicate plaintext ServerHello writer");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no duplicate plaintext ServerHello");
        _test_case.assert(writer.get_session_info(from_server).apply_protection(), __FUNCTION__, "retain server protection after rejected duplicate ServerHello write");
    }

    {
        tls_session writer;
        writer.set_type(session_type_t::tls);
        writer.get_tls_protection().set_tls_version(tls1_3);
        writer.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
        writer.get_session_info(from_server).set_status(tls_handshake_type_t::client_hello);

        tls_record_handshake record(&writer);
        auto failing_client_hello = new test_tls13_failing_client_hello(&writer);
        record << failing_client_hello;
        binary_t wire;
        return_t ret = record.write(from_client, wire);
        _test_case.assert(errorcode_t::unexpected == ret, __FUNCTION__, "propagate a failed plaintext ClientHello serialization");
        _test_case.assert(failing_client_hello->preprocess_called(), __FUNCTION__, "reach ClientHello preprocessing before the forced serialization failure");
        _test_case.assert(wire.empty(), __FUNCTION__, "roll back bytes from a failed plaintext ClientHello serialization");
        _test_case.assert(false == writer.get_session_info(from_client).apply_protection(), __FUNCTION__,
                          "leave client protection inactive when plaintext Handshake serialization fails");
    }
}

static void test_tls13_handshake_protection_server_hello_scheduling() {
    // Scenario under test: TLS 1.3 ServerHello scheduling changes record protection and sequence numbers.
    // Action: run the initial ServerHello, early-data, and HelloRetryRequest scheduling paths.
    // Expected: activate only the appropriate handshake protection and preserve early-data state.

    _test_case.begin("TLS 1.3 ServerHello scheduling changes record protection and sequence numbers");
    {
        tls_session session;
        session.get_tls_protection().set_tls_version(tls1_3);
        session.set_recordno(from_client, 7);
        session.set_recordno(from_server, 11);

        tls_handshake_server_hello server_hello(&session);
        server_hello.run_scheduled(from_server);

        _test_case.assert(session.get_session_info(from_client).apply_protection(), __FUNCTION__, "activate client-direction handshake protection after ServerHello");
        _test_case.assert(session.get_session_info(from_server).apply_protection(), __FUNCTION__, "activate server-direction handshake protection after ServerHello");
        _test_case.assert(0 == session.get_recordno(from_client), __FUNCTION__, "reset client handshake record number");
        _test_case.assert(0 == session.get_recordno(from_server), __FUNCTION__, "reset server handshake record number");

        tls_record_builder builder;
        auto record = builder.set(&session).set(tls_content_type_t::handshake).set(from_server).construct().build();
        _test_case.assert((nullptr != record) && (tls_content_type_t::application_data == record->get_type()), __FUNCTION__,
                          "select encrypted application_data encapsulation after ServerHello without CCS");
        if (record) {
            record->release();
        }
    }

    {
        tls_session session;
        session.set_type(session_type_t::tls);
        session.get_tls_protection().set_tls_version(tls1_3);
        session.get_tls_protection().set_flow(tls_flow_t::zero_rtt);
        session.get_session_info(from_client).begin_protection();  // early-data protection was activated after ClientHello
        session.set_recordno(from_client, 5);
        session.set_recordno(from_server, 7);

        tls_handshake_server_hello server_hello(&session);
        server_hello.run_scheduled(from_server);

        _test_case.assert(session.get_session_info(from_client).apply_protection(), __FUNCTION__, "keep client early-data protection active across ServerHello");
        _test_case.assert(5 == session.get_recordno(from_client), __FUNCTION__, "preserve client early-data sequence number until EndOfEarlyData");
        _test_case.assert(session.get_session_info(from_server).apply_protection(), __FUNCTION__, "activate server handshake protection after ServerHello");
        _test_case.assert(0 == session.get_recordno(from_server), __FUNCTION__, "reset server handshake sequence number after ServerHello");
    }

    {
        tls_session session;
        session.get_tls_protection().set_tls_version(tls1_3);
        session.get_tls_protection().set_flow(tls_flow_t::hello_retry_request);

        tls_handshake_server_hello hello_retry_request(&session);
        hello_retry_request.run_scheduled(from_server);

        _test_case.assert(false == session.get_session_info(from_client).apply_protection(), __FUNCTION__, "do not activate client protection for HelloRetryRequest");
        _test_case.assert(false == session.get_session_info(from_server).apply_protection(), __FUNCTION__, "do not activate server protection for HelloRetryRequest");

        tls_record_builder builder;
        auto record = builder.set(&session).set(tls_content_type_t::handshake).set(from_server).construct().build();
        _test_case.assert((nullptr != record) && (tls_content_type_t::handshake == record->get_type()), __FUNCTION__,
                          "keep HelloRetryRequest response path in plaintext");
        if (record) {
            record->release();
        }
    }
}

static void test_tls13_post_server_hello_fatal_reset_and_reuse(const char* function_name) {
    // Scenario under test: TLS 1.3 fatal plaintext-handshake errors reset handshake cursors without disabling protection.
    // Action: reject plaintext EncryptedExtensions after ServerHello, then process a fatal alert and a new connection ClientHello.
    // Expected: reset aggregate and directional handshake state, retain active protection, and allow a fresh connection.

    _test_case.begin("TLS 1.3 fatal plaintext-handshake errors reset handshake cursors without disabling protection");
    {
        tls_session reader;
        reader.set_type(session_type_t::tls);
        reader.get_tls_protection().set_tls_version(tls1_3);
        reader.update_session_status(session_status_client_hello);
        reader.update_session_status(session_status_server_hello);
        reader.get_session_info(from_client).set_status(tls_handshake_type_t::server_hello);
        reader.get_session_info(from_server).set_status(tls_handshake_type_t::server_hello);
        reader.get_session_info(from_client).begin_protection();
        reader.get_session_info(from_server).begin_protection();

        // A plaintext EncryptedExtensions message must not be accepted after ServerHello.
        binary_t record{0x16, 0x03, 0x03, 0x00, 0x06, 0x08, 0x00, 0x00, 0x02, 0x00, 0x00};
        tls_records records;
        return_t ret = records.read(&reader, from_server, record);
        _test_case.assert(errorcode_t::unexpected == ret, function_name, "reject plaintext EncryptedExtensions after ServerHello");

        size_t fatal_count = 0;
        std::set<tls_alertdesc_t> fatal_alerts;
        fatal_count = test_collect_fatal_alerts(reader, from_server, fatal_alerts);
        _test_case.assert(1 == fatal_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, function_name,
                          "queue exactly one fatal unexpected_message for plaintext post-ServerHello Handshake");
        _test_case.assert(reader.get_session_info(from_server).apply_protection(), function_name,
                          "do not clear active protection while rejecting a plaintext Handshake record");
        _test_case.assert(0 == reader.get_session_status(), function_name, "reset aggregate session status after fatal protocol error");
        _test_case.assert(tls_handshake_type_t::client_hello == reader.get_session_info(from_client).get_status(), function_name,
                          "reset client handshake cursor after fatal protocol error");
        _test_case.assert(tls_handshake_type_t::client_hello == reader.get_session_info(from_server).get_status(), function_name,
                          "reset server handshake cursor after fatal protocol error");

        // A new connection reuses the session object in PCAP replay. Its first
        // ClientHello must pass the initial-handshake phase guard after reset.
        binary_t next_connection_client_hello{0x16, 0x03, 0x03, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00};
        tls_records next_connection_records;
        ret = next_connection_records.read(&reader, from_client, next_connection_client_hello);
        _test_case.assert(false == (errorcode_t::unexpected == ret), function_name, "allow a new initial ClientHello after fatal-state reset");
    }

    {
        tls_session reader;
        reader.set_type(session_type_t::tls);
        reader.get_tls_protection().set_tls_version(tls1_3);
        reader.update_session_status(session_status_client_hello);
        reader.update_session_status(session_status_server_hello);
        reader.get_session_info(from_client).set_status(tls_handshake_type_t::server_hello);
        reader.get_session_info(from_server).set_status(tls_handshake_type_t::finished);

        // Fatal alerts may arrive as decrypted TLSInnerPlaintext. The common
        // plaintext parser must record the alert and reset both handshake cursors.
        tls_record_alert alert(&reader);
        binary_t alert_payload{(byte_t)tls_alertlevel_t::fatal, (byte_t)tls_alertdesc_t::certificate_unknown};
        size_t alert_pos = 0;
        return_t ret = alert.read_plaintext(from_server, alert_payload.data(), alert_payload.size(), alert_pos);
        _test_case.assert(errorcode_t::success == ret, function_name, "parse a fatal alert from decrypted TLS 1.3 content");
        _test_case.assert(0 == reader.get_session_status(), function_name, "reset aggregate status after fatal alert");
        _test_case.assert(tls_handshake_type_t::client_hello == reader.get_session_info(from_client).get_status(), function_name,
                          "reset client handshake cursor after fatal alert");
        _test_case.assert(tls_handshake_type_t::client_hello == reader.get_session_info(from_server).get_status(), function_name,
                          "reset server handshake cursor after fatal alert");

        size_t fatal_count = test_count_fatal_alert(reader, from_server, tls_alertdesc_t::certificate_unknown);
        _test_case.assert(1 == fatal_count, function_name, "preserve fatal alert when resetting handshake state");
    }
}

static void test_tls13_post_server_hello_rejects_plaintext_handshake_records(const char* function_name) {
    // Scenario under test: TLS 1.3 plaintext ClientHello and ServerHello are rejected after the final ServerHello.
    // Action: parse out-of-phase plaintext ClientHello and duplicate ServerHello records in both directions.
    // Expected: reject each record with one fatal unexpected_message while preserving active protection.

    _test_case.begin("TLS 1.3 plaintext ClientHello and ServerHello are rejected after the final ServerHello");
    auto verify_rejected_plaintext = [&](tls_direction_t dir, const binary_t& record, const char* message) -> void {
        tls_session reader;
        reader.set_type(session_type_t::tls);
        reader.get_tls_protection().set_tls_version(tls1_3);
        reader.get_tls_protection().set_flow(tls_flow_t::one_rtt);
        reader.update_session_status(session_status_client_hello);
        reader.update_session_status(session_status_server_hello);
        reader.get_session_info(from_client).set_status(tls_handshake_type_t::server_hello);
        reader.get_session_info(from_server).set_status(tls_handshake_type_t::server_hello);
        reader.get_session_info(dir).begin_protection();

        tls_records records;
        return_t ret = records.read(&reader, dir, record);
        _test_case.assert(errorcode_t::unexpected == ret, function_name, message);
        _test_case.assert(reader.get_session_info(dir).apply_protection(), function_name, "retain active protection when rejecting an out-of-phase plaintext Handshake");

        size_t fatal_count = 0;
        std::set<tls_alertdesc_t> fatal_alerts;
        fatal_count = test_collect_fatal_alerts(reader, dir, fatal_alerts);
        _test_case.assert(1 == fatal_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, function_name,
                          "queue exactly one fatal unexpected_message for an out-of-phase plaintext Handshake");
    };

    // A ClientHello or ServerHello after the final ServerHello must not reopen
    // the plaintext handshake window.
    verify_rejected_plaintext(from_client, binary_t{0x16, 0x03, 0x03, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00}, "reject plaintext ClientHello after the final ServerHello");
    verify_rejected_plaintext(from_server, binary_t{0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00},
                              "reject duplicate plaintext ServerHello after the final ServerHello");

    {
        tls_session reader;
        reader.set_type(session_type_t::tls);
        reader.get_tls_protection().set_tls_version(tls1_3);
        reader.get_tls_protection().set_flow(tls_flow_t::hello_retry_request);
        reader.update_session_status(session_status_client_hello);
        reader.update_session_status(session_status_hello_retry_request);
        reader.update_session_status(session_status_server_hello);
        reader.get_session_info(from_client).set_status(tls_handshake_type_t::server_hello);
        reader.get_session_info(from_server).set_status(tls_handshake_type_t::server_hello);
        reader.get_session_info(from_server).begin_protection();

        // The final ServerHello after HRR closes the plaintext handshake window
        // just like an initial ServerHello. A later plaintext ServerHello must
        // not be accepted merely because the connection used the retry flow.
        binary_t duplicate_server_hello{0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00};
        tls_records records;
        return_t ret = records.read(&reader, from_server, duplicate_server_hello);
        _test_case.assert(errorcode_t::unexpected == ret, function_name, "reject plaintext duplicate ServerHello after the final ServerHello in an HRR handshake");
        _test_case.assert(reader.get_session_info(from_server).apply_protection(), function_name,
                          "retain server-direction protection after rejecting post-HRR plaintext ServerHello");

        size_t fatal_count = 0;
        std::set<tls_alertdesc_t> fatal_alerts;
        fatal_count = test_collect_fatal_alerts(reader, from_server, fatal_alerts);
        _test_case.assert(1 == fatal_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, function_name,
                          "queue exactly one fatal unexpected_message for post-HRR plaintext ServerHello");
    }
}

static void test_tls13_hrr_plaintext_window_and_duplicate_server_hello_guards(const char* function_name) {
    // Scenario under test: HelloRetryRequest preserves the ClientHello2 plaintext window but closes it after the final ServerHello.
    // Action: reject duplicate post-HRR ServerHello, test its writer guard, and allow valid resumed or retry plaintext messages.
    // Expected: keep valid retry transitions available and reject duplicate plaintext ServerHello.

    _test_case.begin("HelloRetryRequest preserves the ClientHello2 plaintext window but closes it after the final ServerHello");
    {
        tls_session writer;
        writer.set_type(session_type_t::tls);
        writer.get_tls_protection().set_tls_version(tls1_3);
        writer.get_tls_protection().set_flow(tls_flow_t::hello_retry_request);
        writer.update_session_status(session_status_client_hello);
        writer.update_session_status(session_status_hello_retry_request);
        writer.update_session_status(session_status_server_hello);
        writer.get_session_info(from_client).set_status(tls_handshake_type_t::server_hello);
        writer.get_session_info(from_server).set_status(tls_handshake_type_t::server_hello);
        writer.get_session_info(from_server).begin_protection();

        tls_record_handshake record(&writer);
        record << new tls_handshake_server_hello(&writer);
        binary_t wire;
        return_t ret = record.write(from_server, wire);
        _test_case.assert(errorcode_t::unexpected == ret, function_name, "reject post-HRR duplicate ServerHello in the writer");
        _test_case.assert(wire.empty(), function_name, "emit no plaintext bytes for post-HRR duplicate ServerHello");
        _test_case.assert(writer.get_session_info(from_server).apply_protection(), function_name,
                          "retain server-direction protection after post-HRR duplicate ServerHello writer rejection");
    }

    {
        tls_session reader;
        reader.set_type(session_type_t::tls);
        reader.get_tls_protection().set_tls_version(tls1_3);
        reader.get_tls_protection().set_flow(tls_flow_t::one_rtt);
        reader.update_session_status(session_status_client_hello);
        reader.update_session_status(session_status_server_hello);
        reader.update_session_status(session_status_server_finished);
        reader.update_session_status(session_status_client_finished);
        reader.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
        reader.get_session_info(from_server).set_status(tls_handshake_type_t::finished);

        // RFC 8448 section 4 starts a resumed 0-RTT handshake on the
        // established session. The new ClientHello is valid after Finished.
        binary_t resumed_client_hello{0x16, 0x03, 0x03, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00};
        tls_records records;
        return_t ret = records.read(&reader, from_client, resumed_client_hello);
        _test_case.assert(false == (errorcode_t::unexpected == ret), function_name, "allow a resumed ClientHello after both Finished messages");
    }

    {
        tls_session reader;
        reader.set_type(session_type_t::tls);
        reader.get_tls_protection().set_tls_version(tls1_3);
        reader.get_tls_protection().set_flow(tls_flow_t::hello_retry_request);
        reader.update_session_status(session_status_hello_retry_request);
        reader.get_session_info(from_client).set_status(tls_handshake_type_t::server_hello);
        reader.get_session_info(from_server).set_status(tls_handshake_type_t::server_hello);

        // An empty ClientHello body is malformed, but it must reach the ClientHello
        // parser rather than being rejected as an out-of-phase plaintext record.
        binary_t retry_client_hello{0x16, 0x03, 0x03, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00};
        tls_records records;
        return_t ret = records.read(&reader, from_client, retry_client_hello);
        _test_case.assert(false == (errorcode_t::unexpected == ret), function_name, "keep the second ClientHello plaintext after HelloRetryRequest");
    }

    {
        tls_session reader;
        reader.set_type(session_type_t::tls);
        reader.get_tls_protection().set_tls_version(tls1_3);
        reader.get_tls_protection().set_flow(tls_flow_t::hello_retry_request);
        reader.update_session_status(session_status_client_hello);
        reader.update_session_status(session_status_hello_retry_request);
        reader.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
        reader.get_session_info(from_server).set_status(tls_handshake_type_t::server_hello);

        // Model the second ClientHello having been accepted after HRR.
        binary_t retry_server_hello{0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00};
        tls_records records;
        return_t ret = records.read(&reader, from_server, retry_server_hello);
        _test_case.assert(false == (errorcode_t::unexpected == ret), function_name, "keep the second ServerHello plaintext after the retry ClientHello");
    }
}

static void test_tls13_rejects_second_hrr_after_retry_client_hello(const char* function_name) {
    // Scenario under test: TLS 1.3 server rejects a second HelloRetryRequest.
    // Action: execute ServerHello post-processing once for the initial HRR and again after the retry ClientHello.
    // Expected: terminate the handshake with one fatal unexpected_message on the second HRR.

    _test_case.begin("TLS 1.3 server rejects a second HelloRetryRequest");
    {
        // Exercise the production ServerHello postprocess branch that handles
        // a second HelloRetryRequest. With no negotiated key-share group,
        // tls_protection::calc() returns warn_retry; the first call models the
        // initial HRR and the second models a retry ClientHello that still
        // cannot produce a usable share.
        tls_session session;
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        protection.get_protection_context().add_supported_version(tls1_3);
        session.update_session_status(session_status_client_hello);

        test_tls13_server_hello_postprocess_probe server_hello(&session);
        server_hello.set_version(tls1_3);

        return_t ret = server_hello.postprocess_read();
        _test_case.assert(errorcode_t::success == ret, function_name, "accept the first HelloRetryRequest in production ServerHello postprocess");
        _test_case.assert(session_status_hello_retry_request & session.get_session_status(), function_name, "record the first HelloRetryRequest state");
        _test_case.assert(tls_flow_t::hello_retry_request == protection.get_flow(), function_name, "enter HelloRetryRequest flow after the first retry");

        // Model receipt of the retry ClientHello while preserving the fact
        // that one HelloRetryRequest has already occurred.
        session.reset_session_status();
        session.update_session_status(session_status_hello_retry_request);
        session.update_session_status(session_status_client_hello);

        ret = server_hello.postprocess_read();
        _test_case.assert(errorcode_t::handshake_failure == ret, function_name, "abort a second HelloRetryRequest in production ServerHello postprocess");
        _test_case.assert(0 == session.get_session_status(), function_name, "reset aggregate handshake state after a second HelloRetryRequest");
        size_t fatal_count = 0;
        std::set<tls_alertdesc_t> fatal_alerts;
        fatal_count = test_collect_fatal_alerts(session, from_server, fatal_alerts);
        _test_case.assert(1 == fatal_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, function_name,
                          "queue exactly one fatal unexpected_message for a second HelloRetryRequest");
    }
}

static void test_tls13_handshake_protection_post_server_hello_plaintext_guards() {
    // Scenario under test: TLS 1.3 closes the plaintext handshake window after the final ServerHello.
    // Action: exercise fatal reset, out-of-phase plaintext rejection, HRR retry transitions, and second-HRR rejection.
    // Expected: reject out-of-phase plaintext messages while retaining valid new-connection and HRR transitions.
    test_tls13_post_server_hello_fatal_reset_and_reuse(__FUNCTION__);
    test_tls13_post_server_hello_rejects_plaintext_handshake_records(__FUNCTION__);
    test_tls13_hrr_plaintext_window_and_duplicate_server_hello_guards(__FUNCTION__);
    test_tls13_rejects_second_hrr_after_retry_client_hello(__FUNCTION__);
}

static void test_tls13_handshake_protection_transition() {
    // Ordered dispatcher: duplicate-message guards, ServerHello scheduling,
    // then post-ServerHello and HRR plaintext-window validation.
    test_tls13_handshake_protection_duplicate_server_hello_guards();
    test_tls13_handshake_protection_server_hello_scheduling();
    test_tls13_handshake_protection_post_server_hello_plaintext_guards();
}

void testcase_gpt_handshake_protection() { test_tls13_handshake_protection_transition(); }
