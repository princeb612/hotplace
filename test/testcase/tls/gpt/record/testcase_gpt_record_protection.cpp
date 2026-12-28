/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_record_protection.cpp
 * @author GPT
 * @desc   TLS record protection, directional state, and TLSInnerPlaintext boundaries.
 */

#include "testcase_gpt_common.hpp"

static void test_configure_tls12_ccs_session(tls_session& session) {
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_2);
    protection.set_cipher_suite(0xc02f);  // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    protection.get_secrets().assign(tls_secret_t::client_key, binary_t(16, 0x11));
    protection.get_secrets().assign(tls_secret_t::client_iv, binary_t(4, 0x21));
    protection.get_secrets().assign(tls_secret_t::server_key, binary_t(16, 0x12));
    protection.get_secrets().assign(tls_secret_t::server_iv, binary_t(4, 0x22));
    session.get_keyvalue().set(session_tls_version, tls1_2);
    session.update_session_status(session_status_server_key_exchange);
    session.update_session_status(session_status_client_key_exchange);
}

static void test_tls12_ccs_sequence_reset() {
    // Scenario under test: TLS 1.2 ChangeCipherSpec resets only the newly activated directional record sequence.
    // RFC 5246 §6.1: each directional connection state starts with sequence number zero.
    // Action: activate the client and server TLS 1.2 write/read states through CCS.
    // Expected: reset only the direction whose new protection state is activated.
    _test_case.begin("TLS 1.2 CCS resets directional record sequence numbers");

    const binary_t ccs_wire{0x14, 0x03, 0x03, 0x00, 0x01, 0x01};

    {
        tls_session writer;
        test_configure_tls12_ccs_session(writer);
        writer.set_recordno(from_client, 17);
        writer.set_recordno(from_server, 29);

        tls_record_change_cipher_spec ccs(&writer);
        binary_t client_wire;
        return_t ret = ccs.write(from_client, client_wire);
        _test_case.test(ret, __FUNCTION__, "write the initial client CCS");
        _test_case.assert(ccs_wire == client_wire, __FUNCTION__, "serialize a plaintext TLS 1.2 CCS record");
        _test_case.assert(0 == writer.get_recordno(from_client), __FUNCTION__, "reset the client write sequence at its CCS transition");
        _test_case.assert(29 == writer.get_recordno(from_server), __FUNCTION__, "preserve the independent server write sequence");
        _test_case.assert(writer.get_session_info(from_client).apply_protection(), __FUNCTION__, "activate client write protection after CCS");
        _test_case.assert(0xc02f == writer.get_session_info(from_client).get_active_cipher_suite(), __FUNCTION__, "activate the client cipher suite at its CCS");
        _test_case.assert(0 == writer.get_session_info(from_server).get_active_cipher_suite(), __FUNCTION__, "leave the server cipher suite unchanged until its CCS");

        writer.update_session_status(session_status_client_finished);
        writer.set_recordno(from_server, 31);
        binary_t server_wire;
        ret = ccs.write(from_server, server_wire);
        _test_case.test(ret, __FUNCTION__, "write the initial server CCS after Client Finished");
        _test_case.assert(ccs_wire == server_wire, __FUNCTION__, "serialize the server CCS as plaintext");
        _test_case.assert(0 == writer.get_recordno(from_server), __FUNCTION__, "reset the server write sequence at its CCS transition");
        _test_case.assert(0 == writer.get_recordno(from_client), __FUNCTION__, "preserve the already-reset client write sequence");
        _test_case.assert(0xc02f == writer.get_session_info(from_server).get_active_cipher_suite(), __FUNCTION__, "activate the server cipher suite at its CCS");
    }

    {
        tls_session reader;
        test_configure_tls12_ccs_session(reader);
        reader.set_recordno(from_client, 37);
        reader.set_recordno(from_server, 43);

        tls_record_change_cipher_spec ccs(&reader);
        size_t pos = 0;
        return_t ret = ccs.read(from_client, ccs_wire.data(), ccs_wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "read the initial client CCS");
        _test_case.assert(ccs_wire.size() == pos, __FUNCTION__, "consume the complete client CCS record");
        _test_case.assert(0 == reader.get_recordno(from_client), __FUNCTION__, "reset the client read sequence at its CCS transition");
        _test_case.assert(43 == reader.get_recordno(from_server), __FUNCTION__, "preserve the independent server read sequence");
        _test_case.assert(reader.get_session_info(from_client).apply_protection(), __FUNCTION__, "activate client read protection after CCS");
        _test_case.assert(0xc02f == reader.get_session_info(from_client).get_active_cipher_suite(), __FUNCTION__, "activate the inbound client cipher suite at its CCS");

        reader.update_session_status(session_status_client_finished);
        pos = 0;
        ret = ccs.read(from_server, ccs_wire.data(), ccs_wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "read the initial server CCS after Client Finished");
        _test_case.assert(ccs_wire.size() == pos, __FUNCTION__, "consume the complete server CCS record");
        _test_case.assert(0 == reader.get_recordno(from_server), __FUNCTION__, "reset the server read sequence at its CCS transition");
        _test_case.assert(0 == reader.get_recordno(from_client), __FUNCTION__, "preserve the already-reset client read sequence");
        _test_case.assert(0xc02f == reader.get_session_info(from_server).get_active_cipher_suite(), __FUNCTION__, "activate the inbound server cipher suite at its CCS");

        reader.set_recordno(from_client, 53);
        pos = 0;
        ret = ccs.read(from_client, ccs_wire.data(), ccs_wire.size(), pos);
        _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject an unauthenticated duplicate client CCS under active protection");
        _test_case.assert(0 != reader.get_recordno(from_client), __FUNCTION__, "do not reset the sequence number on a rejected second CCS");
        _test_case.assert(1 == test_count_fatal_alerts(reader, from_client), __FUNCTION__,
                          "queue one fatal alert for a duplicate CCS that fails active-state authentication");
    }

    {
        tls_session writer;
        test_configure_tls12_ccs_session(writer);
        writer.get_keyvalue().set(session_tls1_2_ticket_resumed, 1);
        writer.set_recordno(from_client, 61);
        writer.set_recordno(from_server, 67);

        tls_record_change_cipher_spec ccs(&writer);
        binary_t server_wire;
        return_t ret = ccs.write(from_server, server_wire);
        _test_case.test(ret, __FUNCTION__, "write the server CCS first in an abbreviated TLS 1.2 handshake");
        _test_case.assert(ccs_wire == server_wire, __FUNCTION__, "serialize the abbreviated server CCS as plaintext");
        _test_case.assert(0 == writer.get_recordno(from_server), __FUNCTION__, "reset the abbreviated server write sequence");
        _test_case.assert(61 == writer.get_recordno(from_client), __FUNCTION__, "preserve the client write sequence until its CCS");

        writer.update_session_status(session_status_server_finished);
        binary_t client_wire;
        ret = ccs.write(from_client, client_wire);
        _test_case.test(ret, __FUNCTION__, "write the client CCS after Server Finished in an abbreviated handshake");
        _test_case.assert(ccs_wire == client_wire, __FUNCTION__, "serialize the abbreviated client CCS as plaintext");
        _test_case.assert(0 == writer.get_recordno(from_client), __FUNCTION__, "reset the abbreviated client write sequence");
        _test_case.assert(0 == writer.get_recordno(from_server), __FUNCTION__, "preserve the already-reset server write sequence");
    }

    {
        tls_session reader;
        test_configure_tls12_ccs_session(reader);
        reader.get_keyvalue().set(session_tls1_2_ticket_resumed, 1);
        reader.set_recordno(from_client, 71);
        reader.set_recordno(from_server, 73);

        tls_record_change_cipher_spec ccs(&reader);
        size_t pos = 0;
        return_t ret = ccs.read(from_server, ccs_wire.data(), ccs_wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "read the server CCS first in an abbreviated TLS 1.2 handshake");
        _test_case.assert(ccs_wire.size() == pos, __FUNCTION__, "consume the abbreviated server CCS record");
        _test_case.assert(0 == reader.get_recordno(from_server), __FUNCTION__, "reset the abbreviated server read sequence");
        _test_case.assert(71 == reader.get_recordno(from_client), __FUNCTION__, "preserve the client read sequence until its CCS");

        reader.update_session_status(session_status_server_finished);
        pos = 0;
        ret = ccs.read(from_client, ccs_wire.data(), ccs_wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "read the client CCS after Server Finished in an abbreviated handshake");
        _test_case.assert(ccs_wire.size() == pos, __FUNCTION__, "consume the abbreviated client CCS record");
        _test_case.assert(0 == reader.get_recordno(from_client), __FUNCTION__, "reset the abbreviated client read sequence");
        _test_case.assert(0 == reader.get_recordno(from_server), __FUNCTION__, "preserve the already-reset server read sequence");
    }
}

static void test_tls13_aes_gcm_key_usage_boundaries(const char* function_name) {
    // Scenario under test: TLS 1.3 AES-GCM per-key record and plaintext-byte limits.
    // Action: exercise the AES-128-GCM record ceiling, AES-128-GCM byte ceiling, and AES-256-GCM record ceiling.
    // Expected: reserve the fatal-alert margin and reject application records beyond the configured usage boundary.
    constexpr uint64 aes_max_records = 23726566ULL;
    constexpr uint64 aes_max_plaintext = 388736063996ULL;
    const binary_t plaintext{'x', (byte_t)tls_content_type_t::application_data};
    {
        tls_session writer;
        tls_session reader;
        test_configure_tls13_inner_plaintext_session(writer);
        test_configure_tls13_inner_plaintext_session(reader);
        writer.set_recordno(from_client, aes_max_records - 3);
        reader.set_recordno(from_client, aes_max_records - 3);

        test_tls13_inner_plaintext_writer record(&writer);
        binary_t wire;
        return_t ret = record.write_inner_plaintext(from_client, plaintext, wire);
        _test_case.test(ret, function_name, "allow the final AES-GCM application record while reserving one alert slot");
        if (errorcode_t::success == ret) {
            uint64 writer_recordno = writer.get_recordno(from_client);
            _test_case.assert((aes_max_records - 2) == writer_recordno, function_name, "leave an alert record and one additional safety record unused");
            auto& writer_usage = writer.get_session_info(from_client).get_keyvalue();
            uint64 writer_usage_bytes = writer_usage.get(session_tls13_key_usage_bytes);
            _test_case.assert(plaintext.size() == writer_usage_bytes, function_name, "account the complete TLSInnerPlaintext bytes encrypted under the key");

            tls_records records;
            ret = records.read(&reader, from_client, wire);
            _test_case.test(ret, function_name, "receiver accepts a valid record at the sender's usage boundary");
            uint64 reader_recordno = reader.get_recordno(from_client);
            _test_case.assert((aes_max_records - 2) == reader_recordno, function_name, "receiver advances its sequence without enforcing sender usage limits");

            test_tls13_inner_plaintext_writer blocked(&writer);
            binary_t blocked_wire;
            ret = blocked.write_inner_plaintext(from_client, plaintext, blocked_wire);
            _test_case.assert(errorcode_t::exceed == ret && blocked_wire.empty(), function_name, "do not emit a record beyond the AES-GCM usage limit");
            writer_recordno = writer.get_recordno(from_client);
            _test_case.assert((aes_max_records - 2) == writer_recordno, function_name, "do not advance the record number after limit rejection");

            test_tls13_inner_plaintext_writer blocked_again(&writer);
            binary_t blocked_again_wire;
            ret = blocked_again.write_inner_plaintext(from_client, plaintext, blocked_again_wire);
            _test_case.assert(errorcode_t::exceed == ret && blocked_again_wire.empty(), function_name, "keep the exhausted key from encrypting additional data");

            size_t fatal_count = test_count_fatal_alert(writer, from_client, tls_alertdesc_t::internal_error);
            _test_case.assert(1 == fatal_count, function_name, "queue one fatal internal_error when the key usage limit is reached");
            uint32 writer_status = writer.get_session_status();
            _test_case.assert((session_status_server_hello & writer_status) != 0, function_name, "preserve handshake state so the queued fatal alert can be sent");

            const binary_t alert_plaintext{2, (byte_t)tls_alertdesc_t::internal_error, (byte_t)tls_content_type_t::alert};
            test_tls13_inner_plaintext_writer alert_record(&writer);
            binary_t alert_wire;
            ret = alert_record.write_inner_plaintext(from_client, alert_plaintext, alert_wire);
            _test_case.test(ret, function_name, "allow the reserved fatal Alert record while staying below the ceiling");
            writer_recordno = writer.get_recordno(from_client);
            _test_case.assert((aes_max_records - 1) == writer_recordno, function_name, "send the fatal Alert while remaining strictly below the record ceiling");
        }
    }

    {
        tls_session writer;
        test_configure_tls13_inner_plaintext_session(writer);
        auto& usage = writer.get_session_info(from_client).get_keyvalue();
        usage.set(session_tls13_key_usage_bytes, aes_max_plaintext - 6 - plaintext.size());

        test_tls13_inner_plaintext_writer record(&writer);
        binary_t wire;
        return_t ret = record.write_inner_plaintext(from_client, plaintext, wire);
        _test_case.test(ret, function_name, "allow plaintext usage up to the reserved fatal-alert boundary");
        uint64 usage_bytes = usage.get(session_tls13_key_usage_bytes);
        _test_case.assert((aes_max_plaintext - 6) == usage_bytes, function_name, "leave the fatal-alert reserve and a further safety margin");

        test_tls13_inner_plaintext_writer blocked(&writer);
        binary_t blocked_wire;
        ret = blocked.write_inner_plaintext(from_client, plaintext, blocked_wire);
        _test_case.assert(errorcode_t::exceed == ret && blocked_wire.empty(), function_name, "reject the byte-limit crossing before encryption");
        usage_bytes = usage.get(session_tls13_key_usage_bytes);
        _test_case.assert((aes_max_plaintext - 6) == usage_bytes, function_name, "do not account plaintext from a rejected encryption attempt");

        const binary_t alert_plaintext{2, (byte_t)tls_alertdesc_t::internal_error, (byte_t)tls_content_type_t::alert};
        test_tls13_inner_plaintext_writer alert_record(&writer);
        binary_t alert_wire;
        ret = alert_record.write_inner_plaintext(from_client, alert_plaintext, alert_wire);
        _test_case.test(ret, function_name, "allow the fatal Alert to consume the reserved plaintext bytes");
        usage_bytes = usage.get(session_tls13_key_usage_bytes);
        _test_case.assert((aes_max_plaintext - 3) == usage_bytes, function_name, "send the fatal Alert while remaining below the plaintext ceiling");
    }

    {
        tls_session writer;
        test_configure_tls13_inner_plaintext_session(writer);
        writer.get_tls_protection().set_cipher_suite(0x1302);
        writer.set_recordno(from_client, aes_max_records - 2);

        test_tls13_inner_plaintext_writer record(&writer);
        binary_t wire;
        return_t ret = record.write_inner_plaintext(from_client, plaintext, wire);
        _test_case.assert(errorcode_t::exceed == ret && wire.empty(), function_name, "refuse AES-256-GCM encryption at its per-key record boundary");
    }
}

static void test_tls13_ccm_and_aes256_key_usage_boundaries(const char* function_name) {
    // Scenario under test: TLS 1.3 AES-CCM and AES-256-GCM per-key usage limits.
    // Action: exercise record-count and plaintext-byte ceilings for both AEAD families.
    // Expected: reject the first record or byte beyond each cipher suite's usage budget.
    constexpr uint64 aes_max_plaintext = 388736063996ULL;
    constexpr uint64 ccm_max_records = (1ULL << 21);
    constexpr uint64 ccm_max_plaintext = (1ULL << 35);
    const binary_t plaintext{'x', (byte_t)tls_content_type_t::application_data};
    {
        const uint16 ccm_suites[] = {0x1304, 0x1305};
        for (size_t i = 0; i < 2; ++i) {
            tls_session writer;
            test_configure_tls13_inner_plaintext_session(writer);
            writer.get_tls_protection().set_cipher_suite(ccm_suites[i]);
            writer.set_recordno(from_client, ccm_max_records - 2);

            test_tls13_inner_plaintext_writer record(&writer);
            binary_t wire;
            return_t ret = record.write_inner_plaintext(from_client, plaintext, wire);
            _test_case.assert(errorcode_t::exceed == ret && wire.empty(), function_name, "refuse AES-CCM encryption at its per-key record boundary");
        }
    }

    {
        tls_session writer;
        test_configure_tls13_inner_plaintext_session(writer);
        writer.get_tls_protection().set_cipher_suite(0x1302);
        auto& usage = writer.get_session_info(from_client).get_keyvalue();
        usage.set(session_tls13_key_usage_bytes, aes_max_plaintext - 6 - plaintext.size());

        test_tls13_inner_plaintext_writer record(&writer);
        binary_t wire;
        return_t ret = record.write_inner_plaintext(from_client, plaintext, wire);
        _test_case.test(ret, function_name, "allow AES-256-GCM plaintext usage up to its reserved-alert boundary");
        uint64 usage_bytes = usage.get(session_tls13_key_usage_bytes);
        _test_case.assert((aes_max_plaintext - 6) == usage_bytes, function_name, "apply the AES-256-GCM per-key plaintext-byte ceiling");

        test_tls13_inner_plaintext_writer blocked(&writer);
        binary_t blocked_wire;
        ret = blocked.write_inner_plaintext(from_client, plaintext, blocked_wire);
        _test_case.assert(errorcode_t::exceed == ret && blocked_wire.empty(), function_name, "do not encrypt beyond the AES-256-GCM byte limit");
    }

    {
        const uint16 ccm_suites[] = {0x1304, 0x1305};
        for (size_t i = 0; i < 2; ++i) {
            tls_session writer;
            test_configure_tls13_inner_plaintext_session(writer);
            writer.get_tls_protection().set_cipher_suite(ccm_suites[i]);
            auto& usage = writer.get_session_info(from_client).get_keyvalue();
            usage.set(session_tls13_key_usage_bytes, ccm_max_plaintext - 6 - plaintext.size());

            test_tls13_inner_plaintext_writer record(&writer);
            binary_t wire;
            return_t ret = record.write_inner_plaintext(from_client, plaintext, wire);
            _test_case.test(ret, function_name, "allow AES-CCM plaintext usage up to its reserved-alert boundary");
            uint64 usage_bytes = usage.get(session_tls13_key_usage_bytes);
            _test_case.assert((ccm_max_plaintext - 6) == usage_bytes, function_name, "apply the AES-CCM per-key plaintext-byte ceiling");

            test_tls13_inner_plaintext_writer blocked(&writer);
            binary_t blocked_wire;
            ret = blocked.write_inner_plaintext(from_client, plaintext, blocked_wire);
            _test_case.assert(errorcode_t::exceed == ret && blocked_wire.empty(), function_name, "do not encrypt beyond the AES-CCM byte limit");
        }
    }
}

static void test_tls13_chacha_early_data_and_directional_usage_limits(const char* function_name) {
    // Scenario under test: TLS 1.3 ChaCha20, early-data, and directional key-usage limits.
    // Action: test sequence exhaustion, non-updatable 0-RTT exhaustion, and key-change counter resets.
    // Expected: reserve the fatal-alert margin, require closure for exhausted early-data keys, and reset only the changed direction.
    constexpr uint64 aes_max_records = 23726566ULL;
    const binary_t plaintext{'x', (byte_t)tls_content_type_t::application_data};
    {
        tls_session writer;
        test_configure_tls13_inner_plaintext_session(writer);
        writer.get_tls_protection().set_cipher_suite(0x1303);
        writer.set_recordno(from_client, (~static_cast<uint64>(0)) - 2);

        test_tls13_inner_plaintext_writer record(&writer);
        binary_t wire;
        return_t ret = record.write_inner_plaintext(from_client, plaintext, wire);
        _test_case.assert(errorcode_t::exceed == ret && wire.empty(), function_name, "refuse application encryption before the 64-bit record sequence wraps");

        const binary_t alert_plaintext{2, (byte_t)tls_alertdesc_t::internal_error, (byte_t)tls_content_type_t::alert};
        test_tls13_inner_plaintext_writer alert_record(&writer);
        binary_t alert_wire;
        ret = alert_record.write_inner_plaintext(from_client, alert_plaintext, alert_wire);
        _test_case.test(ret, function_name, "allow the reserved ChaCha20-Poly1305 Alert sequence without approaching wrap");
        uint64 writer_recordno = writer.get_recordno(from_client);
        _test_case.assert((~static_cast<uint64>(0)) - 1 == writer_recordno, function_name, "stop before the ChaCha20 sequence reaches its terminal value");
    }

    {
        tls_session writer;
        test_configure_tls13_inner_plaintext_session(writer);
        auto& protection = writer.get_tls_protection();
        protection.set_flow(tls_flow_t::zero_rtt);
        const binary_t key(16, 0x31);
        const binary_t iv(12, 0x42);
        protection.get_secrets().assign(tls_secret_t::c_e_traffic_key, key);
        protection.get_secrets().assign(tls_secret_t::c_e_traffic_iv, iv);
        writer.reset_session_status();
        writer.update_session_status(session_status_client_hello);
        writer.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
        writer.get_session_info(from_client).begin_protection();
        writer.set_recordno(from_client, aes_max_records - 2);

        test_tls13_inner_plaintext_writer record(&writer);
        binary_t wire;
        return_t ret = record.write_inner_plaintext(from_client, plaintext, wire);
        _test_case.assert(errorcode_t::exceed == ret && wire.empty(), function_name, "do not rely on KeyUpdate for non-updatable early data");

        const binary_t alert_plaintext{2, (byte_t)tls_alertdesc_t::internal_error, (byte_t)tls_content_type_t::alert};
        test_tls13_inner_plaintext_writer alert_record(&writer);
        binary_t alert_wire;
        ret = alert_record.write_inner_plaintext(from_client, alert_plaintext, alert_wire);
        _test_case.assert(errorcode_t::exceed == ret && alert_wire.empty(), function_name, "require transport closure when early-data key usage is exhausted");
    }

    {
        tls_session session;
        test_configure_tls13_inner_plaintext_session(session);
        auto& client_usage = session.get_session_info(from_client).get_keyvalue();
        auto& server_usage = session.get_session_info(from_server).get_keyvalue();
        client_usage.set(session_tls13_key_usage_bytes, 99);
        server_usage.set(session_tls13_key_usage_bytes, 77);
        session.reset_recordno(from_client);
        uint64 reset_client_usage_bytes = client_usage.get(session_tls13_key_usage_bytes);
        uint64 unchanged_server_usage_bytes = server_usage.get(session_tls13_key_usage_bytes);
        _test_case.assert(0 == reset_client_usage_bytes, function_name, "reset byte accounting for the direction whose traffic key changed");
        _test_case.assert(77 == unchanged_server_usage_bytes, function_name, "preserve the opposite direction's independent key usage counter");
        session.reset_recordno(from_server);
        uint64 reset_server_usage_bytes = server_usage.get(session_tls13_key_usage_bytes);
        _test_case.assert(0 == reset_server_usage_bytes, function_name, "reset byte accounting when the opposite directional key changes");
    }
}

static void test_tls13_key_usage_limits() {
    // Scenario under test: TLS 1.3 per-key AEAD usage limits.
    // Action: check AES-GCM, AES-CCM, ChaCha20, early-data, and directional reset boundaries.
    // Expected: enforce record and plaintext-byte ceilings while preserving the fatal-alert reserve.
    _test_case.begin("TLS 1.3 per-key AEAD usage limits");

    test_tls13_aes_gcm_key_usage_boundaries(__FUNCTION__);
    test_tls13_ccm_and_aes256_key_usage_boundaries(__FUNCTION__);
    test_tls13_chacha_early_data_and_directional_usage_limits(__FUNCTION__);
}

static void test_tls13_inner_plaintext_padding_and_content_type() {
    // Scenario under test: TLS 1.3 TLSInnerPlaintext padding and content type.
    // Action: accept Application Data with multiple zero padding octets.
    // Expected: remove all padding and the inner content type.
    _test_case.begin("TLS 1.3 TLSInnerPlaintext padding and content type");

    {
        tls_session reader;
        tls_records records;
        const binary_t plaintext{'p', 'i', 'n', 'g', 0x00, 0x00, (byte_t)tls_content_type_t::application_data, 0x00, 0x00, 0x00};
        return_t ret = test_read_tls13_inner_plaintext(plaintext, from_client, reader, records);
        _test_case.test(ret, __FUNCTION__, "accept Application Data with multiple zero padding octets");
        if (errorcode_t::success == ret && records.size()) {
            auto decoded = (tls_record_application_data*)records.getat(0);
            const binary_t expected{'p', 'i', 'n', 'g', 0x00, 0x00};
            _test_case.assert(expected == decoded->get_binary(), __FUNCTION__, "remove all padding and the inner content type");
        } else {
            _test_case.assert(false, __FUNCTION__, "decoded Application Data record is available");
        }
    }

    {
        tls_session reader;
        tls_records records;
        const binary_t plaintext{(byte_t)tls_content_type_t::application_data};
        return_t ret = test_read_tls13_inner_plaintext(plaintext, from_client, reader, records);
        _test_case.test(ret, __FUNCTION__, "accept zero-length Application Data content");
        if (errorcode_t::success == ret && records.size()) {
            auto decoded = (tls_record_application_data*)records.getat(0);
            _test_case.assert(decoded->get_binary().empty(), __FUNCTION__, "deliver empty Application Data content");
        } else {
            _test_case.assert(false, __FUNCTION__, "decoded empty Application Data record is available");
        }
    }

    {
        tls_session reader;
        tls_records records;
        binary_stream plaintext_builder;
        plaintext_builder.append_n(16384, 0x41).append(static_cast<byte_t>(tls_content_type_t::application_data));
        binary_t plaintext = plaintext_builder.get();
        return_t ret = test_read_tls13_inner_plaintext(plaintext, from_client, reader, records);
        _test_case.test(ret, __FUNCTION__, "accept maximum TLSInnerPlaintext application content at 2^14+1");
        if (errorcode_t::success == ret && records.size()) {
            auto decoded = (tls_record_application_data*)records.getat(0);
            _test_case.assert(16384 == decoded->get_binary().size(), __FUNCTION__, "deliver maximum application content");
        } else {
            _test_case.assert(false, __FUNCTION__, "decoded maximum Application Data record is available");
        }
    }

    {
        tls_session reader;
        tls_records records;
        binary_stream plaintext_builder;
        plaintext_builder.append(static_cast<byte_t>(tls_content_type_t::application_data)).append_n(16384, 0x00);
        binary_t plaintext = plaintext_builder.get();
        return_t ret = test_read_tls13_inner_plaintext(plaintext, from_client, reader, records);
        _test_case.test(ret, __FUNCTION__, "accept maximum TLSInnerPlaintext padding at 2^14+1");
        if (errorcode_t::success == ret && records.size()) {
            auto decoded = (tls_record_application_data*)records.getat(0);
            _test_case.assert(decoded->get_binary().empty(), __FUNCTION__, "strip maximum zero padding after empty content");
        } else {
            _test_case.assert(false, __FUNCTION__, "decoded maximum-padding Application Data record is available");
        }
    }

    {
        tls_session reader;
        tls_records records;
        const binary_t plaintext{(byte_t)tls_alertlevel_t::warning, (byte_t)tls_alertdesc_t::close_notify, (byte_t)tls_content_type_t::alert, 0x00, 0x00};
        return_t ret = test_read_tls13_inner_plaintext(plaintext, from_client, reader, records);
        _test_case.test(ret, __FUNCTION__, "accept one Alert message followed by zero padding");
        _test_case.assert(0 != (reader.get_session_status() & session_status_client_close_notified), __FUNCTION__, "dispatch only the two-byte Alert content");
    }

    {
        tls_session handshake_writer;
        handshake_writer.get_tls_protection().set_tls_version(tls1_3);
        handshake_writer.get_tls_protection().set_cipher_suite(0x1301);
        handshake_writer.update_session_status(session_status_client_hello);
        handshake_writer.update_session_status(session_status_server_hello);
        handshake_writer.update_session_status(session_status_encrypted_extensions);
        tls_handshake_certificate_request request(&handshake_writer);
        auto algorithms = new tls_extension_signature_algorithms(&request);
        algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
        request.get_extensions().add(algorithms);

        binary_t handshake_message;
        return_t ret = request.write(from_server, handshake_message);
        _test_case.test(ret, __FUNCTION__, "construct a valid CertificateRequest Handshake message");
        if (errorcode_t::success != ret) {
            return;
        }

        binary_stream plaintext_builder;
        plaintext_builder.append(handshake_message).append(static_cast<byte_t>(tls_content_type_t::handshake)).append(uint8(0x00)).append(uint8(0x00));
        binary_t plaintext = plaintext_builder.get();

        tls_session record_writer;
        test_configure_tls13_inner_plaintext_session(record_writer, false, false);
        tls_session reader;
        test_configure_tls13_inner_plaintext_session(reader, false, false);
        reader.update_session_status(session_status_client_hello);
        reader.update_session_status(session_status_encrypted_extensions);

        test_tls13_inner_plaintext_writer record(&record_writer);
        binary_t wire;
        ret = record.write_inner_plaintext(from_server, plaintext, wire);
        tls_records records;
        if (errorcode_t::success == ret) {
            ret = records.read(&reader, from_server, wire);
        }
        _test_case.test(ret, __FUNCTION__, "accept a Handshake message followed by zero padding");
        if (errorcode_t::success == ret && records.size()) {
            auto decoded = (tls_record_application_data*)records.getat(0);
            _test_case.assert(1 == decoded->get_handshakes().size(), __FUNCTION__, "remove padding before Handshake parser dispatch");
        } else {
            _test_case.assert(false, __FUNCTION__, "decoded Handshake record is available");
        }
    }

    const auto reject = [](const char* label, const binary_t& plaintext, tls_alertdesc_t expected_alert = tls_alertdesc_t::unexpected_message) {
        tls_session reader;
        tls_records records;
        return_t ret = test_read_tls13_inner_plaintext(plaintext, from_client, reader, records);
        _test_case.assert(errorcode_t::unexpected == ret, __FUNCTION__, "%s: reject malformed TLSInnerPlaintext", label);
        uint64 recordno_after_read = reader.get_session_info(from_client).get_recordno();
        _test_case.assert(1 == recordno_after_read, __FUNCTION__, "%s: authenticate the record before rejecting its empty or malformed TLSInnerPlaintext", label);

        size_t fatal_alert_count = 0;
        std::set<tls_alertdesc_t> fatal_alerts;
        fatal_alert_count = test_collect_fatal_alerts(reader, from_client, fatal_alerts);
        _test_case.assert(1 == fatal_alert_count && fatal_alerts == std::set<tls_alertdesc_t>{expected_alert}, __FUNCTION__, "%s: queue exactly one expected fatal alert",
                          label);
        _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "%s: reset session state", label);
    };

    reject("empty decrypted plaintext", binary_t());
    reject("all-zero decrypted plaintext", binary_t{0x00, 0x00, 0x00, 0x00});
    reject("unknown inner content type", binary_t{0x99}, tls_alertdesc_t::illegal_parameter);
    reject("protected ChangeCipherSpec content type", binary_t{0x14});
    reject("empty Alert content", binary_t{(byte_t)tls_content_type_t::alert});
    reject("truncated Alert content", binary_t{(byte_t)tls_alertlevel_t::warning, (byte_t)tls_content_type_t::alert});
    reject("coalesced Alert messages", binary_t{(byte_t)tls_alertlevel_t::warning, (byte_t)tls_alertdesc_t::close_notify, (byte_t)tls_alertlevel_t::warning,
                                                (byte_t)tls_alertdesc_t::close_notify, (byte_t)tls_content_type_t::alert});
    reject("empty Handshake content", binary_t{(byte_t)tls_content_type_t::handshake});
}

static void test_tls13_rejects_truncated_aead_record_before_tag_extraction() {
    // Scenario under test: TLS 1.3 rejects truncated AEAD records before extracting the tag.
    // Action: feed protected TLS 1.3 records shorter than the AEAD authentication tag.
    // Expected: return bad_data when the record is shorter than its AEAD tag.
    _test_case.begin("TLS 1.3 rejects truncated AEAD records before extracting the tag");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    protection.set_flow(tls_flow_t::one_rtt);
    protection.get_secrets().assign(tls_secret_t::handshake_client_key, binary_t(16, 0x41));
    protection.get_secrets().assign(tls_secret_t::handshake_client_iv, binary_t(12, 0x42));

    // The TLS header declares five body bytes; AES-GCM needs at least a
    // complete 16-byte authentication tag before decryption can be attempted.
    const binary_t truncated_record = {0x17, 0x03, 0x03, 0x00, 0x05, 0x70, 0x69, 0x6e, 0x67, 0x17};
    binary_t plaintext;
    return_t ret = protection.decrypt_aead(&session, from_client, truncated_record.data(), truncated_record.size(), 0, plaintext, protection_space_t::tls,
                                           decrypt_alert_policy_t::suppress);

    _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "return bad_data when the record is shorter than its AEAD tag");
    _test_case.assert(plaintext.empty(), __FUNCTION__, "do not produce plaintext from a truncated record");
    uint64 recordno_after_truncated_record = session.get_session_info(from_client).get_recordno();
    _test_case.assert(0 == recordno_after_truncated_record, __FUNCTION__, "do not consume a record number when tag extraction is impossible");
    size_t fatal_alert_count = test_count_fatal_alerts(session, from_client);
    _test_case.assert(0 == fatal_alert_count, __FUNCTION__, "do not report an authentication failure before attempting AEAD");

    // An all-zero tag is not an authenticated empty TLSInnerPlaintext. The
    // record-layer integration test covers a valid tag over an empty plaintext;
    // this low-level trial-decrypt case remains an authentication failure.
    // Keep one encrypted byte so this case exercises an ordinary failed
    // AEAD authentication, independently of the empty-plaintext edge case.
    binary_stream invalid_tag_record_builder;
    invalid_tag_record_builder.append(binary_t{0x17, 0x03, 0x03, 0x00, 0x11, 0x70}).append_n(16, 0x00);
    binary_t invalid_tag_record = invalid_tag_record_builder.get();
    ret = protection.decrypt_aead(&session, from_client, invalid_tag_record.data(), invalid_tag_record.size(), 0, plaintext, protection_space_t::tls,
                                  decrypt_alert_policy_t::suppress);
    _test_case.assert(errorcode_t::verification_failure == ret, __FUNCTION__, "propagate the AEAD authentication failure for an invalid TLS 1.3 tag");
    _test_case.assert(plaintext.empty(), __FUNCTION__, "do not expose plaintext when trial authentication fails");

    // The overload that receives AAD separately must validate the trailing tag
    // before extracting it from the record buffer.
    binary_t aad = {0x17, 0x03, 0x03, 0x00, 0x05};
    auto recordno_before_truncated_aad = session.get_session_info(from_client).get_recordno();
    ret = protection.decrypt(&session, from_client, truncated_record.data(), truncated_record.size(), 0, plaintext, aad);
    _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "reject a record too short for separately supplied AAD and tag");
    uint64 recordno_after_truncated_aad = session.get_session_info(from_client).get_recordno();
    _test_case.assert(recordno_before_truncated_aad == recordno_after_truncated_aad, __FUNCTION__,
                      "do not consume a record number when separately supplied AAD leaves no room for the tag");

    // The explicit-AAD/tag overload must reject an inverted range before
    // forming stream + pos or computing size - pos.
    binary_t tag(16, 0);
    ret = protection.decrypt(&session, from_client, truncated_record.data(), 0, 1, plaintext, aad, tag);
    _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "reject size smaller than pos in the explicit-tag overload");
}

static void test_tls12_rejects_truncated_aead_explicit_nonce() {
    // Scenario under test: TLS 1.2 rejects truncated AEAD explicit nonces before reading them.
    // Action: feed protected TLS 1.2 records shorter than the explicit nonce field.
    // Expected: reject ciphertext shorter than the TLS 1.2 explicit nonce.
    _test_case.begin("TLS 1.2 rejects truncated AEAD explicit nonces before reading them");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_2);
    protection.set_cipher_suite(0xc02f);  // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (supported)

    // TLS 1.2 AES-GCM carries an 8-byte explicit nonce before the encrypted
    // fragment. The AEAD tag is supplied separately by this overload.
    binary_t truncated_ciphertext(7, 0x5a);
    binary_t aad(13, 0);
    binary_t tag(16, 0);
    binary_t plaintext;
    return_t ret = protection.decrypt(&session, from_client, truncated_ciphertext.data(), truncated_ciphertext.size(), 0, plaintext, aad, tag);

    _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "reject ciphertext shorter than the TLS 1.2 explicit nonce");
    _test_case.assert(plaintext.empty(), __FUNCTION__, "do not produce plaintext from a truncated explicit nonce");
    uint64 recordno_after_truncated_nonce = session.get_session_info(from_client).get_recordno();
    _test_case.assert(0 == recordno_after_truncated_nonce, __FUNCTION__, "do not consume a record number when the explicit nonce is truncated");
}

static void test_tls12_explicit_nonce_tracks_record_sequence() {
    // Scenario under test: TLS 1.2 GCM explicit nonces are unique within one directional traffic key.
    // Action: serialize consecutive client application-data records.
    // Expected: each wire explicit nonce is the corresponding 64-bit record sequence number.
    _test_case.begin("TLS 1.2 GCM explicit nonce follows the directional record sequence");

    tls_session writer;
    writer.set_type(session_type_t::tls);
    test_configure_tls12_ccs_session(writer);
    auto& client_info = writer.get_session_info(from_client);
    client_info.set_active_cipher_suite(0xc02f);
    client_info.begin_protection();
    client_info.set_status(tls_handshake_type_t::finished);
    writer.update_session_status(session_status_server_finished);

    for (uint64 sequence = 0; sequence < 2; ++sequence) {
        tls_record_application_data record(&writer, "nonce-sequence");
        binary_t wire;
        return_t ret = record.write(from_client, wire);
        _test_case.test(ret, __FUNCTION__, "serialize a TLS 1.2 AES-GCM application-data record");
        if (errorcode_t::success != ret) {
            break;
        }

        _test_case.assert(wire.size() >= 13, __FUNCTION__, "wire record contains the five-byte header and eight-byte explicit nonce");
        if (wire.size() >= 13) {
            binary_t expected;
            binary_append(expected, sequence, hton64);
            binary_t observed(wire.begin() + 5, wire.begin() + 13);
            _test_case.assert(expected == observed, __FUNCTION__, "encode the current record sequence as the explicit nonce");
        }
        _test_case.assert(sequence + 1 == writer.get_recordno(from_client), __FUNCTION__, "advance only the matching directional record sequence");
    }
}

static void test_tls13_early_data_limit_excludes_padding() {
    // Scenario under test: the NewSessionTicket early-data limit counts
    // Application Data plaintext, excluding TLSInnerPlaintext type and padding.
    // Action: compare padded TLSInnerPlaintext records with their application-data byte counts.
    // Expected: padded records consume only their application content bytes.
    _test_case.begin("TLS 1.3 early-data limit excludes TLSInnerPlaintext padding");

    tls_session writer;
    tls_session reader;
    writer.set_type(session_type_t::tls);
    reader.set_type(session_type_t::tls);

    const binary_t key(16, 0x31);
    const binary_t iv(12, 0x42);
    auto& writer_protection = writer.get_tls_protection();
    writer_protection.set_tls_version(tls1_3);
    writer_protection.set_cipher_suite(0x1301);
    writer_protection.set_flow(tls_flow_t::zero_rtt);
    writer_protection.get_secrets().assign(tls_secret_t::c_e_traffic_key, key);
    writer_protection.get_secrets().assign(tls_secret_t::c_e_traffic_iv, iv);
    // A client 0-RTT record is sent before ServerHello and uses the
    // client early traffic secret. Keep the global and client-direction
    // handshake state at ClientHello so key selection matches c_e_traffic.
    writer.update_session_status(session_status_client_hello);
    writer.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    writer.get_session_info(from_client).begin_protection();

    auto& reader_protection = reader.get_tls_protection();
    reader_protection.set_tls_version(tls1_3);
    reader_protection.set_cipher_suite(0x1301);
    reader_protection.set_flow(tls_flow_t::zero_rtt);
    reader_protection.get_secrets().assign(tls_secret_t::c_e_traffic_key, key);
    reader_protection.get_secrets().assign(tls_secret_t::c_e_traffic_iv, iv);
    reader.update_session_status(session_status_client_hello);
    reader.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    reader.get_session_info(from_client).begin_protection();

    auto& early_state = reader.get_session_info(from_server).get_keyvalue();
    early_state.set(session_early_data_offered, 1);
    early_state.set(session_early_data_accepted, 1);
    early_state.set(session_early_data_limit, 4);
    reader.get_keyvalue().set(session_server_psk_selected_identity, 0);

    test_tls13_inner_plaintext_writer record(&writer);
    const binary_t padded_plaintext{'p', 'i', 'n', 'g', (byte_t)tls_content_type_t::application_data, 0x00, 0x00, 0x00};
    binary_t wire;
    return_t ret = record.write_inner_plaintext(from_client, padded_plaintext, wire);
    _test_case.test(ret, __FUNCTION__, "construct an authenticated 0-RTT record with three padding octets");

    tls_records records;
    if (errorcode_t::success == ret) {
        ret = records.read(&reader, from_client, wire);
    }
    _test_case.test(ret, __FUNCTION__, "accept four bytes of early data with TLSInnerPlaintext padding");
    _test_case.assert(4 == early_state.get(session_early_data_received), __FUNCTION__, "count only Application Data plaintext, excluding content type and padding");
    if (errorcode_t::success == ret && records.size()) {
        auto decoded = static_cast<tls_record_application_data*>(records.getat(0));
        const binary_t expected{'p', 'i', 'n', 'g'};
        _test_case.assert(expected == decoded->get_binary(), __FUNCTION__, "deliver only the four application bytes");
    } else {
        _test_case.assert(false, __FUNCTION__, "deliver the authenticated padded early-data record");
    }

    const binary_t over_limit_plaintext{'x', (byte_t)tls_content_type_t::application_data, 0x00, 0x00};
    wire.clear();
    ret = record.write_inner_plaintext(from_client, over_limit_plaintext, wire);
    _test_case.test(ret, __FUNCTION__, "construct a subsequent early-data record beyond the ticket allowance");
    if (errorcode_t::success == ret) {
        ret = records.read(&reader, from_client, wire);
    }
    _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "reject the first application byte beyond the cumulative ticket limit");
    _test_case.assert(4 == early_state.get(session_early_data_received), __FUNCTION__, "do not count application bytes from a rejected over-limit record");
    size_t fatal_alert_count = test_count_fatal_alert(reader, from_client, tls_alertdesc_t::unexpected_message);
    _test_case.assert(1 == fatal_alert_count, __FUNCTION__, "queue one fatal unexpected_message for the ticket-limit violation");
}

static void test_tls12_directional_active_cipher_suite_state() {
    // Scenario: a TLS 1.2 connection maintains separate active cipher-suite
    // state for client-to-server and server-to-client traffic.
    // Action: assign a suite to one direction, then assign a different suite
    // to the other direction.
    // Expected: updating either direction leaves the other direction unchanged.
    _test_case.begin("TLS 1.2 directional active cipher suite state");
    tls_session session;

    auto& client = session.get_session_info(from_client);
    auto& server = session.get_session_info(from_server);

    _test_case.assert(0 == client.get_active_cipher_suite(), __FUNCTION__, "client suite starts unset");
    _test_case.assert(0 == server.get_active_cipher_suite(), __FUNCTION__, "server suite starts unset");

    client.set_active_cipher_suite(0xc027);
    _test_case.assert(0xc027 == client.get_active_cipher_suite(), __FUNCTION__, "client suite is stored");
    _test_case.assert(0 == server.get_active_cipher_suite(), __FUNCTION__, "client suite does not change server direction");

    server.set_active_cipher_suite(0xc02f);
    _test_case.assert(0xc027 == client.get_active_cipher_suite(), __FUNCTION__, "server suite does not change client direction");
    _test_case.assert(0xc02f == server.get_active_cipher_suite(), __FUNCTION__, "server suite is stored independently");
}

void testcase_gpt_record_protection_basics() {
    test_tls12_ccs_sequence_reset();
    test_tls12_directional_active_cipher_suite_state();
    test_tls13_rejects_truncated_aead_record_before_tag_extraction();
    test_tls12_rejects_truncated_aead_explicit_nonce();
    test_tls12_explicit_nonce_tracks_record_sequence();
}

void testcase_gpt_record_protection_limits() {
    test_tls13_inner_plaintext_padding_and_content_type();
    test_tls13_key_usage_limits();
    test_tls13_early_data_limit_excludes_padding();
}
