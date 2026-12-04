/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_finished_validation.cpp
 * @author GPT
 * @desc   TLS 1.2/1.3 Finished verify_data rejection and protected-alert direction scenarios.
 */

#include "testcase_gpt_common.hpp"

static void configure_tls13_psk_finished(tls_session& session, bool psk_selected) {
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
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
    session.get_keyvalue().set(session_client_psk_identity_count, psk_selected ? 1 : 0);
    session.get_keyvalue().set(session_server_psk_selected_identity, psk_selected ? 0 : 0xffff);
    session.get_session_info(from_server).set_status(tls_handshake_type_t::encrypted_extensions);
    session.get_session_info(from_server).begin_protection();
    session.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    session.get_session_info(from_client).begin_protection();
}

static void configure_tls13_finished_application_epoch(tls_session& session) {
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
}

static void configure_tls12_finished_sequence(tls_session& session) {
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_2);
    protection.set_cipher_suite(0xc02f);  // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    protection.get_secrets().assign(tls_secret_t::master, binary_t(48, 0x55));
    protection.get_secrets().assign(tls_secret_t::client_key, binary_t(16, 0x11));
    protection.get_secrets().assign(tls_secret_t::client_iv, binary_t(4, 0x22));
    protection.get_secrets().assign(tls_secret_t::server_key, binary_t(16, 0x33));
    protection.get_secrets().assign(tls_secret_t::server_iv, binary_t(4, 0x44));
    session.get_keyvalue().set(session_tls_version, tls1_2);
    session.update_session_status(session_status_server_key_exchange);
    session.update_session_status(session_status_client_key_exchange);
    session.get_session_info(from_client).begin_protection();
    session.get_session_info(from_server).begin_protection();
    session.set_recordno(from_client, 0);
    session.set_recordno(from_server, 0);
}

static bool exchange_tls12_interleaved_application_records(tls_session& writer, tls_session& reader, const char* test_function) {
    for (uint64 index = 0; index < 3; ++index) {
        const auto expected_client_sequence = 3 + index;
        const std::string client_message = "client application record " + std::to_string(index);
        tls_record_application_data client_record(&writer, client_message);
        binary_t client_wire;
        return_t ret = client_record.write(from_client, client_wire);
        _test_case.test(ret, test_function, "write consecutive TLS 1.2 Client Application Data");
        if (errorcode_t::success != ret) return false;
        _test_case.assert(expected_client_sequence == writer.get_recordno(from_client), test_function,
                          "increment client write sequence for each Application Data record");
        tls_records client_records;
        ret = client_records.read(&reader, from_client, client_wire);
        _test_case.test(ret, test_function, "read consecutive TLS 1.2 Client Application Data");
        if (errorcode_t::success != ret || 1 != client_records.size()) {
            _test_case.assert(false, test_function, "decode consecutive TLS 1.2 Client Application Data");
            return false;
        }
        auto decoded_client = (tls_record_application_data*)client_records.getat(0);
        binary_t expected_client(client_message.begin(), client_message.end());
        _test_case.assert(expected_client == decoded_client->get_binary(), test_function, "authenticate each consecutive client record with its sequence");
        _test_case.assert(expected_client_sequence == reader.get_recordno(from_client), test_function, "increment client read sequence for each Application Data record");
        const auto expected_server_sequence = 3 + index;
        const std::string server_message = "server application record " + std::to_string(index);
        tls_record_application_data server_record(&writer, server_message);
        binary_t server_wire;
        ret = server_record.write(from_server, server_wire);
        _test_case.test(ret, test_function, "write consecutive TLS 1.2 Server Application Data");
        if (errorcode_t::success != ret) return false;
        _test_case.assert(expected_server_sequence == writer.get_recordno(from_server), test_function,
                          "increment server write sequence for each Application Data record");
        tls_records server_records;
        ret = server_records.read(&reader, from_server, server_wire);
        _test_case.test(ret, test_function, "read consecutive TLS 1.2 Server Application Data");
        if (errorcode_t::success != ret || 1 != server_records.size()) {
            _test_case.assert(false, test_function, "decode consecutive TLS 1.2 Server Application Data");
            return false;
        }
        auto decoded_server_record = (tls_record_application_data*)server_records.getat(0);
        binary_t expected_server(server_message.begin(), server_message.end());
        _test_case.assert(expected_server == decoded_server_record->get_binary(), test_function, "authenticate each consecutive server record with its sequence");
        _test_case.assert(expected_server_sequence == reader.get_recordno(from_server), test_function, "increment server read sequence for each Application Data record");
        _test_case.assert(expected_client_sequence == writer.get_recordno(from_client), test_function, "server records do not alter client write sequence");
        _test_case.assert(expected_server_sequence == writer.get_recordno(from_server), test_function, "client records do not alter server write sequence");
        _test_case.assert(expected_client_sequence == reader.get_recordno(from_client), test_function, "server records do not alter client read sequence");
        _test_case.assert(expected_server_sequence == reader.get_recordno(from_server), test_function, "client records do not alter server read sequence");
    }
    return true;
}

void test_tls13_finished_rejects_invalid_verify_data_with_decrypt_error() {
    // Scenario under test: a peer's TLS 1.3 Finished verify_data fails authentication.
    // Action: serialize a valid Server Finished, corrupt only verify_data, and process it at the peer.
    // Expected: return verification_failure, do not commit Finished state, and queue exactly one fatal decrypt_error.
    _test_case.begin("TLS 1.3 invalid Finished verify_data produces fatal decrypt_error");

    tls_session writer;
    tls_session reader;
    configure_tls13_psk_finished(writer, true);
    configure_tls13_psk_finished(reader, true);

    tls_handshake_finished outgoing_finished(&writer);
    binary_t finished_wire;
    return_t ret = outgoing_finished.write(from_server, finished_wire);
    _test_case.test(ret, __FUNCTION__, "write a valid TLS 1.3 Server Finished for the negative-path fixture");
    if (errorcode_t::success != ret || finished_wire.empty()) {
        return;
    }

    // Preserve the handshake framing and mutate only the peer-authenticated value.
    finished_wire.back() ^= 0x01;

    tls_handshake_finished incoming_finished(&reader);
    size_t pos = 0;
    ret = incoming_finished.read(from_server, finished_wire.data(), finished_wire.size(), pos);
    _test_case.assert(errorcode_t::verification_failure == ret, __FUNCTION__, "return verification_failure for incorrect peer verify_data");
    _test_case.assert(0 == (reader.get_session_status() & session_status_server_finished), __FUNCTION__,
                      "do not commit Server Finished status after verify_data mismatch");
    _test_case.assert(0 == reader.get_keyvalue().get(session_handshake_finished), __FUNCTION__, "do not commit the handshake-finished state after verify_data mismatch");

    _test_case.assert(1 == test_count_fatal_alert(reader, from_server, tls_alertdesc_t::decrypt_error), __FUNCTION__,
                      "queue exactly one fatal decrypt_error for incorrect TLS 1.3 Finished verify_data");
    _test_case.assert(0 == test_count_fatal_alert(reader, from_server, tls_alertdesc_t::handshake_failure), __FUNCTION__,
                      "do not use the TLS 1.2 handshake_failure alert for TLS 1.3 Finished verification");
}

void test_tls13_alert_flush_uses_opposite_protected_direction() {
    // Scenario under test: flush a locally generated TLS 1.3 fatal alert after a peer Finished failure.
    // Action: drain an alert queued for each inbound direction and serialize it in the opposite direction.
    // Expected: emit a protected TLS 1.3 alert and leave the alert queue drained.
    _test_case.begin("TLS 1.3 fatal alert flush uses the opposite protected direction");

    auto verify_direction = [](tls_direction_t inbound_dir, tls_direction_t outbound_dir) -> void {
        tls_session writer;
        tls_session reader;
        configure_tls13_finished_application_epoch(writer);
        configure_tls13_finished_application_epoch(reader);

        writer.push_alert(inbound_dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decrypt_error);
        binary_t wire;
        return_t ret = tls_flush_alerts(&writer, inbound_dir, outbound_dir, [&](binary_t& data) -> return_t {
            wire = data;
            return errorcode_t::success;
        });
        _test_case.test(ret, __FUNCTION__, "serialize and send the queued TLS 1.3 fatal alert");
        _test_case.assert(false == wire.empty(), __FUNCTION__, "emit a protected TLS 1.3 alert record");
        if (false == wire.empty()) {
            _test_case.assert(static_cast<uint8>(tls_content_type_t::application_data) == wire[0], __FUNCTION__,
                              "use the TLS 1.3 protected application_data outer content type");
        }
        _test_case.assert(false == writer.has_alert(inbound_dir, tls_alertlevel_t::fatal), __FUNCTION__, "drain the local alert queue before transport retirement");
        if (wire.empty()) {
            return;
        }

        tls_records decoded;
        ret = decoded.read(&reader, outbound_dir, wire);
        _test_case.test(ret, __FUNCTION__, "authenticate the protected TLS 1.3 fatal alert at the peer");
        _test_case.assert(reader.is_terminal(), __FUNCTION__, "make the receiving peer terminal after the fatal alert");

        size_t decrypt_error_count = 0;
        reader.get_alert(
            outbound_dir,
            [&](tls_alertlevel_t level, tls_alertdesc_t desc) -> void {
                if ((tls_alertlevel_t::fatal == level) && (tls_alertdesc_t::decrypt_error == desc)) {
                    ++decrypt_error_count;
                }
            },
            session_alert_peek);
        _test_case.assert(1 == decrypt_error_count, __FUNCTION__, "deliver exactly one fatal decrypt_error in the opposite direction");
    };

    verify_direction(from_server, from_client);
    verify_direction(from_client, from_server);

    tls_session failed_writer;
    configure_tls13_finished_application_epoch(failed_writer);
    failed_writer.push_alert(from_server, tls_alertlevel_t::fatal, tls_alertdesc_t::decrypt_error);
    return_t send_ret = tls_flush_alerts(&failed_writer, from_server, from_client, [](binary_t&) -> return_t { return errorcode_t::send_failure; });
    _test_case.assert(errorcode_t::send_failure == send_ret, __FUNCTION__, "surface a transport failure while sending the fatal alert");
    _test_case.assert(false == failed_writer.has_alert(from_server, tls_alertlevel_t::fatal), __FUNCTION__,
                      "do not retain a drained alert after an unsuccessful terminal send attempt");
}

void test_tls12_finished_record_sequence_integration() {
    // Scenario under test: TLS 1.2 Finished record sequence integration.
    // Action: write protected TLS 1.2 Client Finished.
    // Expected: consume one TLS 1.2 record sequence number for outbound Finished.
    _test_case.begin("TLS 1.2 Finished record sequence integration");

    tls_session writer;
    tls_session reader;
    configure_tls12_finished_sequence(writer);
    configure_tls12_finished_sequence(reader);

    tls_record_handshake outgoing_finished(&writer);
    outgoing_finished << new tls_handshake_finished(&writer);
    binary_t finished_wire;
    return_t ret = outgoing_finished.write(from_client, finished_wire);
    _test_case.test(ret, __FUNCTION__, "write protected TLS 1.2 Client Finished");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == writer.get_recordno(from_client), __FUNCTION__, "consume one TLS 1.2 record sequence number for outbound Finished");

    tls_records decoded_finished;
    ret = decoded_finished.read(&reader, from_client, finished_wire);
    _test_case.test(ret, __FUNCTION__, "read and verify protected TLS 1.2 Client Finished");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == reader.get_recordno(from_client), __FUNCTION__, "preserve the consumed TLS 1.2 sequence number after inbound Finished");
    _test_case.assert(0 != (reader.get_session_status() & session_status_client_finished), __FUNCTION__, "record Client Finished state after successful verification");

    // RFC 5077: the server sends NewSessionTicket after Client Finished but
    // before Server Finished. The client must stage it until Server Finished
    // has been successfully authenticated.
    const binary_t ticket_identity{0x10, 0x20, 0x30, 0x40};
    writer.get_tls_protection().get_secrets().assign(tls_secret_t::new_session_ticket, ticket_identity);
    writer.get_session_info(from_server).get_keyvalue().set(session_ticket_lifetime, 3600);
    tls_handshake_new_session_ticket outgoing_ticket(&writer);
    binary_t ticket_wire;
    ret = outgoing_ticket.write(from_server, ticket_wire);
    _test_case.test(ret, __FUNCTION__, "write TLS 1.2 NewSessionTicket after Client Finished");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_handshake_new_session_ticket incoming_ticket(&reader);
    size_t ticket_pos = 0;
    ret = incoming_ticket.read(from_server, ticket_wire.data(), ticket_wire.size(), ticket_pos);
    _test_case.test(ret, __FUNCTION__, "read TLS 1.2 NewSessionTicket before Server Finished");
    if (errorcode_t::success != ret) {
        return;
    }
    auto& reader_secrets = reader.get_tls_protection().get_secrets();
    auto& reader_ticket_state = reader.get_session_info(from_server).get_keyvalue();
    _test_case.assert(reader_secrets.get(tls_secret_t::new_session_ticket).empty(), __FUNCTION__,
                      "do not publish a TLS 1.2 ticket before Server Finished authentication");
    _test_case.assert(ticket_identity == reader_secrets.get(tls_secret_t::new_session_ticket_pending), __FUNCTION__, "retain the received TLS 1.2 ticket as pending");
    _test_case.assert(1 == reader_ticket_state.get(session_ticket_pending), __FUNCTION__, "mark the received ticket pending");

    tls_record_handshake outgoing_server_finished(&writer);
    outgoing_server_finished << new tls_handshake_finished(&writer);
    binary_t server_finished_wire;
    ret = outgoing_server_finished.write(from_server, server_finished_wire);
    _test_case.test(ret, __FUNCTION__, "write protected TLS 1.2 Server Finished");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == writer.get_recordno(from_server), __FUNCTION__, "consume one TLS 1.2 record sequence number for outbound Server Finished");

    tls_records decoded_server_finished;
    ret = decoded_server_finished.read(&reader, from_server, server_finished_wire);
    _test_case.test(ret, __FUNCTION__, "read and verify protected TLS 1.2 Server Finished");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == reader.get_recordno(from_server), __FUNCTION__, "consume one TLS 1.2 record sequence number for inbound Server Finished");
    _test_case.assert(0 != (reader.get_session_status() & session_status_server_finished), __FUNCTION__, "record Server Finished state after successful verification");
    _test_case.assert(ticket_identity == reader_secrets.get(tls_secret_t::new_session_ticket), __FUNCTION__,
                      "publish the TLS 1.2 ticket only after authenticating Server Finished");
    _test_case.assert(reader_secrets.get(tls_secret_t::new_session_ticket_pending).empty(), __FUNCTION__, "clear pending ticket bytes after activation");
    _test_case.assert(3600 == reader_ticket_state.get(session_ticket_lifetime), __FUNCTION__, "publish ticket lifetime metadata after Server Finished");
    _test_case.assert(0 == reader_ticket_state.get(session_ticket_pending), __FUNCTION__, "clear pending ticket state after activation");

    const auto cached_tls12_tickets = reader.get_tls1_2_resumption_tickets();
    _test_case.assert(1 == cached_tls12_tickets.size(), __FUNCTION__, "cache the received TLS 1.2 ticket after Server Finished authentication");
    if (1 == cached_tls12_tickets.size()) {
        _test_case.assert(ticket_identity == cached_tls12_tickets[0].identity, __FUNCTION__, "retain the received opaque ticket identity");
        _test_case.assert(binary_t(48, 0x55) == cached_tls12_tickets[0].master_secret, __FUNCTION__, "associate the authenticated ticket with the current Master Secret");
        _test_case.assert(3600 == cached_tls12_tickets[0].lifetime, __FUNCTION__, "retain the ticket lifetime in the client cache");
        _test_case.assert(tls1_2 == static_cast<tls_version_t>(cached_tls12_tickets[0].version), __FUNCTION__, "retain the negotiated TLS version");
        _test_case.assert(0xc02f == cached_tls12_tickets[0].cipher_suite, __FUNCTION__, "retain the negotiated cipher suite");
    }

    const std::string message = "application data after Finished";
    tls_record_application_data outgoing_application(&writer, message);
    binary_t application_wire;
    ret = outgoing_application.write(from_client, application_wire);
    _test_case.test(ret, __FUNCTION__, "write TLS 1.2 Application Data after Finished");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(2 == writer.get_recordno(from_client), __FUNCTION__, "continue outbound TLS 1.2 sequence after Finished");

    tls_records decoded_application;
    ret = decoded_application.read(&reader, from_client, application_wire);
    _test_case.test(ret, __FUNCTION__, "read TLS 1.2 Application Data after Finished");
    if (errorcode_t::success != ret || 1 != decoded_application.size()) {
        _test_case.assert(false, __FUNCTION__, "decode TLS 1.2 Application Data after Finished");
        return;
    }
    auto decoded = (tls_record_application_data*)decoded_application.getat(0);
    binary_t expected(message.begin(), message.end());
    _test_case.assert(expected == decoded->get_binary(), __FUNCTION__, "authenticate Application Data using the continued TLS 1.2 sequence");
    _test_case.assert(2 == reader.get_recordno(from_client), __FUNCTION__, "continue inbound TLS 1.2 sequence after Finished");

    // The server direction has its own record sequence and must continue independently.
    const std::string response = "server application data after Finished";
    tls_record_application_data outgoing_response(&writer, response);
    binary_t response_wire;
    ret = outgoing_response.write(from_server, response_wire);
    _test_case.test(ret, __FUNCTION__, "write TLS 1.2 Server Application Data after Finished");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(2 == writer.get_recordno(from_server), __FUNCTION__, "continue outbound server sequence independently of client sequence");
    _test_case.assert(2 == writer.get_recordno(from_client), __FUNCTION__, "preserve outbound client sequence while writing server data");

    tls_records decoded_response;
    ret = decoded_response.read(&reader, from_server, response_wire);
    _test_case.test(ret, __FUNCTION__, "read TLS 1.2 Server Application Data after Finished");
    if (errorcode_t::success != ret || 1 != decoded_response.size()) {
        _test_case.assert(false, __FUNCTION__, "decode TLS 1.2 Server Application Data after Finished");
        return;
    }
    auto decoded_server = (tls_record_application_data*)decoded_response.getat(0);
    binary_t expected_response(response.begin(), response.end());
    _test_case.assert(expected_response == decoded_server->get_binary(), __FUNCTION__, "authenticate server Application Data using its continued sequence");
    _test_case.assert(2 == reader.get_recordno(from_server), __FUNCTION__, "continue inbound server sequence independently of client sequence");
    _test_case.assert(2 == reader.get_recordno(from_client), __FUNCTION__, "preserve inbound client sequence while reading server data");

    // Exercise multiple records in both directions, interleaving the independent sequences.
    if (false == exchange_tls12_interleaved_application_records(writer, reader, __FUNCTION__)) {
        return;
    }
}

void test_tls12_finished_rejects_invalid_verify_data_without_ticket_activation() {
    // Action: send an invalid Server Finished while a newly issued session ticket is pending confirmation.
    // Scenario under test: TLS 1.2 Server Finished verification failure with a pending session ticket.
    // Expected: reject Finished and keep the ticket unpublished.
    _test_case.begin("TLS 1.2 invalid Server Finished does not activate a pending session ticket");

    auto configure = [](tls_session& session) -> void {
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_2);
        protection.set_cipher_suite(0xc02f);  // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        protection.get_secrets().assign(tls_secret_t::master, binary_t(48, 0x55));
        protection.reset_transcript_hash(&session);
        session.update_session_status(session_status_server_key_exchange);
        session.update_session_status(session_status_client_key_exchange);
        session.update_session_status(session_status_client_finished);
        session.get_session_info(from_server).begin_protection();
    };

    tls_session writer;
    tls_session reader;
    configure(writer);
    configure(reader);

    const binary_t pending_ticket{0x10, 0x20, 0x30, 0x40};
    auto& reader_secrets = reader.get_tls_protection().get_secrets();
    auto& ticket_state = reader.get_session_info(from_server).get_keyvalue();
    reader_secrets.assign(tls_secret_t::new_session_ticket_pending, pending_ticket);
    ticket_state.set(session_ticket_pending_lifetime, 3600);
    ticket_state.set(session_ticket_pending_timestamp, uint64(123456789));
    ticket_state.set(session_ticket_pending, 1);

    tls_handshake_finished outgoing_finished(&writer);
    binary_t finished_wire;
    return_t ret = outgoing_finished.write(from_server, finished_wire);
    _test_case.test(ret, __FUNCTION__, "write a valid TLS 1.2 Server Finished for the negative-path fixture");
    if (errorcode_t::success != ret || finished_wire.empty()) {
        return;
    }

    // Corrupt verify_data, not the enclosing record ciphertext, so the test
    // reaches Finished MAC verification rather than record-layer authentication.
    finished_wire.back() ^= 0x01;

    tls_handshake_finished incoming_finished(&reader);
    size_t pos = 0;
    ret = incoming_finished.read(from_server, finished_wire.data(), finished_wire.size(), pos);
    _test_case.assert(errorcode_t::verification_failure == ret, __FUNCTION__, "reject Server Finished with mismatched verify_data");
    _test_case.assert(reader_secrets.get(tls_secret_t::new_session_ticket).empty(), __FUNCTION__, "do not publish the pending ticket after Finished verification fails");
    _test_case.assert(reader_secrets.get(tls_secret_t::new_session_ticket_pending).empty(), __FUNCTION__,
                      "discard pending ticket bytes when Finished verification fails");
    _test_case.assert(0 == ticket_state.get(session_ticket_pending), __FUNCTION__, "clear pending ticket state after Finished verification failure");
    _test_case.assert(0 == ticket_state.get(session_ticket_pending_lifetime), __FUNCTION__, "clear pending ticket lifetime after Finished verification failure");
    _test_case.assert(0 == ticket_state.get(session_ticket_pending_timestamp), __FUNCTION__, "clear pending ticket timestamp after Finished verification failure");
    _test_case.assert(0 == (reader.get_session_status() & session_status_server_finished), __FUNCTION__,
                      "do not mark Server Finished successful after verify_data mismatch");

    size_t fatal_handshake_failure_count = test_count_fatal_alert(reader, from_server, tls_alertdesc_t::handshake_failure);
    _test_case.assert(1 == fatal_handshake_failure_count, __FUNCTION__, "queue exactly one fatal handshake_failure alert");

    // A subsequent TLS 1.2 ClientHello starts a fresh handshake and must
    // discard ticket material left pending by the failed Server Finished.
    tls_handshake_client_hello next_client_hello(&reader);
    ret = next_client_hello.add_ciphersuite(0xc02f);  // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    _test_case.test(ret, __FUNCTION__, "configure a fresh TLS 1.2 ClientHello after failed Server Finished");
    if (errorcode_t::success != ret) {
        return;
    }
    next_client_hello.get_extensions().add(tls_extension_type_t::encrypt_then_mac, from_client, &next_client_hello);
    binary_t next_client_hello_wire;
    ret = next_client_hello.write(from_client, next_client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "write a fresh TLS 1.2 ClientHello after failed Server Finished");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(false == next_client_hello_wire.empty(), __FUNCTION__, "serialize the fresh ClientHello");
    _test_case.assert(reader_secrets.get(tls_secret_t::new_session_ticket).empty(), __FUNCTION__, "keep the active ticket empty after starting a fresh handshake");
    _test_case.assert(reader_secrets.get(tls_secret_t::new_session_ticket_pending).empty(), __FUNCTION__,
                      "discard pending ticket bytes when the fresh ClientHello starts");
    _test_case.assert(0 == ticket_state.get(session_ticket_pending), __FUNCTION__, "clear pending ticket state on the fresh ClientHello");
    _test_case.assert(0 == ticket_state.get(session_ticket_pending_lifetime), __FUNCTION__, "clear pending ticket lifetime on the fresh ClientHello");
    _test_case.assert(0 == ticket_state.get(session_ticket_pending_timestamp), __FUNCTION__, "clear pending ticket timestamp on the fresh ClientHello");
}

void test_tls12_abbreviated_finished_rejects_invalid_client_verify_data_without_ticket_activation() {
    // Action: send an invalid abbreviated Client Finished after the server staged a ticket renewal.
    // Scenario under test: TLS 1.2 abbreviated Client Finished verification failure.
    // Expected: discard the server's pending renewal without removing an older confirmed ticket.
    _test_case.begin("TLS 1.2 invalid abbreviated Client Finished does not activate a pending ticket");

    auto configure = [](tls_session& session) -> void {
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_2);
        protection.set_cipher_suite(0xc02f);
        protection.get_secrets().assign(tls_secret_t::master, binary_t(48, 0x55));
        protection.reset_transcript_hash(&session);
        session.get_keyvalue().set(session_tls1_2_ticket_resumed, 1);
        session.update_session_status(session_status_server_hello);
        session.update_session_status(session_status_server_key_exchange);
        session.update_session_status(session_status_client_key_exchange);
        session.update_session_status(session_status_server_finished);
        session.get_session_info(from_client).begin_protection();
    };

    tls_session writer;
    tls_session reader;
    configure(writer);
    configure(reader);

    tls1_2_resumption_ticket active_ticket;
    active_ticket.identity = binary_t{0x01, 0x02};
    active_ticket.master_secret = binary_t(48, 0x55);
    active_ticket.version = static_cast<uint16>(tls1_2);
    active_ticket.cipher_suite = 0xc02f;
    reader.stage_tls1_2_resumption_ticket(active_ticket);
    bool active_ticket_confirmed = reader.confirm_tls1_2_resumption_ticket(active_ticket.identity);
    _test_case.assert(active_ticket_confirmed, __FUNCTION__, "retain an older confirmed ticket before the failed abbreviated handshake");

    tls1_2_resumption_ticket pending_ticket = active_ticket;
    pending_ticket.identity = binary_t{0x03, 0x04};
    reader.stage_tls1_2_resumption_ticket(pending_ticket);
    _test_case.assert(1 == reader.get_pending_tls1_2_resumption_tickets().size(), __FUNCTION__, "stage the replacement ticket until Client Finished authentication");

    tls_handshake_finished outgoing_finished(&writer);
    binary_t finished_wire;
    return_t ret = outgoing_finished.write(from_client, finished_wire);
    _test_case.test(ret, __FUNCTION__, "write Client Finished for the abbreviated negative-path fixture");
    if (errorcode_t::success != ret || finished_wire.empty()) {
        return;
    }

    // Corrupt verify_data so the reader reaches Finished MAC verification.
    finished_wire.back() ^= 0x01;

    tls_handshake_finished incoming_finished(&reader);
    size_t pos = 0;
    ret = incoming_finished.read(from_client, finished_wire.data(), finished_wire.size(), pos);
    _test_case.assert(errorcode_t::verification_failure == ret, __FUNCTION__, "reject abbreviated Client Finished with mismatched verify_data");
    _test_case.assert(reader.get_pending_tls1_2_resumption_tickets().empty(), __FUNCTION__,
                      "discard the unconfirmed server renewal after Client Finished verification failure");

    tls1_2_resumption_ticket cached_ticket;
    bool active_ticket_found = reader.find_tls1_2_resumption_ticket(active_ticket.identity, cached_ticket);
    _test_case.assert(active_ticket_found, __FUNCTION__, "preserve the older confirmed server ticket after the failed renewal");
    tls1_2_resumption_ticket unconfirmed_ticket;
    bool pending_ticket_found = reader.find_tls1_2_resumption_ticket(pending_ticket.identity, unconfirmed_ticket);
    _test_case.assert(false == pending_ticket_found, __FUNCTION__, "keep the failed renewal unavailable for future resumption");
    _test_case.assert(0 == (reader.get_session_status() & session_status_client_finished), __FUNCTION__,
                      "do not mark Client Finished successful after verify_data mismatch");

    size_t fatal_handshake_failure_count = test_count_fatal_alert(reader, from_client, tls_alertdesc_t::handshake_failure);
    _test_case.assert(1 == fatal_handshake_failure_count, __FUNCTION__, "queue exactly one fatal handshake_failure for invalid Client Finished");
}

;

;
