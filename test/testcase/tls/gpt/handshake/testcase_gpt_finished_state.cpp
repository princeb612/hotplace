/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_finished_state.cpp
 * @author GPT
 * @desc   TLS Finished prerequisites, record sequence, and handshake-to-application epoch scenarios.
 */

#include "testcase_gpt_common.hpp"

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

void test_finished_calculation_propagates_invalid_algorithm() {
    // Scenario under test: Finished verify_data calculation with an unsupported hash algorithm.
    // Action: configure a Finished calculation with an invalid digest identifier.
    // Expected: propagate the digest failure instead of emitting verify_data.
    _test_case.begin("Finished calculation propagates an invalid hash algorithm");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);

    tls_secret_t typeof_secret{};
    binary_t verify_data;
    return_t ret = protection.calc_finished(from_server, hash_algorithm_t{}, 32, typeof_secret, verify_data);
    _test_case.assert(errorcode_t::unknown == ret, __FUNCTION__, "return the Finished calculation error to the caller");
    _test_case.assert(verify_data.empty(), __FUNCTION__, "do not produce verify_data after a calculation error");
}

void test_tls13_finished_postprocess_unsupported_local_cipher_suite_is_terminal() {
    // Scenario under test: TLS 1.3 Finished cannot initialize transcript hashing from the unsupported local cipher suite.
    // Action: run Finished post-processing with no usable local cipher-suite hash.
    // Expected: terminate the session with internal_error before committing Finished state.
    _test_case.begin("TLS 1.3 Finished rejects an unsupported local cipher suite");

    class finished_postprocess_probe : public tls_handshake_finished {
       public:
        explicit finished_postprocess_probe(tls_session* session) : tls_handshake_finished(session) {}
        return_t run_postprocess(tls_direction_t dir, const byte_t* stream, size_t size) { return do_postprocess(dir, tls_io_operation_t::read, stream, size); }
    };

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    protection.set_flow(tls_flow_t::one_rtt);
    protection.reset_transcript_hash(&session);
    // Cipher suite zero resolves to the TLS_NULL registry entry, which has no
    // block-cipher parameters and makes the local key-schedule calculation fail.
    protection.set_cipher_suite(0);

    session.update_session_status(session_status_server_hello);
    session.update_session_status(session_status_encrypted_extensions);
    session.get_session_info(from_server).set_status(tls_handshake_type_t::encrypted_extensions);
    session.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    session.get_keyvalue().set(session_client_psk_identity_count, 1);
    session.get_keyvalue().set(session_server_psk_selected_identity, 0);

    finished_postprocess_probe finished(&session);
    const byte_t marker = 0;
    return_t ret = finished.run_postprocess(from_server, &marker, sizeof(marker));
    _test_case.assert(errorcode_t::internal_error == ret, __FUNCTION__, "map an unsupported local cipher suite to internal_error");

    _test_case.assert(0 == session.get_session_status(), __FUNCTION__, "reset handshake status after local Finished processing failure");
    _test_case.assert(tls_handshake_type_t::client_hello == session.get_session_info(from_server).get_status(), __FUNCTION__,
                      "reset the server handshake cursor after local Finished processing failure");
    _test_case.assert(0 == session.get_keyvalue().get(session_handshake_finished), __FUNCTION__, "do not commit Finished after key-schedule failure");

    size_t fatal_internal_error_count = test_count_fatal_alert(session, from_server, tls_alertdesc_t::internal_error);
    _test_case.assert(1 == fatal_internal_error_count, __FUNCTION__, "queue exactly one fatal internal_error for local Finished processing failure");
}

void test_tls13_finished_requires_cipher_suite() {
    // Action: attempt to serialize TLS 1.3 Finished before negotiating a cipher suite.
    // Scenario under test: TLS 1.3 Finished without a negotiated cipher suite.
    // Expected: fail before emitting a malformed empty Finished message.
    _test_case.begin("TLS 1.3 Finished requires a negotiated cipher suite");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_flow(tls_flow_t::one_rtt);
    session.update_session_status(session_status_server_hello);
    session.update_session_status(session_status_encrypted_extensions);
    // Satisfy the non-PSK Finished flow prerequisite so the test reaches
    // do_write_body() and specifically exercises the missing-cipher-suite path.
    session.update_session_status(session_status_server_cert_verified);

    tls_handshake_finished finished(&session);
    binary_t wire;
    return_t ret = finished.write(from_server, wire);
    _test_case.assert(errorcode_t::internal_error == ret, __FUNCTION__, "report internal_error when local Finished state has no negotiated cipher suite");
    _test_case.assert(wire.empty(), __FUNCTION__, "emit no partial or empty Finished handshake message");
    _test_case.assert(0 == session.get_keyvalue().get(session_handshake_finished), __FUNCTION__, "do not commit Finished status after the write failure");
    _test_case.assert(1 == test_count_fatal_alert(session, from_server, tls_alertdesc_t::internal_error), __FUNCTION__,
                      "queue exactly one fatal internal_error for the missing local cipher suite");
}

void test_finished_record_sequence_transition() {
    // Scenario under test: TLS 1.2 and TLS 1.3 Finished processing have different directional record-sequence transitions.
    // Action: run scheduled client and server Finished processing and inspect both direction counters.
    // Expected: preserve TLS 1.2 sequence numbers and reset each TLS 1.3 direction when its application traffic key becomes active.
    _test_case.begin("TLS Finished record sequence transition");

    {
        tls_session session;
        session.set_type(session_type_t::tls);
        session.get_tls_protection().set_tls_version(tls1_2);

        session.set_recordno(from_client, 1);
        tls_handshake_finished client_finished(&session);
        client_finished.run_scheduled(from_client);
        _test_case.assert(1 == session.get_recordno(from_client), __FUNCTION__, "preserve TLS 1.2 client record sequence after Finished");

        session.set_recordno(from_server, 1);
        tls_handshake_finished server_finished(&session);
        server_finished.run_scheduled(from_server);
        _test_case.assert(1 == session.get_recordno(from_server), __FUNCTION__, "preserve TLS 1.2 server record sequence after Finished");
    }

    {
        tls_session session;
        session.set_type(session_type_t::tls);
        session.get_tls_protection().set_tls_version(tls1_3);

        session.set_recordno(from_client, 9);
        tls_handshake_finished client_finished(&session);
        client_finished.run_scheduled(from_client);
        _test_case.assert(0 == session.get_recordno(from_client), __FUNCTION__, "reset TLS 1.3 client record sequence at application traffic key transition");

        session.set_recordno(from_server, 11);
        tls_handshake_finished server_finished(&session);
        server_finished.run_scheduled(from_server);
        _test_case.assert(0 == session.get_recordno(from_server), __FUNCTION__, "reset TLS 1.3 server record sequence at application traffic key transition");
    }
}

void test_tls13_finished_record_boundary() {
    // Scenario under test: TLS 1.3 Finished must be the final handshake message in its record.
    // Action: serialize Finished followed by NewSessionTicket in one Application Data record.
    // Expected: reject the coalesced message and emit no partial record.
    _test_case.begin("TLS 1.3 Finished record boundary");

    tls_session writer;
    writer.set_type(session_type_t::tls);
    writer.get_tls_protection().set_tls_version(tls1_3);
    writer.update_session_status(session_status_server_hello);

    tls_record_application_data outgoing(&writer);
    outgoing << new tls_handshake_finished(&writer);
    outgoing << new tls_handshake_new_session_ticket(&writer);

    binary_t wire;
    return_t ret = outgoing.write(from_server, wire);
    _test_case.assert(errorcode_t::unexpected == ret, __FUNCTION__, "reject NewSessionTicket coalesced after TLS 1.3 Finished");
    _test_case.assert(wire.empty(), __FUNCTION__, "emit no record when Finished is not the final handshake message");
}

void test_tls13_finished_application_epoch_integration() {
    // Scenario under test: TLS 1.3 Finished transitions each direction from handshake traffic keys to application traffic keys.
    // Action: inspect AEAD key/IV selection before and after Server Finished and Client Finished processing.
    // Expected: use the correct directional handshake or application key/IV at each epoch boundary without changing the opposite direction early.
    _test_case.begin("TLS 1.3 Finished application traffic epoch integration");

    tls_session writer;
    tls_session reader;
    configure_tls13_finished_application_epoch(writer);
    configure_tls13_finished_application_epoch(reader);

    auto assert_server_key = [](tls_session& session, tls_secret_t expected_key, tls_secret_t expected_iv, const char* message) -> void {
        tls_secret_t actual_key{};
        tls_secret_t actual_iv{};
        auto& protection = session.get_tls_protection();
        return_t ret = protection.get_aead_key(&session, from_server, protection_space_t::tls, actual_key, actual_iv);
        _test_case.test(ret, __FUNCTION__, message);
        _test_case.assert(expected_key == actual_key, __FUNCTION__, "select the expected server-direction traffic key");
        _test_case.assert(expected_iv == actual_iv, __FUNCTION__, "select the expected server-direction traffic IV");
    };

    auto assert_client_key = [](tls_session& session, tls_secret_t expected_key, tls_secret_t expected_iv, const char* message) -> void {
        tls_secret_t actual_key{};
        tls_secret_t actual_iv{};
        auto& protection = session.get_tls_protection();
        return_t ret = protection.get_aead_key(&session, from_client, protection_space_t::tls, actual_key, actual_iv);
        _test_case.test(ret, __FUNCTION__, message);
        _test_case.assert(expected_key == actual_key, __FUNCTION__, "select the expected client-direction traffic key");
        _test_case.assert(expected_iv == actual_iv, __FUNCTION__, "select the expected client-direction traffic IV");
    };

    assert_server_key(writer, tls_secret_t::handshake_server_key, tls_secret_t::handshake_server_iv, "select handshake traffic key before Server Finished");
    assert_server_key(reader, tls_secret_t::handshake_server_key, tls_secret_t::handshake_server_iv, "select handshake traffic key before inbound Server Finished");
    assert_client_key(writer, tls_secret_t::handshake_client_key, tls_secret_t::handshake_client_iv, "select client handshake traffic key before Client Finished");
    assert_client_key(reader, tls_secret_t::handshake_client_key, tls_secret_t::handshake_client_iv,
                      "select client handshake traffic key before inbound Client Finished");

    tls_record_application_data outgoing_finished(&writer);
    outgoing_finished << new tls_handshake_finished(&writer);
    binary_t finished_wire;
    return_t ret = outgoing_finished.write(from_server, finished_wire);
    _test_case.test(ret, __FUNCTION__, "write Server Finished under handshake traffic key");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(0 == writer.get_recordno(from_server), __FUNCTION__, "reset outbound sequence at Server Finished epoch transition");

    tls_records decoded_finished;
    ret = decoded_finished.read(&reader, from_server, finished_wire);
    _test_case.test(ret, __FUNCTION__, "read and verify Server Finished under handshake traffic key");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(0 == reader.get_recordno(from_server), __FUNCTION__, "reset inbound sequence at Server Finished epoch transition");
    _test_case.assert(0 != (reader.get_session_status() & session_status_server_finished), __FUNCTION__, "record successful Server Finished");

    assert_server_key(writer, tls_secret_t::application_server_key, tls_secret_t::application_server_iv, "select application traffic key after outbound Server Finished");
    assert_server_key(reader, tls_secret_t::application_server_key, tls_secret_t::application_server_iv, "select application traffic key after inbound Server Finished");

    // Exercise the real early-ticket path: the client receives tickets after
    // Server Finished, but cannot derive their PSKs until its own Finished.
    writer.get_keyvalue().set(session_client_psk_modes_present, 1);
    writer.get_keyvalue().set(session_client_psk_modes, 0x02);
    for (size_t ticket_index = 0; ticket_index < 2; ++ticket_index) {
        tls_record_application_data outgoing_ticket(&writer);
        outgoing_ticket << new tls_handshake_new_session_ticket(&writer);
        binary_t ticket_wire;
        ret = outgoing_ticket.write(from_server, ticket_wire);
        _test_case.test(ret, __FUNCTION__, "write an eligible NewSessionTicket after Server Finished");
        if (errorcode_t::success != ret) {
            return;
        }
        _test_case.assert(false == writer.get_tls_protection().get_secrets().get(tls_secret_t::res_master).empty(), __FUNCTION__,
                          "derive server res_master from the predicted Client Finished before issuing the ticket");

        tls_records decoded_ticket;
        ret = decoded_ticket.read(&reader, from_server, ticket_wire);
        _test_case.test(ret, __FUNCTION__, "read an early NewSessionTicket before Client Finished");
        if (errorcode_t::success != ret) {
            return;
        }
        _test_case.assert(1 == decoded_ticket.size(), __FUNCTION__, "decode exactly one early NewSessionTicket record");
        const auto pending_tickets = reader.get_pending_tls13_resumption_tickets();
        _test_case.assert(ticket_index + 1 == pending_tickets.size(), __FUNCTION__, "stage each early ticket independently");
        _test_case.assert(reader.get_resumption_tickets().empty(), __FUNCTION__, "do not expose early tickets as resumable before Client Finished");
        _test_case.assert(reader.get_tls_protection().get_secrets().get(tls_secret_t::new_session_ticket).empty(), __FUNCTION__,
                          "do not publish an early ticket through the legacy ticket view");
    }

    const auto issued_tickets = writer.get_resumption_tickets();
    _test_case.assert(2 == issued_tickets.size(), __FUNCTION__, "retain both independently issued server tickets");
    _test_case.assert(reader.get_tls_protection().get_secrets().get(tls_secret_t::res_master).empty(), __FUNCTION__,
                      "do not derive the client resumption master secret before Client Finished");

    assert_client_key(writer, tls_secret_t::handshake_client_key, tls_secret_t::handshake_client_iv, "retain client handshake traffic key until Client Finished");
    assert_client_key(reader, tls_secret_t::handshake_client_key, tls_secret_t::handshake_client_iv, "retain inbound client handshake traffic key until Client Finished");

    tls_record_application_data outgoing_client_finished(&writer);
    outgoing_client_finished << new tls_handshake_finished(&writer);
    binary_t client_finished_wire;
    ret = outgoing_client_finished.write(from_client, client_finished_wire);
    _test_case.test(ret, __FUNCTION__, "write Client Finished under client handshake traffic key");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(0 == writer.get_recordno(from_client), __FUNCTION__, "reset outbound client sequence at Client Finished epoch transition");

    tls_records decoded_client_finished;
    ret = decoded_client_finished.read(&reader, from_client, client_finished_wire);
    _test_case.test(ret, __FUNCTION__, "read and verify Client Finished under client handshake traffic key");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(0 == reader.get_recordno(from_client), __FUNCTION__, "reset inbound client sequence at Client Finished epoch transition");
    _test_case.assert(0 != (reader.get_session_status() & session_status_client_finished), __FUNCTION__, "record successful Client Finished");

    const auto promoted_tickets = reader.get_resumption_tickets();
    _test_case.assert(2 == promoted_tickets.size(), __FUNCTION__, "promote every staged ticket after authenticated Client Finished");
    _test_case.assert(reader.get_pending_tls13_resumption_tickets().empty(), __FUNCTION__, "clear pending ticket state after promotion");
    _test_case.assert(false == reader.get_tls_protection().get_secrets().get(tls_secret_t::res_master).empty(), __FUNCTION__,
                      "derive the client resumption master secret while processing Client Finished");
    if ((2 == promoted_tickets.size()) && (2 == issued_tickets.size())) {
        for (size_t ticket_index = 0; ticket_index < promoted_tickets.size(); ++ticket_index) {
            const auto& issued_ticket = issued_tickets[ticket_index];
            const auto& promoted_ticket = promoted_tickets[ticket_index];
            _test_case.assert(issued_ticket.identity == promoted_ticket.identity, __FUNCTION__, "preserve each staged ticket identity during promotion");
            _test_case.assert(issued_ticket.nonce == promoted_ticket.nonce, __FUNCTION__, "preserve each staged ticket nonce during promotion");
            _test_case.assert(issued_ticket.lifetime == promoted_ticket.lifetime, __FUNCTION__, "preserve each staged ticket lifetime during promotion");
            _test_case.assert(issued_ticket.age_add == promoted_ticket.age_add, __FUNCTION__, "preserve each staged ticket age_add during promotion");
            _test_case.assert(issued_ticket.cipher_suite == promoted_ticket.cipher_suite, __FUNCTION__, "preserve each staged ticket cipher suite during promotion");
            _test_case.assert(false == promoted_ticket.psk.empty(), __FUNCTION__, "derive a usable PSK for every promoted ticket");
            _test_case.assert(issued_ticket.psk == promoted_ticket.psk, __FUNCTION__, "match the server's predicted ticket PSK to the client's post-Finished PSK");

            binary_t expected_ticket_psk;
            ret = reader.get_tls_protection().calc_resumption_ticket_psk(promoted_ticket.nonce, expected_ticket_psk);
            _test_case.test(ret, __FUNCTION__, "derive the expected ticket PSK from the post-Finished resumption master secret");
            if (errorcode_t::success == ret) {
                _test_case.assert(expected_ticket_psk == promoted_ticket.psk, __FUNCTION__, "store the PSK derived from the authenticated Client Finished state");
            }
        }

        const auto& last_ticket = promoted_tickets.back();
        const auto& ticket_kv = reader.get_session_info(from_server).get_keyvalue();
        _test_case.assert(last_ticket.identity == reader.get_tls_protection().get_secrets().get(tls_secret_t::new_session_ticket), __FUNCTION__,
                          "publish the most recently promoted identity through the legacy ticket view");
        _test_case.assert(last_ticket.lifetime == ticket_kv.get(session_ticket_lifetime), __FUNCTION__,
                          "publish the most recently promoted lifetime through compatibility metadata");
        _test_case.assert(last_ticket.age_add == ticket_kv.get(session_ticket_age_add), __FUNCTION__,
                          "publish the most recently promoted age_add through compatibility metadata");
        _test_case.assert(last_ticket.timestamp == ticket_kv.get(session_ticket_timestamp), __FUNCTION__,
                          "publish the most recently promoted timestamp through compatibility metadata");
        _test_case.assert(last_ticket.max_early_data_size == ticket_kv.get(session_ticket_max_early_data_size), __FUNCTION__,
                          "publish the most recently promoted early-data allowance through compatibility metadata");
    }

    assert_client_key(writer, tls_secret_t::application_client_key, tls_secret_t::application_client_iv,
                      "select client application traffic key after outbound Client Finished");
    assert_client_key(reader, tls_secret_t::application_client_key, tls_secret_t::application_client_iv,
                      "select client application traffic key after inbound Client Finished");

    auto& writer_secrets = writer.get_tls_protection().get_secrets();
    auto& reader_secrets = reader.get_tls_protection().get_secrets();
    _test_case.assert(16 == writer_secrets.get(tls_secret_t::application_server_key).size(), __FUNCTION__,
                      "derive server application traffic key from application traffic secret");
    _test_case.assert(12 == writer_secrets.get(tls_secret_t::application_server_iv).size(), __FUNCTION__,
                      "derive server application traffic IV from application traffic secret");
    _test_case.assert(writer_secrets.get(tls_secret_t::application_server_key) == reader_secrets.get(tls_secret_t::application_server_key), __FUNCTION__,
                      "derive matching server application traffic keys at both endpoints");
    _test_case.assert(writer_secrets.get(tls_secret_t::application_server_key) != writer_secrets.get(tls_secret_t::handshake_server_key), __FUNCTION__,
                      "replace the server handshake key with a distinct application key");
    _test_case.assert(16 == writer_secrets.get(tls_secret_t::application_client_key).size(), __FUNCTION__,
                      "derive client application traffic key from application traffic secret");
    _test_case.assert(12 == writer_secrets.get(tls_secret_t::application_client_iv).size(), __FUNCTION__,
                      "derive client application traffic IV from application traffic secret");
    _test_case.assert(writer_secrets.get(tls_secret_t::application_client_key) == reader_secrets.get(tls_secret_t::application_client_key), __FUNCTION__,
                      "derive matching client application traffic keys at both endpoints");
    _test_case.assert(writer_secrets.get(tls_secret_t::application_client_key) != writer_secrets.get(tls_secret_t::handshake_client_key), __FUNCTION__,
                      "replace the client handshake key with a distinct application key");

    const std::string message = "TLS 1.3 application data after Server Finished";
    tls_record_application_data outgoing_application(&writer, message);
    binary_t application_wire;
    ret = outgoing_application.write(from_server, application_wire);
    _test_case.test(ret, __FUNCTION__, "write Application Data with server application traffic key");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(3 == writer.get_recordno(from_server), __FUNCTION__, "advance outbound server application sequence across two NST records and Application Data");

    tls_records decoded_application;
    ret = decoded_application.read(&reader, from_server, application_wire);
    _test_case.test(ret, __FUNCTION__, "read Application Data with server application traffic key");
    if (errorcode_t::success != ret || 1 != decoded_application.size()) {
        _test_case.assert(false, __FUNCTION__, "decode TLS 1.3 Application Data after Server Finished");
        return;
    }
    auto decoded = (tls_record_application_data*)decoded_application.getat(0);
    binary_t expected(message.begin(), message.end());
    _test_case.assert(expected == decoded->get_binary(), __FUNCTION__, "authenticate Application Data in the new server application epoch");
    _test_case.assert(3 == reader.get_recordno(from_server), __FUNCTION__, "consume two NST records and Application Data in the inbound server application epoch");

    const std::string client_message = "TLS 1.3 client application data after Client Finished";
    tls_record_application_data outgoing_client_application(&writer, client_message);
    binary_t client_application_wire;
    ret = outgoing_client_application.write(from_client, client_application_wire);
    _test_case.test(ret, __FUNCTION__, "write Application Data with client application traffic key");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == writer.get_recordno(from_client), __FUNCTION__, "start client application epoch at outbound sequence zero");

    tls_records decoded_client_application;
    ret = decoded_client_application.read(&reader, from_client, client_application_wire);
    _test_case.test(ret, __FUNCTION__, "read Application Data with client application traffic key");
    if (errorcode_t::success != ret || 1 != decoded_client_application.size()) {
        _test_case.assert(false, __FUNCTION__, "decode TLS 1.3 client Application Data after Client Finished");
        return;
    }
    auto decoded_client = (tls_record_application_data*)decoded_client_application.getat(0);
    binary_t expected_client(client_message.begin(), client_message.end());
    _test_case.assert(expected_client == decoded_client->get_binary(), __FUNCTION__, "authenticate client Application Data in the new client application epoch");
    _test_case.assert(1 == reader.get_recordno(from_client), __FUNCTION__, "consume client application epoch inbound sequence zero");
}

void test_tls_lightweight_session_default_retains_full_secret_store() {
    _test_case.begin("TLS sessions retain full secret history by default");

    tls_session session;
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    auto& secrets = protection.get_secrets();
    secrets.assign(tls_secret_t::early_secret, binary_t(32, 0x11));
    secrets.assign(tls_secret_t::handshake, binary_t(32, 0x22));
    secrets.assign(tls_secret_t::shared_secret, binary_t(32, 0x33));

    session.update_session_statuses(session_status_server_finished | session_status_client_finished);

    _test_case.assert(0 == session.get_keyvalue().get(session_conf_lightweight_session), __FUNCTION__, "keep lightweight-session configuration disabled by default");
    _test_case.assert(32 == secrets.get(tls_secret_t::early_secret).size(), __FUNCTION__, "retain Early Secret in the default full session");
    _test_case.assert(32 == secrets.get(tls_secret_t::handshake).size(), __FUNCTION__, "retain Handshake Secret in the default full session");
    _test_case.assert(32 == secrets.get(tls_secret_t::shared_secret).size(), __FUNCTION__, "retain the shared secret in the default full session");
}

void test_tls13_lightweight_session_compacts_transient_secrets() {
    _test_case.begin("TLS 1.3 lightweight sessions discard transient secrets and retain operational material");

    tls_session session;
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    session.get_keyvalue().set(session_conf_lightweight_session, 1);

    auto& secrets = protection.get_secrets();
    secrets.assign(tls_secret_t::early_secret, binary_t(32, 0x11));
    secrets.assign(tls_secret_t::handshake_derived, binary_t(32, 0x12));
    secrets.assign(tls_secret_t::handshake, binary_t(32, 0x13));
    secrets.assign(tls_secret_t::shared_secret, binary_t(32, 0x14));
    secrets.assign(tls_secret_t::c_hs_traffic, binary_t(32, 0x15));
    secrets.assign(tls_secret_t::s_hs_traffic, binary_t(32, 0x16));
    secrets.assign(tls_secret_t::handshake_client_key, binary_t(16, 0x17));
    secrets.assign(tls_secret_t::handshake_server_key, binary_t(16, 0x18));
    secrets.assign(tls_secret_t::application_derived, binary_t(32, 0x19));
    secrets.assign(tls_secret_t::application, binary_t(32, 0x1a));
    secrets.assign(tls_secret_t::c_ap_traffic, binary_t(32, 0x21));
    secrets.assign(tls_secret_t::s_ap_traffic, binary_t(32, 0x22));
    secrets.assign(tls_secret_t::application_client_key, binary_t(16, 0x23));
    secrets.assign(tls_secret_t::application_client_iv, binary_t(12, 0x24));
    secrets.assign(tls_secret_t::application_server_key, binary_t(16, 0x25));
    secrets.assign(tls_secret_t::application_server_iv, binary_t(12, 0x26));
    secrets.assign(tls_secret_t::exp_master, binary_t(32, 0x27));
    secrets.assign(tls_secret_t::res_master, binary_t(32, 0x28));

    session.update_session_statuses(session_status_server_finished | session_status_client_finished);

    _test_case.assert(secrets.get(tls_secret_t::early_secret).empty(), __FUNCTION__, "erase Early Secret after handshake completion");
    _test_case.assert(secrets.get(tls_secret_t::handshake).empty(), __FUNCTION__, "erase Handshake Secret after handshake completion");
    _test_case.assert(secrets.get(tls_secret_t::shared_secret).empty(), __FUNCTION__, "erase shared secret after handshake completion");
    _test_case.assert(secrets.get(tls_secret_t::c_hs_traffic).empty(), __FUNCTION__, "erase handshake traffic secrets after handshake completion");
    _test_case.assert(secrets.get(tls_secret_t::handshake_client_key).empty(), __FUNCTION__, "erase handshake traffic keys after handshake completion");
    _test_case.assert(secrets.get(tls_secret_t::application).empty(), __FUNCTION__, "erase the intermediate Application Secret after traffic-key derivation");

    _test_case.assert(32 == secrets.get(tls_secret_t::c_ap_traffic).size(), __FUNCTION__, "retain client application traffic secret for KeyUpdate");
    _test_case.assert(32 == secrets.get(tls_secret_t::s_ap_traffic).size(), __FUNCTION__, "retain server application traffic secret for KeyUpdate");
    _test_case.assert(16 == secrets.get(tls_secret_t::application_client_key).size(), __FUNCTION__, "retain client application record key");
    _test_case.assert(12 == secrets.get(tls_secret_t::application_server_iv).size(), __FUNCTION__, "retain server application record IV");
    _test_case.assert(32 == secrets.get(tls_secret_t::exp_master).size(), __FUNCTION__, "retain exporter master secret");
    _test_case.assert(32 == secrets.get(tls_secret_t::res_master).size(), __FUNCTION__, "retain resumption master secret for ticket issuance");

    binary_t next_traffic_secret;
    binary_t next_key;
    binary_t next_iv;
    return_t ret = protection.derive_next_application_traffic_material(&session, from_server, next_traffic_secret, next_key, next_iv);
    _test_case.test(ret, __FUNCTION__, "derive the next server traffic-key generation from retained application traffic secret");
    _test_case.assert((errorcode_t::success == ret) && (32 == next_traffic_secret.size()) && (16 == next_key.size()) && (12 == next_iv.size()), __FUNCTION__,
                      "keep KeyUpdate derivation operational after compaction");

    binary_t ticket_psk;
    ret = protection.calc_resumption_ticket_psk(binary_t{0x01, 0x02, 0x03}, ticket_psk);
    _test_case.test(ret, __FUNCTION__, "derive a resumption PSK from the retained resumption master secret");
    _test_case.assert((errorcode_t::success == ret) && (false == ticket_psk.empty()), __FUNCTION__, "keep post-handshake ticket derivation operational");
}

void test_tls12_lightweight_session_preserves_active_record_material() {
    _test_case.begin("TLS 1.2 lightweight sessions preserve active record and resumption material");

    tls_session session;
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_2);
    protection.set_cipher_suite(0xc02f);
    session.get_keyvalue().set(session_conf_lightweight_session, 1);

    auto& secrets = protection.get_secrets();
    secrets.assign(tls_secret_t::shared_secret, binary_t(32, 0x11));
    secrets.assign(tls_secret_t::master, binary_t(48, 0x22));
    secrets.assign(tls_secret_t::client_key, binary_t(16, 0x33));
    secrets.assign(tls_secret_t::server_key, binary_t(16, 0x44));
    secrets.assign(tls_secret_t::client_iv, binary_t(4, 0x55));
    secrets.assign(tls_secret_t::server_iv, binary_t(4, 0x66));

    session.update_session_statuses(session_status_server_finished | session_status_client_finished);

    _test_case.assert(secrets.get(tls_secret_t::shared_secret).empty(), __FUNCTION__, "erase the completed TLS 1.2 shared secret");
    _test_case.assert(48 == secrets.get(tls_secret_t::master).size(), __FUNCTION__, "retain TLS 1.2 master secret for tickets and renegotiation");
    _test_case.assert(16 == secrets.get(tls_secret_t::client_key).size(), __FUNCTION__, "retain active client record key");
    _test_case.assert(16 == secrets.get(tls_secret_t::server_key).size(), __FUNCTION__, "retain active server record key");
    _test_case.assert(4 == secrets.get(tls_secret_t::client_iv).size(), __FUNCTION__, "retain active client record IV");
    _test_case.assert(4 == secrets.get(tls_secret_t::server_iv).size(), __FUNCTION__, "retain active server record IV");
}

void test_trial_server_socket_builder_enables_lightweight_sessions() {
    _test_case.begin("server_socket_builder enables lightweight retention for Trial TLS sessions");

    test_tls_group_policy_guard group_policy_guard;
    server_socket_builder builder;
    server_socket* server = builder.set(socket_scheme_tls | socket_scheme_trial).set_ciphersuites("TLS_AES_128_GCM_SHA256").build();
    _test_case.assert(nullptr != server, __FUNCTION__, "build a Trial TLS server socket");

    if (nullptr != server) {
        socket_context_t* context = nullptr;
        return_t ret = server->tls_accept(&context, INVALID_SOCKET);
        _test_case.test(ret, __FUNCTION__, "create a Trial TLS session through the server socket builder");
        if ((errorcode_t::success == ret) && (nullptr != context) && (nullptr != context->handle.session)) {
            _test_case.assert(1 == context->handle.session->get_keyvalue().get(session_conf_lightweight_session), __FUNCTION__,
                              "automatically enable lightweight secret retention on the accepted Trial session");
        }
        if (nullptr != context) {
            server->close(context);
        }
        delete server;
    }

    // Direct Trial socket construction is intentionally opt-in and keeps the
    // session configuration default (0), unlike the builder's server policy.
    trial_tls_server_socket direct_server;
    socket_context_t* direct_context = nullptr;
    return_t ret = direct_server.tls_accept(&direct_context, INVALID_SOCKET);
    _test_case.test(ret, __FUNCTION__, "create a session from a directly constructed Trial TLS server");
    if ((errorcode_t::success == ret) && (nullptr != direct_context) && (nullptr != direct_context->handle.session)) {
        _test_case.assert(0 == direct_context->handle.session->get_keyvalue().get(session_conf_lightweight_session), __FUNCTION__,
                          "leave lightweight retention disabled for direct Trial socket construction");
    }
    if (nullptr != direct_context) {
        direct_server.close(direct_context);
    }
    tls_advisor::get_instance()->set_default_ciphersuites();
}
