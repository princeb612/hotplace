/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_early_data_client.cpp
 * @author GPT
 * @desc   TLS 1.3 client-side early-data offer, acceptance, and bounded-write scenarios.
 */

#include "testcase_gpt_common.hpp"

static void test_prepare_ee_after_final_server_hello(tls_session& session) {
    session.update_session_status(session_status_client_hello);
    session.update_session_status(session_status_server_hello);
    session.get_session_info(from_client).set_status(tls_handshake_type_t::server_hello);
    session.get_session_info(from_server).set_status(tls_handshake_type_t::server_hello);
}

void test_tls13_client_requires_psk_for_early_data_offer() {
    // Scenario under test: TLS 1.3 client requires pre_shared_key before offering early_data.
    // Action: serialize ClientHello with early_data but no pre_shared_key.
    // Expected: do not record an early_data offer when pre_shared_key is absent.
    _test_case.begin("TLS 1.3 client requires pre_shared_key before offering early_data");

    tls_session session;
    session.set_type(session_type_t::tls);
    session.get_tls_protection().set_tls_version(tls1_3);
    session.get_tls_protection().set_flow(tls_flow_t::zero_rtt);
    session.get_session_info(from_server).get_keyvalue().set(session_early_data_limit, 4096);

    tls_handshake_client_hello client_hello(&session);
    client_hello.get_extensions().add(new tls_extension_early_data(&client_hello));
    binary_t extensions;
    return_t ret = client_hello.get_extensions().write(from_client, extensions);
    _test_case.test(ret, __FUNCTION__, "serialize ClientHello with early_data but no pre_shared_key");
    _test_case.assert(0 == session.get_session_info(from_server).get_keyvalue().get(session_early_data_offered), __FUNCTION__,
                      "do not record an early_data offer when pre_shared_key is absent");
    _test_case.assert(extensions.empty(), __FUNCTION__, "omit early_data unless pre_shared_key is also present");

    tls_session direct_session;
    direct_session.set_type(session_type_t::tls);
    direct_session.get_tls_protection().set_tls_version(tls1_3);
    direct_session.get_tls_protection().set_flow(tls_flow_t::zero_rtt);
    direct_session.get_session_info(from_server).get_keyvalue().set(session_early_data_limit, 4096);
    tls_handshake_client_hello direct_hello(&direct_session);
    direct_hello.get_extensions().add(new tls_extension_client_psk(&direct_hello));
    tls_extension_early_data direct_offer(&direct_hello);
    binary_t direct_offer_wire;
    ret = direct_offer.write(from_client, direct_offer_wire);
    _test_case.test(ret, __FUNCTION__, "directly serialize early_data alongside a PSK offer");
    _test_case.assert(false == direct_offer_wire.empty(), __FUNCTION__, "emit the directly serialized client early_data extension");
    _test_case.assert(1 == direct_session.get_session_info(from_server).get_keyvalue().get(session_early_data_offered), __FUNCTION__,
                      "remember the early_data offer after a direct ClientHello extension write");
    _test_case.assert(1 == direct_session.get_session_info(from_server).get_keyvalue().get(session_early_data_offered_initial), __FUNCTION__,
                      "retain the initial offer marker after a direct ClientHello extension write");

    tls_session rejected_session;
    rejected_session.set_type(session_type_t::tls);
    rejected_session.get_tls_protection().set_tls_version(tls1_3);
    rejected_session.get_tls_protection().set_flow(tls_flow_t::one_rtt);
    tls_handshake_client_hello rejected_hello(&rejected_session);
    rejected_hello.get_extensions().add(new tls_extension_early_data(&rejected_hello));
    binary_t rejected_extensions;
    ret = rejected_hello.get_extensions().write(from_client, rejected_extensions);
    _test_case.test(ret, __FUNCTION__, "serialize ClientHello without a usable 0-RTT flow");
    _test_case.assert(0 == rejected_session.get_session_info(from_server).get_keyvalue().get(session_early_data_offered), __FUNCTION__,
                      "do not record an early_data offer when the extension was omitted");
    _test_case.assert(rejected_extensions.empty(), __FUNCTION__, "omit early_data from a non-zero-RTT ClientHello");

    tls_session no_allowance_session;
    no_allowance_session.set_type(session_type_t::tls);
    no_allowance_session.get_tls_protection().set_tls_version(tls1_3);
    no_allowance_session.get_tls_protection().set_flow(tls_flow_t::zero_rtt);
    tls_handshake_client_hello no_allowance_hello(&no_allowance_session);
    no_allowance_hello.get_extensions().add(new tls_extension_early_data(&no_allowance_hello));
    binary_t no_allowance_extensions;
    ret = no_allowance_hello.get_extensions().write(from_client, no_allowance_extensions);
    _test_case.test(ret, __FUNCTION__, "serialize ClientHello with a ticket that has no early-data allowance");
    _test_case.assert(no_allowance_extensions.empty(), __FUNCTION__, "do not offer early_data when identity zero has max_early_data_size zero");
    _test_case.assert(0 == no_allowance_session.get_session_info(from_server).get_keyvalue().get(session_early_data_offered), __FUNCTION__,
                      "do not record early_data as offered when the extension was omitted");

    tls_session hrr_session;
    hrr_session.set_type(session_type_t::tls);
    hrr_session.get_tls_protection().set_tls_version(tls1_3);
    hrr_session.get_tls_protection().set_flow(tls_flow_t::hello_retry_request);
    tls_handshake_client_hello client_hello2(&hrr_session);
    auto hrr_early_data = new tls_extension_early_data(&client_hello2);
    client_hello2.get_extensions().add(hrr_early_data);
    binary_t hrr_extensions;
    ret = client_hello2.get_extensions().write(from_client, hrr_extensions);
    _test_case.test(ret, __FUNCTION__, "omit early_data from ClientHello2 after HelloRetryRequest");
    _test_case.assert(hrr_extensions.empty(), __FUNCTION__, "do not emit the forbidden ClientHello2 early_data extension");

    binary_t direct_hrr_extension;
    ret = hrr_early_data->write(from_client, direct_hrr_extension);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "reject direct serialization of early_data in ClientHello2 after HelloRetryRequest");
    _test_case.assert(direct_hrr_extension.empty(), __FUNCTION__, "do not write a forbidden early_data extension header");

    hrr_session.update_session_status(session_status_hello_retry_request);
    auto& hrr_early_state = hrr_session.get_session_info(from_server).get_keyvalue();
    hrr_early_state.set(session_early_data_offered_initial, 1);
    tls_record_application_data post_hrr_application_data(&hrr_session);
    post_hrr_application_data.set_binary(binary_t{0x41, 0x42});
    binary_t post_hrr_record;
    ret = post_hrr_application_data.write(from_client, post_hrr_record);
    _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "refuse client application data after HRR before the handshake completes");
    _test_case.assert(post_hrr_record.empty(), __FUNCTION__, "do not emit 0-RTT or plaintext application data after HRR");
}

void test_tls13_client_validates_early_data_acceptance_parameters() {
    // Scenario under test: TLS 1.3 client validates PSK parameters when the server accepts early data.
    // Action: mark early data accepted after valid EncryptedExtensions.
    // Expected: reject mismatched early-data parameters with one fatal illegal_parameter.
    _test_case.begin("TLS 1.3 client validates PSK parameters when the server accepts early data");

    auto verify_acceptance = [](bool early_data_offered, uint16 selected_identity, uint64 early_data_limit, uint16 ticket_version, uint16 ticket_suite,
                                const binary_t& ticket_alpn, uint16 negotiated_suite, const binary_t& negotiated_alpn, bool expect_success, const char* description) {
        tls_session session;
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(negotiated_suite);
        protection.set_flow(tls_flow_t::zero_rtt);
        protection.reset_transcript_hash(&session);
        session.get_keyvalue().set(session_server_psk_selected_identity, selected_identity);
        auto& early_state = session.get_session_info(from_server).get_keyvalue();
        early_state.set(session_early_data_offered, early_data_offered ? 1 : 0);
        early_state.set(session_early_data_limit, early_data_limit);

        tls13_resumption_ticket ticket;
        ticket.identity = binary_t{0x01};
        ticket.version = ticket_version;
        ticket.cipher_suite = ticket_suite;
        ticket.alpn = ticket_alpn;
        ticket.max_early_data_size = static_cast<uint32>(early_data_limit);
        session.set_early_data_ticket(ticket);
        test_prepare_ee_after_final_server_hello(session);
        if (false == negotiated_alpn.empty()) {
            // This fixture parses EncryptedExtensions directly, without a
            // ClientHello exchange. Seed the corresponding offer explicitly.
            auto& client_hello_offer = protection.get_protection_context();
            client_hello_offer.begin_client_hello_extension_offer();
            client_hello_offer.add_client_hello_extension_type(static_cast<uint16>(tls_extension_type_t::application_layer_protocol_negotiation));
            client_hello_offer.set_client_hello_alpn_protocols(binary_t{2, 'h', '2', 2, 'h', '3'});
        }

        binary_stream extensions_builder;
        if ((false == negotiated_alpn.empty())) {
            binary_stream alpn_body_builder;
            alpn_body_builder.append(static_cast<uint16>(0x0003)).append(negotiated_alpn);
            const binary_t& alpn_body = alpn_body_builder.get();
            extensions_builder.append(static_cast<uint16>(0x0010)).append(static_cast<uint16>(alpn_body.size())).append(alpn_body);
        }
        extensions_builder.append(static_cast<uint16>(0x002a)).append(static_cast<uint16>(0x0000));
        const binary_t& extensions = extensions_builder.get();
        binary_stream wire_builder(
            binary_t{0x08, 0x00, 0x00, static_cast<byte_t>(2 + extensions.size()), static_cast<byte_t>(extensions.size() >> 8), static_cast<byte_t>(extensions.size())});
        wire_builder.append(extensions);
        binary_t wire = wire_builder.get();

        tls_handshake_encrypted_extensions encrypted_extensions(&session);
        size_t pos = 0;
        return_t ret = encrypted_extensions.read(from_server, wire.data(), wire.size(), pos);
        if (expect_success) {
            _test_case.test(ret, __FUNCTION__, description);
            _test_case.assert(1 == early_state.get(session_early_data_accepted), __FUNCTION__, "mark early data accepted after valid EncryptedExtensions");
        } else {
            _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, description);
            size_t illegal_parameter_count = test_count_fatal_alert(session, from_server, tls_alertdesc_t::illegal_parameter);
            _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "reject mismatched early-data parameters with one fatal illegal_parameter");
        }
    };

    const binary_t alpn_h2{0x02, 'h', '2'};
    const binary_t alpn_h3{0x02, 'h', '3'};
    const uint16 tls13_version = static_cast<uint16>(tls1_3);
    verify_acceptance(true, 0, 4096, tls13_version, 0x1301, alpn_h2, 0x1301, alpn_h2, true, "accept early_data when version, suite and ALPN match the selected PSK");
    verify_acceptance(false, 0, 4096, tls13_version, 0x1301, alpn_h2, 0x1301, alpn_h2, false,
                      "reject unsolicited early_data acceptance when the client did not offer it");
    verify_acceptance(true, 1, 4096, tls13_version, 0x1301, alpn_h2, 0x1301, alpn_h2, false, "reject early_data when the server selected a nonzero PSK identity");
    verify_acceptance(true, 0xffff, 4096, tls13_version, 0x1301, alpn_h2, 0x1301, alpn_h2, false, "reject early_data when the server did not select a PSK");
    verify_acceptance(true, 0, 0, tls13_version, 0x1301, alpn_h2, 0x1301, alpn_h2, false, "reject early_data when the ticket allowance is zero");
    verify_acceptance(true, 0, 4096, tls13_version, 0x1301, alpn_h3, 0x1301, alpn_h2, false, "reject early_data when negotiated ALPN differs from the selected PSK");
    verify_acceptance(true, 0, 4096, static_cast<uint16>(tls1_2), 0x1301, alpn_h2, 0x1301, alpn_h2, false,
                      "reject early_data when the selected PSK is bound to another TLS version");
    verify_acceptance(true, 0, 4096, tls13_version, 0x1301, alpn_h2, 0x1303, alpn_h2, false,
                      "reject early_data when the negotiated cipher suite differs from the selected PSK");

    tls_session rejected_session;
    rejected_session.set_type(session_type_t::tls);
    auto& rejected_protection = rejected_session.get_tls_protection();
    rejected_protection.set_tls_version(tls1_3);
    rejected_protection.set_cipher_suite(0x1301);
    rejected_protection.set_flow(tls_flow_t::zero_rtt);
    rejected_protection.reset_transcript_hash(&rejected_session);
    test_prepare_ee_after_final_server_hello(rejected_session);
    rejected_session.get_session_info(from_client).begin_protection();
    rejected_session.set_recordno(from_client, 7);
    auto& rejected_client_usage = rejected_session.get_session_info(from_client).get_keyvalue();
    rejected_client_usage.set(session_tls13_key_usage_bytes, 100);
    rejected_session.get_session_info(from_server).get_keyvalue().set(session_early_data_offered, 1);
    // The PSK was selected in ServerHello; rejecting only early data in
    // EncryptedExtensions must not undo the resumption key schedule.
    rejected_session.get_keyvalue().set(session_server_psk_selected_identity, 0);
    rejected_session.get_keyvalue().set(session_server_psk_ticket_cipher_suite, 0x1301);
    const binary_t selected_psk_early_secret(32, 0x5a);
    rejected_protection.get_secrets().assign(tls_secret_t::early_secret, selected_psk_early_secret);
    binary_t rejected_ee{0x08, 0x00, 0x00, 0x02, 0x00, 0x00};
    tls_handshake_encrypted_extensions rejected_extensions(&rejected_session);
    size_t rejected_pos = 0;
    return_t rejected_ret = rejected_extensions.read(from_server, rejected_ee.data(), rejected_ee.size(), rejected_pos);
    _test_case.test(rejected_ret, __FUNCTION__, "read EncryptedExtensions that declines early data");
    _test_case.assert(tls_flow_t::one_rtt == rejected_protection.get_flow(), __FUNCTION__, "switch to handshake traffic keys after early-data rejection");
    _test_case.assert(0 == rejected_session.get_recordno(from_client), __FUNCTION__, "reset the client record sequence for handshake keys");
    _test_case.assert(0 == rejected_client_usage.get(session_tls13_key_usage_bytes), __FUNCTION__,
                      "reset client AEAD usage when switching from early-data to handshake traffic keys");
    _test_case.assert(0 == rejected_session.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                      "retain the PSK selection when only early data is rejected");
    _test_case.assert(0x1301 == rejected_session.get_keyvalue().get(session_server_psk_ticket_cipher_suite), __FUNCTION__,
                      "retain the selected PSK ticket suite after early-data rejection");
    _test_case.assert(selected_psk_early_secret == rejected_protection.get_secrets().get(tls_secret_t::early_secret), __FUNCTION__,
                      "preserve the PSK-derived Early Secret when EncryptedExtensions declines only 0-RTT");
    tls_record_application_data rejected_application_data(&rejected_session);
    rejected_application_data.set_binary(binary_t{0x01, 0x02});
    binary_t rejected_application_wire;
    return_t rejected_write_ret = rejected_application_data.write(from_client, rejected_application_wire);
    _test_case.assert(errorcode_t::bad_request == rejected_write_ret, __FUNCTION__,
                      "do not silently drop application data before the client's Finished after 0-RTT rejection");
    _test_case.assert(rejected_application_wire.empty(), __FUNCTION__, "do not emit rejected early data as 1-RTT application data");

    tls_session failed_acceptance_session;
    failed_acceptance_session.set_type(session_type_t::tls);
    auto& failed_acceptance_protection = failed_acceptance_session.get_tls_protection();
    failed_acceptance_protection.set_tls_version(tls1_3);
    failed_acceptance_protection.set_cipher_suite(0x1301);
    failed_acceptance_protection.set_flow(tls_flow_t::zero_rtt);
    // Model a final ServerHello: the client handshake traffic secret exists,
    // so an invalid EncryptedExtensions fatal alert must use handshake keys.
    failed_acceptance_protection.get_secrets().assign(tls_secret_t::c_hs_traffic, binary_t(32, 0x33));
    failed_acceptance_protection.reset_transcript_hash(&failed_acceptance_session);
    test_prepare_ee_after_final_server_hello(failed_acceptance_session);
    failed_acceptance_session.get_session_info(from_client).begin_protection();
    failed_acceptance_session.set_recordno(from_client, 7);
    failed_acceptance_session.get_keyvalue().set(session_server_psk_selected_identity, 1);
    auto& failed_acceptance_state = failed_acceptance_session.get_session_info(from_server).get_keyvalue();
    failed_acceptance_state.set(session_early_data_offered, 1);
    failed_acceptance_state.set(session_early_data_limit, 4096);
    tls13_resumption_ticket failed_acceptance_ticket;
    failed_acceptance_ticket.identity = binary_t{0x01};
    failed_acceptance_ticket.version = static_cast<uint16>(tls1_3);
    failed_acceptance_ticket.cipher_suite = 0x1301;
    failed_acceptance_ticket.max_early_data_size = 4096;
    failed_acceptance_session.set_early_data_ticket(failed_acceptance_ticket);

    // The server illegally accepts early data for a nonzero selected identity.
    // The client must send its fatal alert under the handshake traffic keys
    // installed after ServerHello, not with plaintext protection disabled.
    binary_t failed_acceptance_ee{0x08, 0x00, 0x00, 0x06, 0x00, 0x04, 0x00, 0x2a, 0x00, 0x00};
    tls_handshake_encrypted_extensions failed_acceptance_extensions(&failed_acceptance_session);
    size_t failed_acceptance_pos = 0;
    return_t failed_acceptance_ret = failed_acceptance_extensions.read(from_server, failed_acceptance_ee.data(), failed_acceptance_ee.size(), failed_acceptance_pos);
    _test_case.assert(errorcode_t::handshake_failure == failed_acceptance_ret, __FUNCTION__,
                      "reject EncryptedExtensions that accepts early data for a nonzero PSK identity");
    _test_case.assert(tls_flow_t::one_rtt == failed_acceptance_protection.get_flow(), __FUNCTION__, "leave zero-RTT flow after rejecting invalid EncryptedExtensions");
    _test_case.assert(failed_acceptance_session.get_session_info(from_client).apply_protection(), __FUNCTION__,
                      "retain client handshake protection so the fatal alert is encrypted");
    tls_record_builder failed_alert_builder;
    auto failed_alert_record = failed_alert_builder.set(&failed_acceptance_session).set(tls_content_type_t::alert).set(from_client).construct().build();
    _test_case.assert((nullptr != failed_alert_record) && (tls_content_type_t::application_data == failed_alert_record->get_type()), __FUNCTION__,
                      "select encrypted application_data encapsulation for the fatal alert");
    if (failed_alert_record) {
        failed_alert_record->release();
    }
    _test_case.assert(0 == failed_acceptance_session.get_recordno(from_client), __FUNCTION__, "reset the client record sequence for the handshake-protected fatal alert");
    size_t failed_acceptance_alert_count = test_count_fatal_alert(failed_acceptance_session, from_server, tls_alertdesc_t::illegal_parameter);
    _test_case.assert(1 == failed_acceptance_alert_count, __FUNCTION__, "queue exactly one fatal illegal_parameter alert");

    tls_session unsolicited_acceptance_session;
    unsolicited_acceptance_session.set_type(session_type_t::tls);
    auto& unsolicited_protection = unsolicited_acceptance_session.get_tls_protection();
    unsolicited_protection.set_tls_version(tls1_3);
    unsolicited_protection.set_cipher_suite(0x1301);
    unsolicited_protection.set_flow(tls_flow_t::one_rtt);
    unsolicited_protection.reset_transcript_hash(&unsolicited_acceptance_session);
    test_prepare_ee_after_final_server_hello(unsolicited_acceptance_session);
    unsolicited_acceptance_session.get_session_info(from_client).begin_protection();
    unsolicited_acceptance_session.set_recordno(from_client, 3);
    unsolicited_acceptance_session.get_keyvalue().set(session_server_psk_selected_identity, 0xffff);
    auto& unsolicited_early_state = unsolicited_acceptance_session.get_session_info(from_server).get_keyvalue();
    unsolicited_early_state.set(session_early_data_offered, 0);
    binary_t unsolicited_ee{0x08, 0x00, 0x00, 0x06, 0x00, 0x04, 0x00, 0x2a, 0x00, 0x00};
    tls_handshake_encrypted_extensions unsolicited_extensions(&unsolicited_acceptance_session);
    size_t unsolicited_pos = 0;
    return_t unsolicited_ret = unsolicited_extensions.read(from_server, unsolicited_ee.data(), unsolicited_ee.size(), unsolicited_pos);
    _test_case.assert(errorcode_t::handshake_failure == unsolicited_ret, __FUNCTION__, "reject unsolicited early-data acceptance after ServerHello");
    _test_case.assert(unsolicited_acceptance_session.get_session_info(from_client).apply_protection(), __FUNCTION__,
                      "preserve already-active handshake protection after EncryptedExtensions failure");
    tls_record_builder unsolicited_alert_builder;
    auto unsolicited_alert_record = unsolicited_alert_builder.set(&unsolicited_acceptance_session).set(tls_content_type_t::alert).set(from_client).construct().build();
    _test_case.assert((nullptr != unsolicited_alert_record) && (tls_content_type_t::application_data == unsolicited_alert_record->get_type()), __FUNCTION__,
                      "keep the fatal alert encrypted when EncryptedExtensions fails outside the zero-RTT flow");
    if (unsolicited_alert_record) {
        unsolicited_alert_record->release();
    }
}

void test_tls13_client_sends_bounded_early_data() {
    // Scenario under test: TLS 1.3 client sends 0-RTT data only within the ticket allowance.
    // Action: write early application data within max_early_data_size.
    // Expected: emit a protected 0-RTT application_data record.
    _test_case.begin("TLS 1.3 client sends 0-RTT data only within the ticket allowance");

    auto prepare_client = [](tls_session& session, uint64 limit) -> void {
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        protection.set_flow(tls_flow_t::zero_rtt);
        protection.get_secrets().assign(tls_secret_t::c_e_traffic_key, binary_t(16, 0x11));
        protection.get_secrets().assign(tls_secret_t::c_e_traffic_iv, binary_t(12, 0x22));
        session.update_session_status(session_status_client_hello);
        session.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
        session.get_session_info(from_client).begin_protection();
        auto& early_state = session.get_session_info(from_server).get_keyvalue();
        early_state.set(session_early_data_offered, 1);
        early_state.set(session_early_data_limit, limit);
        early_state.set(session_early_data_sent, 0);
    };

    tls_session accepted_session;
    prepare_client(accepted_session, 4);
    tls_record_application_data accepted_record(&accepted_session);
    accepted_record.set_binary(binary_t{0x01, 0x02, 0x03});
    binary_t accepted_wire;
    return_t ret = accepted_record.write(from_client, accepted_wire);
    _test_case.test(ret, __FUNCTION__, "write early application data within max_early_data_size");
    _test_case.assert((false == accepted_wire.empty()), __FUNCTION__, "emit a protected 0-RTT application_data record");
    _test_case.assert(3 == accepted_session.get_session_info(from_server).get_keyvalue().get(session_early_data_sent), __FUNCTION__,
                      "account for early-data bytes sent across records");
    tls_record_application_data cumulative_overflow(&accepted_session);
    cumulative_overflow.set_binary(binary_t{0x04, 0x05});
    binary_t cumulative_overflow_wire;
    ret = cumulative_overflow.write(from_client, cumulative_overflow_wire);
    _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "enforce max_early_data_size cumulatively across records");
    _test_case.assert(cumulative_overflow_wire.empty(), __FUNCTION__, "do not emit a record that exceeds the remaining early-data allowance");
    _test_case.assert(3 == accepted_session.get_session_info(from_server).get_keyvalue().get(session_early_data_sent), __FUNCTION__,
                      "preserve the sent-byte counter after cumulative overflow");

    tls_session accepted_reader;
    accepted_reader.set_type(session_type_t::tls);
    auto& accepted_reader_protection = accepted_reader.get_tls_protection();
    accepted_reader_protection.set_tls_version(tls1_3);
    accepted_reader_protection.set_cipher_suite(0x1301);
    accepted_reader_protection.set_flow(tls_flow_t::zero_rtt);
    accepted_reader_protection.get_secrets().assign(tls_secret_t::c_e_traffic_key, binary_t(16, 0x11));
    accepted_reader_protection.get_secrets().assign(tls_secret_t::c_e_traffic_iv, binary_t(12, 0x22));
    accepted_reader.update_session_status(session_status_client_hello);
    accepted_reader.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    accepted_reader.get_session_info(from_client).begin_protection();
    accepted_reader.get_keyvalue().set(session_server_psk_selected_identity, 0);
    auto& accepted_reader_state = accepted_reader.get_session_info(from_server).get_keyvalue();
    accepted_reader_state.set(session_early_data_offered, 1);
    accepted_reader_state.set(session_early_data_accepted, 1);
    accepted_reader_state.set(session_early_data_limit, 4);
    accepted_reader_state.set(session_early_data_received, 0);
    tls_records accepted_records;
    ret = accepted_records.read(&accepted_reader, from_client, accepted_wire);
    _test_case.test(ret, __FUNCTION__, "decrypt and deliver accepted 0-RTT application data");
    _test_case.assert(1 == accepted_records.size(), __FUNCTION__, "retain the accepted early-data record");
    if (accepted_records.size()) {
        auto decoded = static_cast<tls_record_application_data*>(accepted_records.getat(0));
        _test_case.assert(binary_t({0x01, 0x02, 0x03}) == decoded->get_binary(), __FUNCTION__, "deliver the authenticated early-data plaintext");
    }
    _test_case.assert(3 == accepted_reader_state.get(session_early_data_received), __FUNCTION__, "account accepted early-data bytes against the ticket limit");

    tls_session bad_mac_reader;
    bad_mac_reader.set_type(session_type_t::tls);
    auto& bad_mac_protection = bad_mac_reader.get_tls_protection();
    bad_mac_protection.set_tls_version(tls1_3);
    bad_mac_protection.set_cipher_suite(0x1301);
    bad_mac_protection.set_flow(tls_flow_t::zero_rtt);
    bad_mac_protection.get_secrets().assign(tls_secret_t::c_e_traffic_key, binary_t(16, 0x11));
    bad_mac_protection.get_secrets().assign(tls_secret_t::c_e_traffic_iv, binary_t(12, 0x22));
    bad_mac_reader.update_session_status(session_status_client_hello);
    bad_mac_reader.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    bad_mac_reader.get_session_info(from_client).begin_protection();
    bad_mac_reader.get_keyvalue().set(session_server_psk_selected_identity, 0);
    auto& bad_mac_state = bad_mac_reader.get_session_info(from_server).get_keyvalue();
    bad_mac_state.set(session_early_data_offered, 1);
    bad_mac_state.set(session_early_data_accepted, 1);
    bad_mac_state.set(session_early_data_limit, 4);
    bad_mac_state.set(session_early_data_received, 0);
    binary_t corrupted_early_wire = accepted_wire;
    if (false == corrupted_early_wire.empty()) {
        corrupted_early_wire.back() ^= 0x01;
    }
    tls_records corrupted_early_records;
    return_t bad_mac_ret = corrupted_early_records.read(&bad_mac_reader, from_client, corrupted_early_wire);
    _test_case.assert(errorcode_t::success != bad_mac_ret, __FUNCTION__, "abort when an accepted 0-RTT record fails AEAD authentication");
    _test_case.assert(0 == corrupted_early_records.size(), __FUNCTION__, "do not deliver unauthenticated accepted early data");
    size_t fatal_bad_record_mac_count = test_count_fatal_alert(bad_mac_reader, from_client, tls_alertdesc_t::bad_record_mac);
    _test_case.assert(1 == fatal_bad_record_mac_count, __FUNCTION__, "send exactly one fatal bad_record_mac for failed accepted early-data authentication");

    tls_session server_overflow_reader;
    server_overflow_reader.set_type(session_type_t::tls);
    auto& server_overflow_protection = server_overflow_reader.get_tls_protection();
    server_overflow_protection.set_tls_version(tls1_3);
    server_overflow_protection.set_cipher_suite(0x1301);
    server_overflow_protection.set_flow(tls_flow_t::zero_rtt);
    server_overflow_protection.get_secrets().assign(tls_secret_t::c_e_traffic_key, binary_t(16, 0x11));
    server_overflow_protection.get_secrets().assign(tls_secret_t::c_e_traffic_iv, binary_t(12, 0x22));
    server_overflow_reader.update_session_status(session_status_client_hello);
    server_overflow_reader.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    server_overflow_reader.get_session_info(from_client).begin_protection();
    server_overflow_reader.get_keyvalue().set(session_server_psk_selected_identity, 0);
    auto& server_overflow_state = server_overflow_reader.get_session_info(from_server).get_keyvalue();
    server_overflow_state.set(session_early_data_offered, 1);
    server_overflow_state.set(session_early_data_accepted, 1);
    server_overflow_state.set(session_early_data_limit, 2);
    tls_records server_overflow_records;
    ret = server_overflow_records.read(&server_overflow_reader, from_client, accepted_wire);
    _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "reject accepted early data that exceeds the ticket allowance");
    _test_case.assert(server_overflow_reader.has_alert(from_client, tls_alertlevel_t::fatal), __FUNCTION__, "raise a fatal alert for excess early-data bytes");
    size_t early_data_overflow_alert_count = test_count_fatal_alert(server_overflow_reader, from_client, tls_alertdesc_t::unexpected_message);
    _test_case.assert(1 == early_data_overflow_alert_count, __FUNCTION__,
                      "report exactly one fatal unexpected_message for accepted early data beyond max_early_data_size");

    tls_session overflow_session;
    prepare_client(overflow_session, 2);
    tls_record_application_data overflow_record(&overflow_session);
    overflow_record.set_binary(binary_t{0x01, 0x02, 0x03});
    binary_t overflow_wire;
    ret = overflow_record.write(from_client, overflow_wire);
    _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "reject early data that exceeds max_early_data_size");
    _test_case.assert(overflow_wire.empty(), __FUNCTION__, "do not emit an over-limit 0-RTT record");
    _test_case.assert(0 == overflow_session.get_session_info(from_server).get_keyvalue().get(session_early_data_sent), __FUNCTION__,
                      "do not advance the sent-byte counter after an over-limit write");

    tls_session no_offer_session;
    prepare_client(no_offer_session, 4);
    no_offer_session.get_session_info(from_server).get_keyvalue().set(session_early_data_offered, 0);
    tls_record_application_data no_offer_record(&no_offer_session);
    no_offer_record.set_binary(binary_t{0x01});
    binary_t no_offer_wire;
    ret = no_offer_record.write(from_client, no_offer_wire);
    _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "reject 0-RTT writes when ClientHello did not offer early_data");
    _test_case.assert(no_offer_wire.empty(), __FUNCTION__, "do not emit early data without the extension");
}

void test_tls13_early_data_extension_controls_client_protection() {
    // Scenario under test: only an actual TLS 1.3 early_data offer activates client-direction 0-RTT protection.
    // Action: schedule ClientHello with and without early_data while the session is in the zero-RTT flow.
    // Expected: activate protection and reset the client record sequence only when early_data is offered.
    _test_case.begin("TLS 1.3 early_data extension controls client-direction protection");

    tls_session offered_session;
    offered_session.set_type(session_type_t::tls);
    offered_session.get_tls_protection().set_tls_version(tls1_3);
    offered_session.get_tls_protection().set_flow(tls_flow_t::zero_rtt);
    offered_session.get_session_info(from_server).get_keyvalue().set(session_early_data_limit, 4096);
    offered_session.set_recordno(from_client, 9);

    tls_handshake_client_hello offered_client_hello(&offered_session);
    offered_client_hello.get_extensions().add(new tls_extension_early_data(&offered_client_hello));
    offered_client_hello.run_scheduled(from_client);

    _test_case.assert(offered_session.get_session_info(from_client).apply_protection(), __FUNCTION__, "activate client-direction protection for offered early data");
    _test_case.assert(false == offered_session.get_session_info(from_server).apply_protection(), __FUNCTION__,
                      "do not activate server-direction protection for client early data");
    _test_case.assert(0 == offered_session.get_recordno(from_client), __FUNCTION__, "reset client early-data record number");

    tls_session omitted_session;
    omitted_session.set_type(session_type_t::tls);
    omitted_session.get_tls_protection().set_tls_version(tls1_3);
    omitted_session.get_tls_protection().set_flow(tls_flow_t::zero_rtt);

    tls_handshake_client_hello omitted_client_hello(&omitted_session);
    omitted_client_hello.run_scheduled(from_client);
    _test_case.assert(false == omitted_session.get_session_info(from_client).apply_protection(), __FUNCTION__,
                      "do not activate early-data protection without early_data extension");
}
