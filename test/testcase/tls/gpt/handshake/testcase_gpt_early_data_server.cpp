/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_early_data_server.cpp
 * @author GPT
 * @desc   TLS 1.3 server-side early-data offer, acceptance, and EncryptedExtensions scenarios.
 */

#include "testcase_gpt_common.hpp"

static void test_prepare_ee_after_final_server_hello(tls_session& session) {
    session.update_session_status(session_status_client_hello);
    session.update_session_status(session_status_server_hello);
    session.get_session_info(from_client).set_status(tls_handshake_type_t::server_hello);
    session.get_session_info(from_server).set_status(tls_handshake_type_t::server_hello);
}

void test_tls13_encrypted_extensions_failure_after_hrr_disables_client_protection() {
    // Scenario under test: a fatal EncryptedExtensions error after HRR retires any residual client protection.
    // Action: process an invalid EncryptedExtensions message after HRR with client-direction protection active.
    // Expected: reset_session_status() may clear HRR flow, but rollback must still reset the client direction.
    _test_case.begin("TLS 1.3 EncryptedExtensions failure after HRR disables client protection");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    protection.set_flow(tls_flow_t::hello_retry_request);
    session.update_session_status(session_status_hello_retry_request);
    session.get_session_info(from_client).begin_protection();

    auto& secrets = protection.get_secrets();
    secrets.assign(tls_secret_t::resumption_early, binary_t(32, 0x11));
    secrets.assign(tls_secret_t::resumption_binder_hash, binary_t(32, 0x22));
    secrets.assign(tls_secret_t::resumption_binder_key, binary_t(32, 0x33));
    secrets.assign(tls_secret_t::resumption_finished_key, binary_t(32, 0x44));
    secrets.assign(tls_secret_t::resumption_finished, binary_t(32, 0x55));
    secrets.assign(tls_secret_t::c_e_traffic, binary_t(32, 0x66));
    secrets.assign(tls_secret_t::e_exp_master, binary_t(32, 0x77));
    secrets.assign(tls_secret_t::c_e_traffic_key, binary_t(16, 0x88));
    secrets.assign(tls_secret_t::c_e_traffic_iv, binary_t(12, 0x99));

    // An early_data indication is invalid here: HRR has already rejected 0-RTT
    // and the final ServerHello has not yet completed the retry.
    binary_t wire = {static_cast<byte_t>(tls_handshake_type_t::encrypted_extensions), 0x00, 0x00, 0x06, 0x00, 0x04, 0x00, 0x2a, 0x00, 0x00};
    tls_handshake_encrypted_extensions encrypted_extensions(&session);
    size_t pos = 0;
    return_t ret = encrypted_extensions.read(from_server, wire.data(), wire.size(), pos);

    size_t unexpected_message_count = test_count_fatal_alert(session, from_server, tls_alertdesc_t::unexpected_message);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject EncryptedExtensions before the final ServerHello after HRR");
    _test_case.assert(1 == unexpected_message_count, __FUNCTION__, "report exactly one fatal unexpected_message for EncryptedExtensions after HRR");
    _test_case.assert(tls_flow_t::one_rtt == protection.get_flow(), __FUNCTION__, "clear HRR flow after fatal EncryptedExtensions failure");
    _test_case.assert(false == session.get_session_info(from_client).apply_protection(), __FUNCTION__, "disable residual client-direction protection after HRR failure");
    _test_case.assert(secrets.get(tls_secret_t::resumption_early).empty(), __FUNCTION__, "clear the provisional PSK Early Secret after EncryptedExtensions failure");
    _test_case.assert(secrets.get(tls_secret_t::resumption_binder_hash).empty(), __FUNCTION__, "clear the provisional binder hash after EncryptedExtensions failure");
    _test_case.assert(secrets.get(tls_secret_t::resumption_binder_key).empty(), __FUNCTION__, "clear the provisional binder key after EncryptedExtensions failure");
    _test_case.assert(secrets.get(tls_secret_t::resumption_finished_key).empty(), __FUNCTION__,
                      "clear the provisional binder Finished key after EncryptedExtensions failure");
    _test_case.assert(secrets.get(tls_secret_t::resumption_finished).empty(), __FUNCTION__,
                      "clear the provisional binder Finished value after EncryptedExtensions failure");
    _test_case.assert(secrets.get(tls_secret_t::c_e_traffic).empty(), __FUNCTION__, "clear the client early traffic secret after EncryptedExtensions failure");
    _test_case.assert(secrets.get(tls_secret_t::e_exp_master).empty(), __FUNCTION__, "clear the early exporter master secret after EncryptedExtensions failure");
    _test_case.assert(secrets.get(tls_secret_t::c_e_traffic_key).empty(), __FUNCTION__, "clear the client early traffic key after EncryptedExtensions failure");
    _test_case.assert(secrets.get(tls_secret_t::c_e_traffic_iv).empty(), __FUNCTION__, "clear the client early traffic IV after EncryptedExtensions failure");
}

void test_tls13_encrypted_extensions_failure_clears_selected_psk_state() {
    // Scenario under test: invalid EncryptedExtensions after final ServerHello must retire the selected PSK state.
    // Action: inject an invalid EncryptedExtensions message after PSK selection and inspect retained state.
    // Expected: clear the peer-selected identity and ticket snapshots while retaining installed handshake keys for the fatal alert.
    _test_case.begin("TLS 1.3 EncryptedExtensions failure clears selected PSK state");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    protection.set_flow(tls_flow_t::zero_rtt);

    tls13_resumption_ticket ticket;
    ticket.identity = binary_t(1, 0x01);
    ticket.psk = binary_t(32, 0x11);
    ticket.version = tls1_3;
    ticket.cipher_suite = 0x1301;
    ticket.max_early_data_size = 4096;
    session.set_offered_resumption_tickets(std::vector<tls13_resumption_ticket>{ticket});
    session.set_early_data_ticket(ticket);
    session.get_keyvalue().set(session_server_psk_selected_identity, 1);
    session.get_keyvalue().set(session_server_psk_key_exchange_mode, 1);
    session.get_keyvalue().set(session_server_psk_ticket_cipher_suite, 0x1301);

    auto& early_data_state = session.get_session_info(from_server).get_keyvalue();
    early_data_state.set(session_early_data_offered, 1);
    early_data_state.set(session_early_data_limit, 4096);

    auto& secrets = protection.get_secrets();
    secrets.assign(tls_secret_t::resumption_early, binary_t(32, 0x22));
    secrets.assign(tls_secret_t::resumption_binder_hash, binary_t(32, 0x33));
    secrets.assign(tls_secret_t::resumption_binder_key, binary_t(32, 0x44));
    secrets.assign(tls_secret_t::resumption_finished_key, binary_t(32, 0x55));
    secrets.assign(tls_secret_t::resumption_finished, binary_t(32, 0x66));
    secrets.assign(tls_secret_t::c_e_traffic, binary_t(32, 0x77));
    secrets.assign(tls_secret_t::e_exp_master, binary_t(32, 0x88));
    secrets.assign(tls_secret_t::c_e_traffic_key, binary_t(16, 0x99));
    secrets.assign(tls_secret_t::c_e_traffic_iv, binary_t(12, 0xaa));
    secrets.assign(tls_secret_t::c_hs_traffic, binary_t(32, 0xbb));

    test_prepare_ee_after_final_server_hello(session);
    session.get_session_info(from_client).begin_protection();
    session.set_recordno(from_client, 7);

    // Identity one cannot be used when the server accepts early data.
    binary_t wire = {static_cast<byte_t>(tls_handshake_type_t::encrypted_extensions), 0x00, 0x00, 0x06, 0x00, 0x04, 0x00, 0x2a, 0x00, 0x00};
    tls_handshake_encrypted_extensions encrypted_extensions(&session);
    size_t pos = 0;
    return_t ret = encrypted_extensions.read(from_server, wire.data(), wire.size(), pos);

    size_t illegal_parameter_count = test_count_fatal_alert(session, from_server, tls_alertdesc_t::illegal_parameter);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject early_data acceptance for selected identity one");
    _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "report exactly one fatal illegal_parameter");
    _test_case.assert(0xffff == session.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                      "clear the selected PSK identity after EncryptedExtensions failure");
    _test_case.assert(0xffff == session.get_keyvalue().get(session_server_psk_key_exchange_mode), __FUNCTION__,
                      "clear the selected PSK key-exchange mode after EncryptedExtensions failure");
    _test_case.assert(0 == session.get_keyvalue().get(session_server_psk_ticket_cipher_suite), __FUNCTION__,
                      "clear the selected PSK ticket cipher suite after EncryptedExtensions failure");
    _test_case.assert(session.get_offered_resumption_tickets().empty(), __FUNCTION__, "clear the offered-ticket snapshot after EncryptedExtensions failure");
    _test_case.assert(session.get_early_data_ticket().identity.empty(), __FUNCTION__, "clear the early-data ticket snapshot after EncryptedExtensions failure");
    _test_case.assert(secrets.get(tls_secret_t::resumption_early).empty(), __FUNCTION__, "clear the rejected PSK Early Secret");
    _test_case.assert(secrets.get(tls_secret_t::c_e_traffic).empty(), __FUNCTION__, "clear the early traffic secret");
    _test_case.assert(false == secrets.get(tls_secret_t::c_hs_traffic).empty(), __FUNCTION__, "preserve the installed client handshake secret for the fatal alert");
    _test_case.assert(true == session.get_session_info(from_client).apply_protection(), __FUNCTION__, "retain client handshake protection after final ServerHello");
    _test_case.assert(0 == session.get_recordno(from_client), __FUNCTION__, "reset the client record sequence for handshake protection");
}

void test_tls13_server_rejects_early_data_for_nonzero_selected_identity() {
    // Scenario under test: TLS 1.3 server early-data acceptance requires selected_identity zero.
    // Action: offer early data with a nonzero selected_identity and process the acceptance signal.
    // Expected: reject server early-data acceptance when selected_identity is not zero.
    _test_case.begin("TLS 1.3 server early-data acceptance requires selected_identity zero");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    protection.set_flow(tls_flow_t::zero_rtt);
    protection.reset_transcript_hash(&session);
    test_prepare_ee_after_final_server_hello(session);
    session.get_keyvalue().set(session_server_psk_selected_identity, 1);

    // EncryptedExtensions containing an empty early_data extension.
    const binary_t wire = {0x08, 0x00, 0x00, 0x06, 0x00, 0x04, 0x00, 0x2a, 0x00, 0x00};
    tls_handshake_encrypted_extensions encrypted_extensions(&session);
    size_t pos = 0;
    return_t ret = encrypted_extensions.read(from_server, wire.data(), wire.size(), pos);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject server early-data acceptance when selected_identity is not zero");
    _test_case.assert(wire.size() == pos, __FUNCTION__, "parse the complete EncryptedExtensions before rejecting the early-data PSK rule");

    size_t illegal_parameter_count = test_count_fatal_alert(session, from_server, tls_alertdesc_t::illegal_parameter);
    _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "queue one fatal illegal_parameter alert");

    tls_session unsolicited_session;
    unsolicited_session.set_type(session_type_t::tls);
    auto& unsolicited_protection = unsolicited_session.get_tls_protection();
    unsolicited_protection.set_tls_version(tls1_3);
    unsolicited_protection.set_cipher_suite(0x1301);
    unsolicited_protection.set_flow(tls_flow_t::zero_rtt);
    unsolicited_protection.reset_transcript_hash(&unsolicited_session);
    test_prepare_ee_after_final_server_hello(unsolicited_session);
    unsolicited_session.get_keyvalue().set(session_server_psk_selected_identity, 0);
    tls_handshake_encrypted_extensions unsolicited_encrypted_extensions(&unsolicited_session);
    size_t unsolicited_pos = 0;
    ret = unsolicited_encrypted_extensions.read(from_server, wire.data(), wire.size(), unsolicited_pos);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject early-data acceptance when ClientHello did not offer early_data");
}

void test_tls13_server_requires_early_data_ticket_permission() {
    // Scenario under test: TLS 1.3 server advertises early-data acceptance only for an eligible ticket.
    // Action: serialize early_data extension filtering after HelloRetryRequest.
    // Expected: emit early_data only when the selected ticket and ClientHello permit 0-RTT.
    _test_case.begin("TLS 1.3 server advertises early-data acceptance only for an eligible ticket");

    auto verify_server_acceptance = [](uint16 selected_identity, uint64 early_data_limit, uint64 early_data_offered, uint16 negotiated_suite, uint16 ticket_suite,
                                       uint16 ticket_version, const binary_t& ticket_alpn, const binary_t& negotiated_alpn, bool expect_success,
                                       const char* description) {
        tls_session session;
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(negotiated_suite);
        protection.set_flow(tls_flow_t::zero_rtt);
        protection.reset_transcript_hash(&session);
        session.set_recordno(from_client, 7);
        session.get_keyvalue().set(session_server_psk_selected_identity, selected_identity);
        session.get_keyvalue().set(session_server_psk_ticket_cipher_suite, ticket_suite);
        auto& early_state = session.get_session_info(from_server).get_keyvalue();
        early_state.set(session_early_data_offered, early_data_offered);
        early_state.set(session_early_data_limit, early_data_limit);
        tls13_resumption_ticket early_ticket;
        early_ticket.identity = binary_t{0x01};
        early_ticket.version = ticket_version;
        early_ticket.cipher_suite = ticket_suite;
        early_ticket.alpn = ticket_alpn;
        early_ticket.max_early_data_size = static_cast<uint32>(early_data_limit);
        session.set_early_data_ticket(early_ticket);

        tls_handshake_encrypted_extensions encrypted_extensions(&session);
        if ((false == negotiated_alpn.empty())) {
            auto alpn = new tls_extension_alpn(&encrypted_extensions);
            alpn->set_protocols(negotiated_alpn);
            encrypted_extensions.get_extensions().add(alpn);
        }
        encrypted_extensions.get_extensions().add(new tls_extension_early_data(&encrypted_extensions));
        binary_t wire;
        return_t ret = encrypted_extensions.write(from_server, wire);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, description);
        bool early_data_emitted = false;
        for (size_t i = 0; i + 3 < wire.size(); ++i) {
            if ((0x00 == wire[i]) && (0x2a == wire[i + 1]) && (0x00 == wire[i + 2]) && (0x00 == wire[i + 3])) {
                early_data_emitted = true;
                break;
            }
        }
        _test_case.assert(expect_success == early_data_emitted, __FUNCTION__, "emit early_data only when the selected ticket and ClientHello permit 0-RTT");
        _test_case.assert(expect_success ? (tls_flow_t::zero_rtt == protection.get_flow()) : (tls_flow_t::one_rtt == protection.get_flow()), __FUNCTION__,
                          "retain early traffic keys only when the server accepts early data");
        _test_case.assert(expect_success ? (1 == early_state.get(session_early_data_accepted)) : (0 == early_state.get(session_early_data_accepted)), __FUNCTION__,
                          "record the EncryptedExtensions acceptance decision");
        _test_case.assert(expect_success ? (7 == session.get_recordno(from_client)) : (0 == session.get_recordno(from_client)), __FUNCTION__,
                          "reset the client record sequence only when switching away from early traffic keys");
    };

    const binary_t alpn_h2{0x02, 'h', '2'};
    const binary_t alpn_h3{0x02, 'h', '3'};
    const uint16 tls13_version = static_cast<uint16>(tls1_3);
    verify_server_acceptance(0, 4096, 1, 0x1301, 0x1301, tls13_version, binary_t(), binary_t(), true,
                             "accept early data for identity zero with matching version, cipher suite, ALPN and ticket allowance");
    verify_server_acceptance(0, 0, 1, 0x1301, 0x1301, tls13_version, binary_t(), binary_t(), false, "do not accept early data when the selected ticket has no allowance");
    verify_server_acceptance(0, 4096, 0, 0x1301, 0x1301, tls13_version, binary_t(), binary_t(), false,
                             "do not accept early data when ClientHello omitted the early_data extension");
    verify_server_acceptance(1, 4096, 1, 0x1301, 0x1301, tls13_version, binary_t(), binary_t(), false,
                             "do not accept early data when the selected PSK identity is not zero");
    verify_server_acceptance(0xffff, 4096, 1, 0x1301, 0x1301, tls13_version, binary_t(), binary_t(), false, "do not accept early data when no PSK identity was selected");
    verify_server_acceptance(0, 4096, 1, 0x1303, 0x1301, tls13_version, binary_t(), binary_t(), false,
                             "do not accept early data when the negotiated cipher suite differs from the ticket suite");
    verify_server_acceptance(0, 4096, 1, 0x1301, 0x1301, static_cast<uint16>(tls1_2), binary_t(), binary_t(), false,
                             "do not accept early data when the ticket was established under a different TLS version");
    verify_server_acceptance(0, 4096, 1, 0x1301, 0x1301, tls13_version, alpn_h2, alpn_h3, false,
                             "do not accept early data when the negotiated ALPN differs from the ticket ALPN");
    verify_server_acceptance(0, 4096, 1, 0x1301, 0x1301, tls13_version, alpn_h2, alpn_h2, true, "accept early data when the negotiated ALPN matches the ticket ALPN");

    tls_session hrr_session;
    hrr_session.set_type(session_type_t::tls);
    auto& hrr_protection = hrr_session.get_tls_protection();
    hrr_protection.set_tls_version(tls1_3);
    hrr_protection.set_cipher_suite(0x1301);
    hrr_protection.set_flow(tls_flow_t::hello_retry_request);
    const binary_t hrr_resumption_secret(32, 0x5a);
    hrr_protection.get_secrets().assign(tls_secret_t::resumption_early, hrr_resumption_secret);
    hrr_session.get_keyvalue().set(session_server_psk_selected_identity, 0);
    hrr_session.get_keyvalue().set(session_server_psk_ticket_cipher_suite, 0x1301);
    auto& hrr_early_state = hrr_session.get_session_info(from_server).get_keyvalue();
    hrr_early_state.set(session_early_data_offered, 1);
    hrr_early_state.set(session_early_data_limit, 4096);
    tls13_resumption_ticket hrr_ticket;
    hrr_ticket.identity = binary_t{0x01};
    hrr_ticket.version = tls13_version;
    hrr_ticket.cipher_suite = 0x1301;
    hrr_ticket.alpn = alpn_h2;
    hrr_ticket.max_early_data_size = 4096;
    hrr_session.set_early_data_ticket(hrr_ticket);
    tls_handshake_encrypted_extensions hrr_ee(&hrr_session);
    hrr_ee.get_extensions().add(new tls_extension_early_data(&hrr_ee));
    binary_t hrr_wire;
    return_t hrr_ret = hrr_ee.get_extensions().write(from_server, hrr_wire);
    _test_case.test(hrr_ret, __FUNCTION__, "serialize early_data extension filtering after HelloRetryRequest");
    bool hrr_early_data_emitted = false;
    for (size_t i = 0; i + 3 < hrr_wire.size(); ++i) {
        if ((0x00 == hrr_wire[i]) && (0x2a == hrr_wire[i + 1]) && (0x00 == hrr_wire[i + 2]) && (0x00 == hrr_wire[i + 3])) {
            hrr_early_data_emitted = true;
            break;
        }
    }
    _test_case.assert(false == hrr_early_data_emitted, __FUNCTION__, "never accept early_data after HelloRetryRequest");
    _test_case.assert(0 == hrr_session.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                      "retain the selected PSK identity for the post-HRR 1-RTT handshake");
    _test_case.assert(hrr_resumption_secret == hrr_protection.get_secrets().get(tls_secret_t::resumption_early), __FUNCTION__,
                      "retain the compatible PSK secret even though early data is rejected");
    _test_case.assert(0 == hrr_early_state.get(session_early_data_accepted), __FUNCTION__, "do not mark early data accepted when HRR requires a second ClientHello");
    _test_case.assert(tls_flow_t::hello_retry_request == hrr_protection.get_flow(), __FUNCTION__,
                      "preserve the HRR transcript flow while suppressing early-data acceptance");
}

void test_tls13_server_records_early_data_offer_during_extension_parse() {
    // Scenario under test: TLS 1.3 server records early_data before parsing the final PSK extension.
    // Action: parse the ClientHello early_data extension.
    // Expected: record the offer before the following pre_shared_key extension is processed.
    _test_case.begin("TLS 1.3 server records early_data before parsing the final PSK extension");

    tls_session session;
    session.set_type(session_type_t::tls);
    session.get_tls_protection().set_tls_version(tls1_3);
    session.get_tls_protection().set_flow(tls_flow_t::zero_rtt);
    tls_handshake_client_hello client_hello(&session);

    binary_t early_data_extension{0x00, 0x2a, 0x00, 0x00};
    size_t pos = 0;
    return_t ret = client_hello.get_extensions().read(&client_hello, from_client, early_data_extension.data(), early_data_extension.size(), pos);
    _test_case.test(ret, __FUNCTION__, "parse the ClientHello early_data extension");
    _test_case.assert(1 == session.get_session_info(from_server).get_keyvalue().get(session_early_data_offered), __FUNCTION__,
                      "record the offer before the following pre_shared_key extension is processed");
    _test_case.assert(session.get_early_data_discard_limit() == session.get_session_info(from_server).get_keyvalue().get(session_early_data_discard_limit), __FUNCTION__,
                      "initialize the independent discard budget even before a PSK extension is parsed");

    tls_session duplicate_session;
    duplicate_session.set_type(session_type_t::tls);
    duplicate_session.update_session_status(session_status_client_hello);
    tls_handshake_client_hello duplicate_client_hello(&duplicate_session);
    const binary_t duplicate_early_data_extensions{0x00, 0x2a, 0x00, 0x00, 0x00, 0x2a, 0x00, 0x00};
    size_t duplicate_pos = 0;
    ret = duplicate_client_hello.get_extensions().read(&duplicate_client_hello, from_client, duplicate_early_data_extensions.data(),
                                                       duplicate_early_data_extensions.size(), duplicate_pos);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a duplicate early_data extension in ClientHello");
    _test_case.assert(4 == duplicate_pos, __FUNCTION__, "reject the duplicate before parsing its body or mutating extension state");
    _test_case.assert(0 == duplicate_session.get_session_status(), __FUNCTION__, "reset the handshake after a duplicate extension");
    size_t duplicate_illegal_parameter_count = test_count_fatal_alert(duplicate_session, from_client, tls_alertdesc_t::illegal_parameter);
    _test_case.assert(1 == duplicate_illegal_parameter_count, __FUNCTION__, "queue exactly one fatal illegal_parameter for duplicate extensions");

    tls_session ee_session;
    ee_session.set_type(session_type_t::tls);
    tls_handshake_encrypted_extensions encrypted_extensions(&ee_session);
    size_t ee_pos = 0;
    ret = encrypted_extensions.get_extensions().read(&encrypted_extensions, from_server, early_data_extension.data(), early_data_extension.size(), ee_pos);
    _test_case.test(ret, __FUNCTION__, "parse the empty EncryptedExtensions early_data body");

    {
        tls_session ticket_session;
        ticket_session.set_type(session_type_t::tls);
        tls_handshake_new_session_ticket ticket_handshake(&ticket_session);
        const binary_t valid_ticket_early_data{0x00, 0x2a, 0x00, 0x04, 0x00, 0x00, 0x10, 0x00};
        size_t ticket_pos = 0;
        ret = ticket_handshake.get_extensions().read(&ticket_handshake, from_server, valid_ticket_early_data.data(), valid_ticket_early_data.size(), ticket_pos);
        _test_case.test(ret, __FUNCTION__, "parse NewSessionTicket early_data max_early_data_size");
        auto ticket_extension = static_cast<tls_extension_early_data*>(ticket_handshake.get_extensions().get(tls_extension_type_t::early_data));
        _test_case.assert(ticket_extension && (4096 == ticket_extension->get_max_early_data_size()), __FUNCTION__,
                          "retain the exact NewSessionTicket early-data allowance");
    }

    {
        tls_session ticket_session;
        ticket_session.set_type(session_type_t::tls);
        tls_handshake_new_session_ticket ticket_handshake(&ticket_session);
        const binary_t truncated_ticket_early_data{0x00, 0x2a, 0x00, 0x03, 0x00, 0x00, 0x10};
        size_t ticket_pos = 0;
        ret = ticket_handshake.get_extensions().read(&ticket_handshake, from_server, truncated_ticket_early_data.data(), truncated_ticket_early_data.size(), ticket_pos);
        _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject a truncated NewSessionTicket early_data allowance");
    }

    {
        tls_session ticket_session;
        ticket_session.set_type(session_type_t::tls);
        tls_handshake_new_session_ticket ticket_handshake(&ticket_session);
        const binary_t oversized_ticket_early_data{0x00, 0x2a, 0x00, 0x05, 0x00, 0x00, 0x10, 0x00, 0x00};
        size_t ticket_pos = 0;
        ret = ticket_handshake.get_extensions().read(&ticket_handshake, from_server, oversized_ticket_early_data.data(), oversized_ticket_early_data.size(), ticket_pos);
        _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject trailing bytes after NewSessionTicket early_data allowance");
    }

    const binary_t malformed_early_data_extension{0x00, 0x2a, 0x00, 0x01, 0x00};
    tls_session malformed_client_session;
    malformed_client_session.set_type(session_type_t::tls);
    malformed_client_session.update_session_status(session_status_client_hello);
    tls_handshake_client_hello malformed_client_hello(&malformed_client_session);
    size_t malformed_pos = 0;
    ret = malformed_client_hello.get_extensions().read(&malformed_client_hello, from_client, malformed_early_data_extension.data(), malformed_early_data_extension.size(),
                                                       malformed_pos);
    _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject a non-empty ClientHello early_data body");
    _test_case.assert(0 == malformed_client_session.get_session_status(), __FUNCTION__, "reset handshake state after malformed ClientHello early_data");
    _test_case.assert(0 == malformed_client_session.get_session_info(from_server).get_keyvalue().get(session_early_data_offered), __FUNCTION__,
                      "do not commit the early-data offer before validating its empty body");
    size_t malformed_client_decode_error_count = test_count_fatal_alert(malformed_client_session, from_client, tls_alertdesc_t::decode_error);
    _test_case.assert(1 == malformed_client_decode_error_count, __FUNCTION__, "queue exactly one fatal decode_error for malformed ClientHello early_data");

    tls_session malformed_ee_session;
    malformed_ee_session.set_type(session_type_t::tls);
    malformed_ee_session.update_session_status(session_status_client_hello);
    tls_handshake_encrypted_extensions malformed_ee(&malformed_ee_session);
    size_t malformed_ee_pos = 0;
    ret = malformed_ee.get_extensions().read(&malformed_ee, from_server, malformed_early_data_extension.data(), malformed_early_data_extension.size(), malformed_ee_pos);
    _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject a non-empty EncryptedExtensions early_data body");
    _test_case.assert(0 == malformed_ee_session.get_session_status(), __FUNCTION__, "reset handshake state after malformed EncryptedExtensions early_data");
    size_t malformed_ee_decode_error_count = test_count_fatal_alert(malformed_ee_session, from_server, tls_alertdesc_t::decode_error);
    _test_case.assert(1 == malformed_ee_decode_error_count, __FUNCTION__, "queue exactly one fatal decode_error for malformed EncryptedExtensions early_data");

    tls_session hrr_session;
    hrr_session.set_type(session_type_t::tls);
    hrr_session.get_tls_protection().set_tls_version(tls1_3);
    hrr_session.get_tls_protection().set_flow(tls_flow_t::hello_retry_request);
    tls_handshake_client_hello client_hello2(&hrr_session);
    size_t hrr_pos = 0;
    ret = client_hello2.get_extensions().read(&client_hello2, from_client, early_data_extension.data(), early_data_extension.size(), hrr_pos);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject early_data in ClientHello2 after HRR");
    _test_case.assert(hrr_session.has_alert(from_client, tls_alertlevel_t::fatal), __FUNCTION__, "raise a fatal illegal_parameter alert for early_data in ClientHello2");

    {
        tls_session invalid_session;
        invalid_session.set_type(session_type_t::tls);
        invalid_session.get_tls_protection().set_flow(tls_flow_t::zero_rtt);
        invalid_session.get_session_info(from_server).get_keyvalue().set(session_early_data_limit, 4096);
        tls_handshake_client_hello invalid_handshake(&invalid_session);
        tls_extension_early_data invalid_extension(&invalid_handshake);
        binary_t invalid_wire;
        ret = invalid_extension.write(from_client, invalid_wire);
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "prevent direct client serialization of early_data without a pre_shared_key extension");
        _test_case.assert(invalid_wire.empty(), __FUNCTION__, "emit no bytes for a direct early_data write without PSK");
    }

    {
        tls_session invalid_session;
        invalid_session.set_type(session_type_t::tls);
        tls_handshake_server_hello invalid_handshake(&invalid_session);
        size_t invalid_pos = 0;
        ret = invalid_handshake.get_extensions().read(&invalid_handshake, from_server, early_data_extension.data(), early_data_extension.size(), invalid_pos);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject early_data in ServerHello");
        size_t illegal_parameter_count = test_count_fatal_alert(invalid_session, from_server, tls_alertdesc_t::illegal_parameter);
        _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "raise exactly one fatal illegal_parameter for early_data in ServerHello");
    }

    {
        tls_session invalid_session;
        invalid_session.set_type(session_type_t::tls);
        tls_handshake_client_hello invalid_handshake(&invalid_session);
        size_t invalid_pos = 0;
        ret = invalid_handshake.get_extensions().read(&invalid_handshake, from_server, early_data_extension.data(), early_data_extension.size(), invalid_pos);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject server-sent early_data in ClientHello");
        size_t illegal_parameter_count = test_count_fatal_alert(invalid_session, from_server, tls_alertdesc_t::illegal_parameter);
        _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "raise exactly one fatal illegal_parameter for server-sent ClientHello early_data");
    }

    {
        tls_session invalid_session;
        invalid_session.set_type(session_type_t::tls);
        tls_handshake_encrypted_extensions invalid_handshake(&invalid_session);
        tls_extension_early_data invalid_extension(&invalid_handshake);
        binary_t invalid_wire;
        ret = invalid_extension.write(from_client, invalid_wire);
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "prevent client-side serialization of EncryptedExtensions early_data");
        _test_case.assert(invalid_wire.empty(), __FUNCTION__, "emit no bytes for early_data in the wrong direction");
    }

    {
        tls_session invalid_session;
        invalid_session.set_type(session_type_t::tls);
        tls_handshake_encrypted_extensions invalid_handshake(&invalid_session);
        tls_extension_early_data invalid_extension(&invalid_handshake);
        binary_t invalid_wire;
        ret = invalid_extension.write(from_server, invalid_wire);
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__,
                          "prevent direct server serialization of EncryptedExtensions early_data without an eligible identity-zero PSK");
        _test_case.assert(invalid_wire.empty(), __FUNCTION__, "emit no bytes for an ineligible direct server early_data write");
    }
}

void test_tls13_server_requires_consistent_early_data_acceptance_signal() {
    // Scenario under test: TLS 1.3 server acceptance state matches the serialized EncryptedExtensions early_data signal.
    // Action: write EncryptedExtensions while declining an ineligible early-data offer.
    // Expected: still emit EncryptedExtensions after declining early data.
    _test_case.begin("TLS 1.3 server acceptance state matches the serialized EncryptedExtensions early_data signal");

    auto prepare_server = [](tls_session& session, bool eligible) -> void {
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        protection.set_flow(tls_flow_t::zero_rtt);
        protection.reset_transcript_hash(&session);
        session.update_session_status(session_status_server_hello);
        session.get_keyvalue().set(session_server_psk_selected_identity, 0);
        session.get_keyvalue().set(session_server_psk_ticket_cipher_suite, 0x1301);

        tls13_resumption_ticket ticket;
        ticket.identity = binary_t{0x01};
        ticket.version = tls1_3;
        ticket.cipher_suite = 0x1301;
        ticket.max_early_data_size = 1024;
        session.set_early_data_ticket(ticket);

        auto& early_state = session.get_session_info(from_server).get_keyvalue();
        early_state.set(session_early_data_offered, 1);
        // Acceptance is an outcome of successfully writing the EE signal,
        // not an input flag that must already be set by the caller.
        early_state.set(session_early_data_accepted, 0);
        early_state.set(session_early_data_limit, eligible ? 1024 : 0);
    };

    tls_session unapproved_session;
    prepare_server(unapproved_session, false);
    tls_handshake_encrypted_extensions unapproved_ee(&unapproved_session);
    unapproved_ee.get_extensions().add(new tls_extension_early_data(&unapproved_ee));
    binary_t unapproved_wire;
    return_t ret = unapproved_ee.write(from_server, unapproved_wire);
    _test_case.test(ret, __FUNCTION__, "write EncryptedExtensions while declining an ineligible early-data offer");
    _test_case.assert(false == unapproved_wire.empty(), __FUNCTION__, "still emit EncryptedExtensions after declining early data");
    bool unapproved_early_data_emitted = false;
    for (size_t i = 0; i + 3 < unapproved_wire.size(); ++i) {
        if ((0x00 == unapproved_wire[i]) && (0x2a == unapproved_wire[i + 1]) && (0x00 == unapproved_wire[i + 2]) && (0x00 == unapproved_wire[i + 3])) {
            unapproved_early_data_emitted = true;
            break;
        }
    }
    _test_case.assert(false == unapproved_early_data_emitted, __FUNCTION__, "omit early_data for an ineligible ticket");
    _test_case.assert(tls_flow_t::one_rtt == unapproved_session.get_tls_protection().get_flow(), __FUNCTION__,
                      "switch to handshake traffic keys after declining early data");
    _test_case.assert(0 == unapproved_session.get_session_info(from_server).get_keyvalue().get(session_early_data_accepted), __FUNCTION__,
                      "do not record acceptance when the extension is omitted");

    tls_session accepted_session;
    prepare_server(accepted_session, true);
    tls_handshake_encrypted_extensions accepted_ee(&accepted_session);
    accepted_ee.get_extensions().add(new tls_extension_early_data(&accepted_ee));
    binary_t accepted_wire;
    ret = accepted_ee.write(from_server, accepted_wire);
    _test_case.test(ret, __FUNCTION__, "serialize early_data for a valid offered ticket before recording acceptance");
    _test_case.assert(false == accepted_wire.empty(), __FUNCTION__, "emit the accepted early_data indication");
    _test_case.assert(tls_flow_t::zero_rtt == accepted_session.get_tls_protection().get_flow(), __FUNCTION__, "retain zero_rtt while the acceptance indication is sent");
    _test_case.assert(1 == accepted_session.get_session_info(from_server).get_keyvalue().get(session_early_data_accepted), __FUNCTION__,
                      "record acceptance after the EncryptedExtensions signal is serialized");

    tls_session direct_session;
    prepare_server(direct_session, true);
    tls_handshake_encrypted_extensions direct_ee(&direct_session);
    tls_extension_early_data direct_extension(&direct_ee);
    binary_t direct_wire;
    ret = direct_extension.write(from_server, direct_wire);
    _test_case.test(ret, __FUNCTION__, "directly serialize an eligible EncryptedExtensions early_data extension");
    _test_case.assert(false == direct_wire.empty(), __FUNCTION__, "emit the directly serialized early_data indication");
    _test_case.assert(1 == direct_session.get_session_info(from_server).get_keyvalue().get(session_early_data_accepted), __FUNCTION__,
                      "record acceptance after a direct EncryptedExtensions early_data write");

    tls_session failed_session;
    prepare_server(failed_session, true);
    auto failed_ticket = failed_session.get_early_data_ticket();
    failed_ticket.alpn = binary_t{0x02, 'h', '2'};
    failed_session.set_early_data_ticket(failed_ticket);
    const binary_t previous_alpn{0x02, 'h', '1'};
    failed_session.get_tls_protection().get_secrets().assign(tls_secret_t::alpn, previous_alpn);
    failed_session.get_session_info(from_server).get_keyvalue().set(session_record_size_limit, 4096);
    tls_handshake_encrypted_extensions failed_ee(&failed_session);
    auto failed_alpn = new tls_extension_alpn(&failed_ee);
    failed_alpn->set_protocols(failed_ticket.alpn);
    failed_ee.get_extensions().add(failed_alpn);
    auto failed_record_limit = new tls_extension_record_size_limit(&failed_ee);
    failed_record_limit->set_record_size_limit(2048);
    failed_ee.get_extensions().add(failed_record_limit);
    failed_ee.get_extensions().add(new tls_extension_early_data(&failed_ee));
    auto invalid_modes = new tls_extension_psk_key_exchange_modes(&failed_ee);
    invalid_modes->add(1);
    failed_ee.get_extensions().add(invalid_modes);
    binary_t failed_wire;
    ret = failed_ee.write(from_server, failed_wire);
    _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "fail EncryptedExtensions serialization after writing ALPN, record_size_limit, and early_data");
    _test_case.assert(0 == failed_session.get_session_info(from_server).get_keyvalue().get(session_early_data_accepted), __FUNCTION__,
                      "roll back provisional early-data acceptance when the complete extension block fails");
    _test_case.assert(previous_alpn == failed_session.get_tls_protection().get_secrets().get(tls_secret_t::alpn), __FUNCTION__,
                      "restore the previous negotiated ALPN when the extension block fails");
    _test_case.assert(4096 == failed_session.get_session_info(from_server).get_keyvalue().get(session_record_size_limit), __FUNCTION__,
                      "restore the previous record size limit when the extension block fails");
    _test_case.assert(tls_flow_t::zero_rtt == failed_session.get_tls_protection().get_flow(), __FUNCTION__,
                      "preserve the early-data flow when EncryptedExtensions serialization fails");
    _test_case.assert(0 == (session_status_encrypted_extensions & failed_session.get_session_status()), __FUNCTION__,
                      "do not commit EncryptedExtensions status after serialization failure");

    tls_session omitted_session;
    prepare_server(omitted_session, true);
    tls_handshake_encrypted_extensions omitted_ee(&omitted_session);
    binary_t omitted_wire;
    ret = omitted_ee.write(from_server, omitted_wire);
    _test_case.test(ret, __FUNCTION__, "write EncryptedExtensions without early_data");
    _test_case.assert(tls_flow_t::one_rtt == omitted_session.get_tls_protection().get_flow(), __FUNCTION__,
                      "reject early data when EncryptedExtensions does not carry the acceptance signal");
    _test_case.assert(0 == omitted_session.get_session_info(from_server).get_keyvalue().get(session_early_data_accepted), __FUNCTION__,
                      "clear stale acceptance state when the extension is omitted");
}

void test_tls13_encrypted_extensions_rejects_truncated_extension_header() {
    // Scenario under test: TLS 1.3 EncryptedExtensions rejects a truncated trailing extension header.
    // Action: parse a complete handshake message whose extension vector contains an incomplete header.
    // Expected: reject the malformed extension vector without accepting a partial extension.
    _test_case.begin("TLS 1.3 EncryptedExtensions rejects a truncated trailing extension header");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    test_prepare_ee_after_final_server_hello(session);

    // The extension vector declares one byte, which cannot contain an extension
    // header. The handshake message itself is complete and fully length-bounded.
    binary_t wire = {static_cast<byte_t>(tls_handshake_type_t::encrypted_extensions), 0x00, 0x00, 0x03, 0x00, 0x01, 0x00};
    tls_handshake_encrypted_extensions encrypted_extensions(&session);
    size_t pos = 0;
    return_t ret = encrypted_extensions.read(from_server, wire.data(), wire.size(), pos);

    size_t decode_error_count = test_count_fatal_alert(session, from_server, tls_alertdesc_t::decode_error);
    _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject the incomplete extension header in a complete EncryptedExtensions message");
    _test_case.assert(1 == decode_error_count, __FUNCTION__, "report exactly one fatal decode_error for the truncated EncryptedExtensions extension vector");
    _test_case.assert(0 == (session_status_encrypted_extensions & session.get_session_status()), __FUNCTION__,
                      "do not commit EncryptedExtensions status after extension parsing fails");
}
