/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_session_ticket_tls13_lifecycle.cpp
 * @author GPT
 * @desc   TLS 1.3 NewSessionTicket Finished-order and resumption-master lifecycle tests.
 */

#include <algorithm>
#include <chrono>
#include <memory>
#include <utility>
#include <vector>

#include "testcase_gpt_common.hpp"

static void test_tls13_new_session_ticket_rejects_before_server_finished() {
    // Scenario under test: TLS 1.3 NewSessionTicket received before server Finished.
    // Action: parse a structurally valid ticket before authenticating server Finished.
    // Expected: fatal unexpected_message and no ticket/cache metadata mutation.
    _test_case.begin("TLS 1.3 NewSessionTicket rejected before server Finished");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    protection.get_secrets().assign(tls_secret_t::res_master, binary_t(32, 0x11));
    auto& ticket_kv = session.get_session_info(from_server).get_keyvalue();
    ticket_kv.set(session_ticket_lifetime, 1234);
    ticket_kv.set(session_ticket_age_add, 0x11223344);
    ticket_kv.set(session_ticket_timestamp, uint64(0x0102030405060708ULL));

    const binary_t wire = {0x04, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xaa, 0x00, 0x00};
    tls_handshake_new_session_ticket ticket(&session);
    size_t pos = 0;
    return_t ret = ticket.read(from_server, wire.data(), wire.size(), pos);

    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a ticket before server Finished");
    size_t unexpected_message_count = test_count_fatal_alert(session, from_server, tls_alertdesc_t::unexpected_message);
    _test_case.assert(1 == unexpected_message_count, __FUNCTION__, "queue exactly one fatal unexpected_message alert");
    _test_case.assert(session.get_resumption_tickets().empty(), __FUNCTION__, "do not cache a ticket received before server Finished");
    _test_case.assert(protection.get_secrets().get(tls_secret_t::new_session_ticket).empty(), __FUNCTION__, "do not publish the early ticket identity");
    _test_case.assert(1234 == ticket_kv.get(session_ticket_lifetime), __FUNCTION__, "preserve prior ticket lifetime metadata");
    _test_case.assert(0x11223344 == ticket_kv.get(session_ticket_age_add), __FUNCTION__, "preserve prior ticket age_add metadata");
    _test_case.assert(uint64(0x0102030405060708ULL) == ticket_kv.get(session_ticket_timestamp), __FUNCTION__, "preserve prior ticket timestamp metadata");
}

static void test_tls13_new_session_ticket_stages_before_client_finished() {
    // Scenario under test: a valid TLS 1.3 NewSessionTicket arrives after Server Finished but before Client Finished.
    // Action: parse the ticket without a locally derived resumption master secret.
    // Expected: retain it as connection-local pending state and leave the main-handshake transcript unchanged.
    _test_case.begin("TLS 1.3 NewSessionTicket received before Client Finished is staged");

    tls_session server;
    server.set_type(session_type_t::tls);
    auto& server_protection = server.get_tls_protection();
    server_protection.set_tls_version(tls1_3);
    server_protection.set_cipher_suite(0x1301);
    server_protection.get_secrets().assign(tls_secret_t::res_master, binary_t(32, 0x11));
    server.get_keyvalue().set(session_client_psk_modes_present, 1);
    server.get_keyvalue().set(session_client_psk_modes, 0x02);
    server.update_session_status(session_status_server_finished);

    tls_handshake_new_session_ticket issued(&server);
    binary_t wire;
    return_t ret = issued.write(from_server, wire);
    _test_case.test(ret, __FUNCTION__, "construct a valid server-issued ticket for early post-handshake delivery");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session client;
    client.set_type(session_type_t::tls);
    auto& client_protection = client.get_tls_protection();
    client_protection.set_tls_version(tls1_3);
    client_protection.set_cipher_suite(0x1301);
    client.update_session_status(session_status_server_finished);

    auto transcript_before = client_protection.get_transcript_hash();
    binary_t digest_before;
    if (nullptr != transcript_before) {
        ret = transcript_before->digest(digest_before);
        transcript_before->release();
        _test_case.test(ret, __FUNCTION__, "snapshot the main-handshake transcript before NewSessionTicket");
    }

    tls_handshake_new_session_ticket received(&client);
    size_t pos = 0;
    ret = received.read(from_server, wire.data(), wire.size(), pos);
    _test_case.test(ret, __FUNCTION__, "accept an eligible NewSessionTicket before local Client Finished");
    _test_case.assert(wire.size() == pos, __FUNCTION__, "consume the complete early NewSessionTicket");
    _test_case.assert(client.get_resumption_tickets().empty(), __FUNCTION__, "do not publish a ticket before its PSK can be derived");
    auto pending = client.get_pending_tls13_resumption_tickets();
    auto server_tickets = server.get_resumption_tickets();
    _test_case.assert(1 == pending.size(), __FUNCTION__, "retain the ticket in connection-local pending state");
    _test_case.assert(1 == server_tickets.size(), __FUNCTION__, "retain the server-issued source ticket");
    if ((1 == pending.size()) && (1 == server_tickets.size())) {
        _test_case.assert(pending.front().identity == server_tickets.front().identity, __FUNCTION__,
                          "retain the received ticket identity without exposing it as resumable");
        _test_case.assert(pending.front().psk.empty(), __FUNCTION__, "do not fabricate a PSK before Client Finished");
    }
    _test_case.assert(client_protection.get_secrets().get(tls_secret_t::res_master).empty(), __FUNCTION__,
                      "do not require a resumption master secret before local Client Finished");
    _test_case.assert(client_protection.get_secrets().get(tls_secret_t::new_session_ticket).empty(), __FUNCTION__,
                      "do not publish the pending identity through the legacy ticket view");

    auto transcript_after = client_protection.get_transcript_hash();
    binary_t digest_after;
    if (nullptr != transcript_after) {
        ret = transcript_after->digest(digest_after);
        transcript_after->release();
        _test_case.test(ret, __FUNCTION__, "read the main-handshake transcript after NewSessionTicket");
    }
    _test_case.assert(digest_before == digest_after, __FUNCTION__, "exclude post-handshake NewSessionTicket from the main-handshake transcript");

    client.reset_session_status();
    _test_case.assert(client.get_pending_tls13_resumption_tickets().empty(), __FUNCTION__, "discard unconfirmed TLS 1.3 tickets when the handshake is reset");
}

static void test_tls13_new_session_ticket_other_transport_waits_for_handshake_completion() {
    // Scenario under test: QUIC carries NewSessionTicket only after the TLS handshake is complete.
    // Action: reject early ticket writing and early ticket receipt on a QUIC session.
    // Expected: both endpoints wait for the peer's Finished before processing a ticket.
    _test_case.begin("TLS 1.3 NewSessionTicket on QUIC waits for handshake completion");

    tls_session quic_server;
    quic_server.set_type(session_type_t::quic);
    auto& server_protection = quic_server.get_tls_protection();
    server_protection.set_tls_version(tls1_3);
    server_protection.set_cipher_suite(0x1301);
    server_protection.get_secrets().assign(tls_secret_t::res_master, binary_t(32, 0x11));
    quic_server.get_keyvalue().set(session_client_psk_modes_present, 1);
    quic_server.get_keyvalue().set(session_client_psk_modes, 0x02);
    quic_server.update_session_status(session_status_server_finished);

    tls_handshake_new_session_ticket premature_server_ticket(&quic_server);
    binary_t premature_wire;
    return_t ret = premature_server_ticket.write(from_server, premature_wire);
    _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "do not issue a QUIC ticket before Client Finished");
    _test_case.assert(premature_wire.empty(), __FUNCTION__, "emit no early QUIC NewSessionTicket");

    quic_server.update_session_status(session_status_client_finished);
    tls_handshake_new_session_ticket completed_server_ticket(&quic_server);
    binary_t completed_wire;
    ret = completed_server_ticket.write(from_server, completed_wire);
    _test_case.test(ret, __FUNCTION__, "issue a QUIC ticket after the handshake completes");

    tls_session quic_client_before_finished;
    quic_client_before_finished.set_type(session_type_t::quic);
    auto& early_client_protection = quic_client_before_finished.get_tls_protection();
    early_client_protection.set_tls_version(tls1_3);
    early_client_protection.set_cipher_suite(0x1301);
    early_client_protection.get_secrets().assign(tls_secret_t::res_master, binary_t(32, 0x11));
    quic_client_before_finished.update_session_status(session_status_server_finished);
    tls_handshake_new_session_ticket premature_client_ticket(&quic_client_before_finished);
    size_t premature_pos = 0;
    ret = premature_client_ticket.read(from_server, completed_wire.data(), completed_wire.size(), premature_pos);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a QUIC ticket before Client Finished");
    _test_case.assert(quic_client_before_finished.get_resumption_tickets().empty(), __FUNCTION__, "do not cache an early QUIC ticket");
    _test_case.assert(1 == test_count_fatal_alert(quic_client_before_finished, from_server, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                      "queue one fatal unexpected_message for early QUIC ticket delivery");

    tls_session completed_quic_client;
    completed_quic_client.set_type(session_type_t::quic);
    auto& completed_client_protection = completed_quic_client.get_tls_protection();
    completed_client_protection.set_tls_version(tls1_3);
    completed_client_protection.set_cipher_suite(0x1301);
    completed_client_protection.get_secrets().assign(tls_secret_t::res_master, binary_t(32, 0x11));
    completed_quic_client.update_session_status(session_status_server_finished);
    completed_quic_client.update_session_status(session_status_client_finished);
    tls_handshake_new_session_ticket accepted_client_ticket(&completed_quic_client);
    size_t completed_pos = 0;
    ret = accepted_client_ticket.read(from_server, completed_wire.data(), completed_wire.size(), completed_pos);
    _test_case.test(ret, __FUNCTION__, "accept a QUIC ticket after handshake completion");
    _test_case.assert(completed_wire.size() == completed_pos, __FUNCTION__, "consume the complete QUIC ticket");
    _test_case.assert(1 == completed_quic_client.get_resumption_tickets().size(), __FUNCTION__, "cache the ticket only after handshake completion");
}

static void test_tls13_new_session_ticket_server_derives_early_resumption_master_case(bool early_data_accepted, bool end_of_early_data_received) {
    // Scenario under test: the server issues a ticket immediately after Server Finished without client authentication.
    // Action: derive res_master from a synthetic client Finished without mutating the live transcript.
    // Expected: the server's result matches the client's actual Client-Finished key-schedule result.
    const char* case_name = (false == early_data_accepted) ? "TLS 1.3 early ticket derives resumption master without early data"
                                                           : ((false == end_of_early_data_received) ? "TLS 1.3 early ticket predicts EndOfEarlyData"
                                                                                                    : "TLS 1.3 early ticket reuses received EndOfEarlyData");
    _test_case.begin(case_name);

    const uint16 cipher_suite = 0x1301;
    const binary_t application_secret(32, 0x41);
    const binary_t client_handshake_secret(32, 0x52);
    binary_stream transcript_stream;
    transcript_stream.set_endian(true).append(static_cast<byte_t>(tls_handshake_type_t::finished)).append24(0x20).append_n(32, 0x33);
    if (early_data_accepted && end_of_early_data_received) {
        transcript_stream.append(static_cast<byte_t>(tls_handshake_type_t::end_of_early_data)).append24(0);
    }
    binary_t transcript_message = std::move(transcript_stream.get());

    tls_session server;
    server.set_type(session_type_t::tls);
    auto& server_protection = server.get_tls_protection();
    server_protection.set_tls_version(tls1_3);
    server_protection.set_cipher_suite(cipher_suite);
    server_protection.get_secrets().assign(tls_secret_t::application, application_secret);
    server_protection.get_secrets().assign(tls_secret_t::c_hs_traffic, client_handshake_secret);
    return_t ret = server_protection.update_transcript_hash(&server, transcript_message.data(), transcript_message.size());
    _test_case.test(ret, __FUNCTION__, "retain the transcript through Server Finished");
    server.update_session_status(session_status_server_finished);
    server.get_keyvalue().set(session_client_psk_modes_present, 1);
    server.get_keyvalue().set(session_client_psk_modes, 0x02);
    if (early_data_accepted) {
        auto& early_state = server.get_session_info(from_server).get_keyvalue();
        early_state.set(session_early_data_accepted, 1);
        if (end_of_early_data_received) {
            early_state.set(session_early_data_finished, 1);
        }
    }

    auto server_hash_before = server_protection.get_transcript_hash();
    binary_t server_digest_before;
    if (nullptr != server_hash_before) {
        ret = server_hash_before->digest(server_digest_before);
        server_hash_before->release();
        _test_case.test(ret, __FUNCTION__, "snapshot the live server transcript");
    }

    tls_handshake_new_session_ticket ticket(&server);
    binary_t wire;
    ret = ticket.write(from_server, wire);
    _test_case.test(ret, __FUNCTION__, "issue a TLS 1.3 ticket immediately after Server Finished");
    _test_case.assert(false == wire.empty(), __FUNCTION__, "serialize the early NewSessionTicket");
    _test_case.assert(32 == server_protection.get_secrets().get(tls_secret_t::res_master).size(), __FUNCTION__,
                      "derive the resumption master secret without receiving Client Finished");
    _test_case.assert(0 == (server.get_session_status() & session_status_client_finished), __FUNCTION__, "do not mark the client Finished as received");
    auto server_tickets = server.get_resumption_tickets();
    _test_case.assert(1 == server_tickets.size(), __FUNCTION__, "retain the early-issued ticket on the server");
    if (1 == server_tickets.size()) {
        _test_case.assert(false == server_tickets.front().psk.empty(), __FUNCTION__, "derive and retain the ticket PSK");
    }

    auto server_hash_after = server_protection.get_transcript_hash();
    binary_t server_digest_after;
    if (nullptr != server_hash_after) {
        ret = server_hash_after->digest(server_digest_after);
        server_hash_after->release();
        _test_case.test(ret, __FUNCTION__, "read the live server transcript after NewSessionTicket");
    }
    _test_case.assert(server_digest_before == server_digest_after, __FUNCTION__, "do not append the synthetic Client Finished to the live transcript");

    // Independently process the actual Client Finished on a peer with the
    // same pre-Finished transcript and secrets; its res_master must match.
    tls_session client;
    client.set_type(session_type_t::tls);
    auto& client_protection = client.get_tls_protection();
    client_protection.set_tls_version(tls1_3);
    client_protection.set_cipher_suite(cipher_suite);
    client_protection.get_secrets().assign(tls_secret_t::application, application_secret);
    client_protection.get_secrets().assign(tls_secret_t::c_hs_traffic, client_handshake_secret);
    ret = client_protection.update_transcript_hash(&client, transcript_message.data(), transcript_message.size());
    _test_case.test(ret, __FUNCTION__, "initialize the peer transcript through Server Finished");
    if (early_data_accepted && (false == end_of_early_data_received)) {
        const binary_t end_of_early_data = {static_cast<byte_t>(tls_handshake_type_t::end_of_early_data), 0x00, 0x00, 0x00};
        ret = client_protection.update_transcript_hash(&client, end_of_early_data.data(), end_of_early_data.size());
        _test_case.test(ret, __FUNCTION__, "include the pending EndOfEarlyData in the peer transcript");
    }

    tls_advisor* tlsadvisor = tls_advisor::get_instance();
    crypto_advisor* cryptoadvisor = crypto_advisor::get_instance();
    const tls_cipher_suite_t* hint_tls_alg = tlsadvisor->hintof_cipher_suite(cipher_suite);
    const hint_digest_t* hint_mac = (nullptr != hint_tls_alg) ? cryptoadvisor->hintof_digest(hint_tls_alg->mac) : nullptr;
    _test_case.assert(nullptr != hint_mac, __FUNCTION__, "resolve the negotiated handshake hash");
    if (nullptr != hint_mac) {
        tls_secret_t finished_secret = tls_secret_t::unknown;
        binary_t verify_data;
        ret = client_protection.calc_finished(from_client, hint_tls_alg->mac, static_cast<uint16>(hint_mac->digest_size), finished_secret, verify_data);
        _test_case.test(ret, __FUNCTION__, "calculate the peer's actual Client Finished verify_data");

        binary_stream client_finished_stream;
        client_finished_stream.append(static_cast<byte_t>(tls_handshake_type_t::finished)).append24(static_cast<uint32>(verify_data.size())).append(verify_data);
        binary_t client_finished_message = std::move(client_finished_stream.get());
        ret = client_protection.update_transcript_hash(&client, client_finished_message.data(), client_finished_message.size());
        _test_case.test(ret, __FUNCTION__, "append the actual Client Finished to the peer transcript");
        ret = client_protection.calc(&client, tls_handshake_type_t::finished, from_client);
        _test_case.test(ret, __FUNCTION__, "derive the peer resumption master secret from Client Finished");
        _test_case.assert(server_protection.get_secrets().get(tls_secret_t::res_master) == client_protection.get_secrets().get(tls_secret_t::res_master), __FUNCTION__,
                          "match the server's predicted resumption master secret to the peer's actual result");
        if (1 == server_tickets.size()) {
            binary_t client_ticket_psk;
            ret = client_protection.calc_resumption_ticket_psk(server_tickets.front().nonce, client_ticket_psk);
            _test_case.test(ret, __FUNCTION__, "derive the peer ticket PSK from the actual Client Finished");
            _test_case.assert(server_tickets.front().psk == client_ticket_psk, __FUNCTION__, "match the server-issued ticket PSK to the peer's derived ticket PSK");
        }
    }
}

static void test_tls13_new_session_ticket_server_derives_early_resumption_master() {
    test_tls13_new_session_ticket_server_derives_early_resumption_master_case(false, false);
    test_tls13_new_session_ticket_server_derives_early_resumption_master_case(true, false);
    test_tls13_new_session_ticket_server_derives_early_resumption_master_case(true, true);
}

static void test_tls13_new_session_ticket_finished_order() {
    // Scenario under test: TLS 1.3 ticket issuance follows Server Finished and, when required, Client Finished.
    // Action: attempt issuance before Server Finished, after Server Finished without client authentication, and before/after authenticated Client Finished.
    // Expected: allow only the protocol-eligible issuance points and reject premature tickets without caching them.
    _test_case.begin("TLS 1.3 NewSessionTicket issuance follows Finished and client-authentication ordering");

    auto configure_server = [](tls_session& session) {
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        protection.get_secrets().assign(tls_secret_t::res_master, binary_t(32, 0x11));
        session.get_keyvalue().set(session_client_psk_modes_present, 1);
        session.get_keyvalue().set(session_client_psk_modes, 0x02);
    };

    tls_session before_server_finished;
    configure_server(before_server_finished);
    tls_handshake_new_session_ticket premature(&before_server_finished);
    binary_t premature_wire;
    return_t ret = premature.write(from_server, premature_wire);
    _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "refuse ticket issuance before Server Finished");
    _test_case.assert(premature_wire.empty(), __FUNCTION__, "emit no ticket before Server Finished");

    tls_session no_client_auth;
    configure_server(no_client_auth);
    no_client_auth.update_session_status(session_status_server_finished);
    tls_handshake_new_session_ticket immediate(&no_client_auth);
    binary_t immediate_wire;
    ret = immediate.write(from_server, immediate_wire);
    _test_case.test(ret, __FUNCTION__, "allow ticket issuance after Server Finished when no main-handshake client authentication was requested");
    _test_case.assert(false == immediate_wire.empty(), __FUNCTION__, "serialize the immediately eligible ticket");

    tls_session client_auth_pending;
    configure_server(client_auth_pending);
    client_auth_pending.update_session_status(session_status_server_finished);
    client_auth_pending.get_keyvalue().set(session_tls13_main_handshake_certificate_request, 1);
    tls_handshake_new_session_ticket delayed(&client_auth_pending);
    binary_t delayed_wire;
    ret = delayed.write(from_server, delayed_wire);
    _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "wait for Client Finished after a main-handshake CertificateRequest");
    _test_case.assert(delayed_wire.empty(), __FUNCTION__, "emit no ticket before client authentication completes");

    client_auth_pending.update_session_status(session_status_client_finished);
    tls_handshake_new_session_ticket after_client_finished(&client_auth_pending);
    binary_t authenticated_wire;
    ret = after_client_finished.write(from_server, authenticated_wire);
    _test_case.test(ret, __FUNCTION__, "allow ticket issuance after authenticated Client Finished");
    if (errorcode_t::success == ret) {
        tls_session client_before_finished;
        client_before_finished.set_type(session_type_t::tls);
        auto& client_protection = client_before_finished.get_tls_protection();
        client_protection.set_tls_version(tls1_3);
        client_protection.set_cipher_suite(0x1301);
        client_protection.get_secrets().assign(tls_secret_t::res_master, binary_t(32, 0x11));
        client_before_finished.update_session_status(session_status_server_finished);
        client_before_finished.get_keyvalue().set(session_tls13_main_handshake_certificate_request, 1);
        tls_handshake_new_session_ticket rejected_at_client(&client_before_finished);
        size_t rejected_pos = 0;
        ret = rejected_at_client.read(from_server, authenticated_wire.data(), authenticated_wire.size(), rejected_pos);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a ticket before Client Finished when client authentication was requested");
        _test_case.assert(client_before_finished.get_resumption_tickets().empty(), __FUNCTION__, "do not cache a ticket received before client authentication completes");
        _test_case.assert(1 == test_count_fatal_alert(client_before_finished, from_server, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue exactly one fatal unexpected_message for premature post-authentication ticket delivery");

        tls_session authenticated_client;
        authenticated_client.set_type(session_type_t::tls);
        auto& authenticated_client_protection = authenticated_client.get_tls_protection();
        authenticated_client_protection.set_tls_version(tls1_3);
        authenticated_client_protection.set_cipher_suite(0x1301);
        authenticated_client_protection.get_secrets().assign(tls_secret_t::res_master, binary_t(32, 0x11));
        authenticated_client.update_session_status(session_status_server_finished);
        authenticated_client.update_session_status(session_status_client_finished);
        authenticated_client.get_keyvalue().set(session_tls13_main_handshake_certificate_request, 1);
        tls_handshake_new_session_ticket accepted_at_client(&authenticated_client);
        size_t accepted_pos = 0;
        ret = accepted_at_client.read(from_server, authenticated_wire.data(), authenticated_wire.size(), accepted_pos);
        _test_case.test(ret, __FUNCTION__, "accept the ticket after both Finished messages authenticate client authentication");
        _test_case.assert(authenticated_wire.size() == accepted_pos, __FUNCTION__, "consume the complete post-authentication ticket");
        _test_case.assert(1 == authenticated_client.get_resumption_tickets().size(), __FUNCTION__, "cache the ticket only after client authentication completes");
    }
}

static void test_tls_lightweight_session_secret_allowlist() {
    // Scenario under test: lightweight sessions retain only post-handshake state required by their protocol.
    // Action: complete both Finished statuses for TLS, TLS 1.2, DTLS 1.3, and QUIC sessions.
    // Expected: remove transient secrets while preserving active record/packet protection, ticket, exporter, and transport state.
    _test_case.begin("Lightweight TLS session secret allowlist");

    {
        tls_session full_session;
        full_session.set_type(session_type_t::tls);
        auto& secrets = full_session.get_tls_protection().get_secrets();
        secrets.assign(tls_secret_t::early_secret, binary_t(32, 0x11));
        full_session.get_tls_protection().set_tls_version(tls1_3);
        full_session.update_session_statuses(session_status_server_finished | session_status_client_finished);
        _test_case.assert(32 == secrets.get(tls_secret_t::early_secret).size(), __FUNCTION__, "keep all calculation history when lightweight mode is disabled");
    }

    {
        tls_session session;
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        session.get_keyvalue().set(session_conf_lightweight_session, 1);
        auto& secrets = protection.get_secrets();
        secrets.assign(tls_secret_t::c_ap_traffic, binary_t(32, 0x21));
        secrets.assign(tls_secret_t::s_ap_traffic, binary_t(32, 0x22));
        secrets.assign(tls_secret_t::application_client_key, binary_t(16, 0x23));
        secrets.assign(tls_secret_t::application_client_iv, binary_t(12, 0x24));
        secrets.assign(tls_secret_t::application_server_key, binary_t(16, 0x25));
        secrets.assign(tls_secret_t::application_server_iv, binary_t(12, 0x26));
        secrets.assign(tls_secret_t::exp_master, binary_t(32, 0x27));
        secrets.assign(tls_secret_t::res_master, binary_t(32, 0x28));
        secrets.assign(tls_secret_t::alpn, binary_t{0x68, 0x32});
        secrets.assign(tls_secret_t::new_session_ticket, binary_t{0x01, 0x02});
        secrets.assign(tls_secret_t::early_secret, binary_t(32, 0x29));
        secrets.assign(tls_secret_t::handshake, binary_t(32, 0x2a));
        secrets.assign(tls_secret_t::shared_secret, binary_t(32, 0x2b));
        secrets.assign(tls_secret_t::server_finished, binary_t(32, 0x2c));
        secrets.assign(static_cast<tls_secret_t>(0xeffe), binary_t(16, 0x2d));

        return_t ret = session.update_session_status(session_status_server_finished);
        _test_case.test(ret, __FUNCTION__, "record Server Finished before compaction");
        _test_case.assert(32 == secrets.get(tls_secret_t::early_secret).size(), __FUNCTION__, "do not compact before Client Finished");
        ret = session.update_session_status(session_status_client_finished);
        _test_case.test(ret, __FUNCTION__, "compact after Client Finished completes the handshake");
        protection.compact_secrets();  // Exercise the post-handshake allowlist pass directly.
        _test_case.assert(32 == secrets.get(tls_secret_t::c_ap_traffic).size(), __FUNCTION__, "retain client application traffic secret for KeyUpdate");
        _test_case.assert(32 == secrets.get(tls_secret_t::s_ap_traffic).size(), __FUNCTION__, "retain server application traffic secret for KeyUpdate");
        _test_case.assert(16 == secrets.get(tls_secret_t::application_client_key).size(), __FUNCTION__, "retain client record key");
        _test_case.assert(12 == secrets.get(tls_secret_t::application_server_iv).size(), __FUNCTION__, "retain server record IV");
        _test_case.assert(32 == secrets.get(tls_secret_t::exp_master).size(), __FUNCTION__, "retain exporter master secret");
        _test_case.assert(32 == secrets.get(tls_secret_t::res_master).size(), __FUNCTION__, "retain resumption master secret");
        _test_case.assert(2 == secrets.get(tls_secret_t::alpn).size(), __FUNCTION__, "retain negotiated ALPN for later ticket binding");
        _test_case.assert(2 == secrets.get(tls_secret_t::new_session_ticket).size(), __FUNCTION__, "retain the current ticket identity");
        _test_case.assert(secrets.get(tls_secret_t::early_secret).empty(), __FUNCTION__, "erase the early secret");
        _test_case.assert(secrets.get(tls_secret_t::handshake).empty(), __FUNCTION__, "erase the handshake secret");
        _test_case.assert(secrets.get(tls_secret_t::shared_secret).empty(), __FUNCTION__, "erase the key-exchange shared secret");
        _test_case.assert(secrets.get(tls_secret_t::server_finished).empty(), __FUNCTION__, "erase the Finished transcript snapshot");
        _test_case.assert(secrets.get(static_cast<tls_secret_t>(0xeffe)).empty(), __FUNCTION__, "erase an unrecognized future secret identifier by default");
    }

    {
        tls_session session;
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_2);
        protection.set_cipher_suite(0xc02f);
        session.get_keyvalue().set(session_conf_lightweight_session, 1);
        auto& secrets = protection.get_secrets();
        secrets.assign(tls_secret_t::master, binary_t(48, 0x31));
        secrets.assign(tls_secret_t::client_key, binary_t(16, 0x32));
        secrets.assign(tls_secret_t::server_key, binary_t(16, 0x33));
        secrets.assign(tls_secret_t::client_mac_key, binary_t(32, 0x34));
        secrets.assign(tls_secret_t::server_mac_key, binary_t(32, 0x35));
        secrets.assign(tls_secret_t::client_verifydata, binary_t(12, 0x36));
        secrets.assign(tls_secret_t::server_verifydata, binary_t(12, 0x37));
        secrets.assign(tls_secret_t::client_hello_random, binary_t(32, 0x38));
        secrets.assign(tls_secret_t::server_hello_random, binary_t(32, 0x39));
        secrets.assign(tls_secret_t::shared_secret, binary_t(32, 0x3a));
        secrets.assign(tls_secret_t::client_key_exchange, binary_t(32, 0x3b));

        return_t ret = session.update_session_statuses(session_status_server_finished | session_status_client_finished);
        _test_case.test(ret, __FUNCTION__, "complete both Finished status transitions for TLS 1.2");
        protection.compact_secrets();
        _test_case.assert(48 == secrets.get(tls_secret_t::master).size(), __FUNCTION__, "retain the TLS 1.2 master secret");
        _test_case.assert(16 == secrets.get(tls_secret_t::client_key).size(), __FUNCTION__, "retain active client record key");
        _test_case.assert(32 == secrets.get(tls_secret_t::server_mac_key).size(), __FUNCTION__, "retain active server MAC key");
        _test_case.assert(12 == secrets.get(tls_secret_t::client_verifydata).size(), __FUNCTION__, "retain client verify_data for Secure Renegotiation");
        _test_case.assert(32 == secrets.get(tls_secret_t::client_hello_random).size(), __FUNCTION__, "retain ClientHello random for renegotiation");
        _test_case.assert(secrets.get(tls_secret_t::shared_secret).empty(), __FUNCTION__, "erase the TLS 1.2 key-exchange shared secret");
        _test_case.assert(secrets.get(tls_secret_t::client_key_exchange).empty(), __FUNCTION__, "erase the ClientKeyExchange intermediate");
    }

    {
        tls_session session(session_type_t::dtls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls_version_t::dtls1_3);
        protection.set_cipher_suite(0x1301);
        session.get_keyvalue().set(session_conf_lightweight_session, 1);
        auto& secrets = protection.get_secrets();
        secrets.assign(tls_secret_t::handshake_client_key, binary_t(16, 0x41));
        secrets.assign(tls_secret_t::handshake_client_iv, binary_t(12, 0x42));
        secrets.assign(tls_secret_t::handshake_client_sn_key, binary_t(16, 0x43));
        secrets.assign(tls_secret_t::application_client_sn_key, binary_t(16, 0x44));
        secrets.assign(tls_secret_t::application_client_key, binary_t(16, 0x45));
        secrets.assign(tls_secret_t::fragment, binary_t(32, 0x46));
        secrets.assign(tls_secret_t::early_secret, binary_t(32, 0x47));

        return_t ret = session.update_session_statuses(session_status_server_finished | session_status_client_finished);
        _test_case.test(ret, __FUNCTION__, "complete both Finished status transitions for DTLS 1.3");
        protection.compact_secrets();
        _test_case.assert(16 == secrets.get(tls_secret_t::handshake_client_key).size(), __FUNCTION__,
                          "retain Handshake flight protection until DTLS ACK retirement exists");
        _test_case.assert(16 == secrets.get(tls_secret_t::handshake_client_sn_key).size(), __FUNCTION__, "retain Handshake record-number protection");
        _test_case.assert(16 == secrets.get(tls_secret_t::application_client_sn_key).size(), __FUNCTION__, "retain application record-number protection");
        _test_case.assert(16 == secrets.get(tls_secret_t::application_client_key).size(), __FUNCTION__, "retain active DTLS application record key");
        _test_case.assert(32 == secrets.get(tls_secret_t::fragment).size(), __FUNCTION__, "retain DTLS reassembly state");
        _test_case.assert(secrets.get(tls_secret_t::early_secret).empty(), __FUNCTION__, "erase DTLS key-schedule intermediates");
    }

    {
        tls_session session(session_type_t::quic);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        session.get_keyvalue().set(session_conf_lightweight_session, 1);
        auto& secrets = protection.get_secrets();
        secrets.assign(tls_secret_t::initial_quic, binary_t(32, 0x51));
        secrets.assign(tls_secret_t::initial_quic_client_key, binary_t(16, 0x52));
        secrets.assign(tls_secret_t::handshake_quic_client_key, binary_t(16, 0x53));
        secrets.assign(tls_secret_t::application_quic_client_key, binary_t(16, 0x54));
        secrets.assign(tls_secret_t::c_e_traffic_key, binary_t(16, 0x55));
        secrets.assign(tls_secret_t::quic_dcid, binary_t{0x01, 0x02});
        secrets.assign(tls_secret_t::client_cid, binary_t{0x03, 0x04});
        secrets.assign(tls_secret_t::stateless_reset_token, binary_t(16, 0x56));
        secrets.assign(tls_secret_t::application_client_key, binary_t(16, 0x57));
        secrets.assign(tls_secret_t::shared_secret, binary_t(32, 0x58));

        return_t ret = session.update_session_statuses(session_status_server_finished | session_status_client_finished);
        _test_case.test(ret, __FUNCTION__, "complete both Finished status transitions for QUIC TLS");
        protection.compact_secrets();
        _test_case.assert(32 == secrets.get(tls_secret_t::initial_quic).size(), __FUNCTION__, "retain Initial secret until Initial packet-space retirement");
        _test_case.assert(16 == secrets.get(tls_secret_t::initial_quic_client_key).size(), __FUNCTION__, "retain Initial packet key");
        _test_case.assert(16 == secrets.get(tls_secret_t::handshake_quic_client_key).size(), __FUNCTION__, "retain Handshake packet key until confirmation");
        _test_case.assert(16 == secrets.get(tls_secret_t::application_quic_client_key).size(), __FUNCTION__, "retain application packet key");
        _test_case.assert(16 == secrets.get(tls_secret_t::c_e_traffic_key).size(), __FUNCTION__, "retain 0-RTT packet key until confirmation");
        _test_case.assert(2 == secrets.get(tls_secret_t::quic_dcid).size(), __FUNCTION__, "retain QUIC destination connection ID");
        _test_case.assert(2 == secrets.get(tls_secret_t::client_cid).size(), __FUNCTION__, "retain QUIC client connection ID");
        _test_case.assert(16 == secrets.get(tls_secret_t::stateless_reset_token).size(), __FUNCTION__, "retain stateless reset token");
        _test_case.assert(secrets.get(tls_secret_t::application_client_key).empty(), __FUNCTION__, "erase unused TLS record key material in QUIC");
        _test_case.assert(secrets.get(tls_secret_t::shared_secret).empty(), __FUNCTION__, "erase TLS key-exchange shared secret");
    }
}

void testcase_gpt_session_ticket_tls13_lifecycle() {
    // Check Finished prerequisites and transport completion before deriving ticket secrets.
    test_tls_lightweight_session_secret_allowlist();
    test_tls13_new_session_ticket_rejects_before_server_finished();
    test_tls13_new_session_ticket_stages_before_client_finished();
    test_tls13_new_session_ticket_other_transport_waits_for_handshake_completion();
    // Finish with early resumption-master derivation and combined Finished-order coverage.
    test_tls13_new_session_ticket_server_derives_early_resumption_master();
    test_tls13_new_session_ticket_finished_order();
}
