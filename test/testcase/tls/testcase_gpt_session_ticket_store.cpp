/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_session_ticket_store.cpp
 * @author GPT
 * @desc   TLS 1.2 NewSessionTicket issuance and server-side ticket staging/confirmation lifecycle.
 */

#include <algorithm>
#include <chrono>
#include <memory>
#include <vector>

#include "testcase_gpt_common.hpp"

void test_tls12_new_session_ticket_wire_format() {
    // Scenario under test: TLS 1.2 RFC 5077 NewSessionTicket wire format.
    // Action: serialize and parse ticket identities and the SessionTicket extension.
    // Expected: preserve the opaque ticket and encode the issuance acknowledgement as an empty extension.

    _test_case.begin("TLS 1.2 NewSessionTicket RFC 5077 wire format");

    const binary_t ticket_identity{0x10, 0x20, 0x30, 0x40};
    tls_session server_session;
    server_session.set_type(session_type_t::tls);
    auto& server_protection = server_session.get_tls_protection();
    server_protection.set_tls_version(tls1_2);
    server_protection.set_cipher_suite(0xc02f);
    server_session.update_session_status(session_status_client_finished);
    server_session.set_client_server_name(binary_t{'w', 'w', 'w', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e'});
    server_session.get_keyvalue().set(session_extended_master_secret, 1);
    server_session.get_keyvalue().set(session_encrypt_then_mac, 1);
    server_protection.get_secrets().assign(tls_secret_t::master, binary_t(48, 0x5a));
    server_protection.get_secrets().assign(tls_secret_t::alpn, binary_t{'h', '2'});
    server_protection.get_secrets().assign(tls_secret_t::new_session_ticket, ticket_identity);
    server_session.get_session_info(from_server).get_keyvalue().set(session_ticket_lifetime, 3600);

    tls_handshake_new_session_ticket outgoing(&server_session);
    binary_t wire;
    return_t ret = outgoing.write(from_server, wire);
    _test_case.test(ret, __FUNCTION__, "serialize a TLS 1.2 NewSessionTicket");
    const binary_t expected_wire{0x04, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x04, 0x10, 0x20, 0x30, 0x40};
    _test_case.assert(expected_wire == wire, __FUNCTION__, "encode lifetime_hint and uint16-length opaque ticket without TLS 1.3 fields");

    const auto server_tickets = server_session.get_tls1_2_resumption_tickets();
    _test_case.assert(1 == server_tickets.size(), __FUNCTION__, "retain the issued TLS 1.2 ticket in the server cache");
    _test_case.assert(server_session.get_pending_tls1_2_resumption_tickets().empty(), __FUNCTION__,
                      "activate a full-handshake ticket after Client Finished was already authenticated");
    if (1 == server_tickets.size()) {
        const auto& issued = server_tickets.front();
        _test_case.assert(ticket_identity == issued.identity, __FUNCTION__, "bind the server cache entry to the serialized opaque identity");
        _test_case.assert(binary_t(48, 0x5a) == issued.master_secret, __FUNCTION__, "retain the TLS 1.2 master secret");
        _test_case.assert(0xc02f == issued.cipher_suite && static_cast<uint16>(tls1_2) == issued.version, __FUNCTION__,
                          "retain the negotiated TLS 1.2 version and cipher suite");
        _test_case.assert(issued.extended_master_secret, __FUNCTION__, "retain the negotiated EMS state");
        _test_case.assert(issued.encrypt_then_mac, __FUNCTION__, "retain the negotiated EtM state");
        _test_case.assert(binary_t{'w', 'w', 'w', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e'} == issued.server_name, __FUNCTION__, "retain the normalized SNI association");
        _test_case.assert(binary_t{'h', '2'} == issued.alpn, __FUNCTION__, "retain the negotiated ALPN association");
        _test_case.assert(3600 == issued.lifetime && 0 < issued.timestamp, __FUNCTION__, "retain ticket lifetime and issuance time");
    }

    tls_session client_session;
    client_session.set_type(session_type_t::tls);
    client_session.get_tls_protection().set_tls_version(tls1_2);
    client_session.get_tls_protection().set_cipher_suite(0xc02f);
    client_session.update_session_status(session_status_client_finished);
    tls_handshake_new_session_ticket incoming(&client_session);
    size_t pos = 0;
    ret = incoming.read(from_server, wire.data(), wire.size(), pos);
    _test_case.test(ret, __FUNCTION__, "parse the serialized TLS 1.2 NewSessionTicket");
    _test_case.assert(wire.size() == pos, __FUNCTION__, "consume the complete TLS 1.2 NewSessionTicket");
    auto& client_secrets = client_session.get_tls_protection().get_secrets();
    auto& client_ticket_state = client_session.get_session_info(from_server).get_keyvalue();
    _test_case.assert(client_secrets.get(tls_secret_t::new_session_ticket).empty(), __FUNCTION__, "do not publish the opaque ticket before Server Finished");
    _test_case.assert(ticket_identity == client_secrets.get(tls_secret_t::new_session_ticket_pending), __FUNCTION__, "retain the opaque TLS 1.2 ticket as pending");
    _test_case.assert(1 == client_ticket_state.get(session_ticket_pending), __FUNCTION__, "mark the parsed ticket pending");
    _test_case.assert(3600 == client_ticket_state.get(session_ticket_pending_lifetime), __FUNCTION__, "retain the RFC 5077 ticket_lifetime_hint as pending metadata");

    // Exercise the normal handshake factory/dispatcher, not only a directly
    // constructed NewSessionTicket object.
    tls_session dispatched_session;
    dispatched_session.set_type(session_type_t::tls);
    dispatched_session.get_tls_protection().set_tls_version(tls1_2);
    dispatched_session.get_tls_protection().set_cipher_suite(0xc02f);
    dispatched_session.update_session_status(session_status_client_finished);
    size_t dispatched_pos = 0;
    tls_handshake* dispatched = tls_handshake::read(&dispatched_session, from_server, wire.data(), wire.size(), dispatched_pos);
    _test_case.assert(nullptr != dispatched, __FUNCTION__, "dispatch a TLS 1.2 NewSessionTicket through tls_handshake::read");
    if (dispatched) {
        _test_case.assert(tls_handshake_type_t::new_session_ticket == dispatched->get_type(), __FUNCTION__, "select the NewSessionTicket implementation for TLS 1.2");
        _test_case.assert(wire.size() == dispatched_pos, __FUNCTION__, "consume the complete dispatched TLS 1.2 ticket");
        const auto& dispatched_secrets = dispatched_session.get_tls_protection().get_secrets();
        const auto& dispatched_ticket_state = dispatched_session.get_session_info(from_server).get_keyvalue();
        _test_case.assert(ticket_identity == dispatched_secrets.get(tls_secret_t::new_session_ticket_pending), __FUNCTION__,
                          "stage the opaque ticket through the normal dispatcher");
        _test_case.assert(1 == dispatched_ticket_state.get(session_ticket_pending), __FUNCTION__, "keep the dispatched ticket pending until Server Finished");
        dispatched->release();
    }

    // Exercise the enclosing TLS record reader/writer, including the
    // TLSPlaintext header and tls_record_handshake::do_read_body() dispatch.
    tls_record_handshake outgoing_record(&server_session);
    outgoing_record.add(tls_handshake_type_t::new_session_ticket, &server_session);
    binary_t record_wire;
    ret = outgoing_record.write(from_server, record_wire);
    _test_case.test(ret, __FUNCTION__, "write TLS 1.2 NewSessionTicket in a Handshake record");

    tls_session record_client_session;
    record_client_session.set_type(session_type_t::tls);
    record_client_session.get_tls_protection().set_tls_version(tls1_2);
    record_client_session.get_tls_protection().set_cipher_suite(0xc02f);
    record_client_session.update_session_status(session_status_client_finished);
    tls_record_handshake incoming_record(&record_client_session);
    size_t record_pos = 0;
    ret = incoming_record.read(from_server, record_wire.data(), record_wire.size(), record_pos);
    _test_case.test(ret, __FUNCTION__, "read TLS 1.2 NewSessionTicket from a Handshake record");
    _test_case.assert(record_wire.size() == record_pos, __FUNCTION__, "consume the complete TLS Handshake record");
    const size_t parsed_handshake_count = incoming_record.get_handshakes().size();
    _test_case.assert(1 == parsed_handshake_count, __FUNCTION__, "dispatch one handshake from the TLS record");
    if (1 == parsed_handshake_count) {
        auto parsed_record_handshake = incoming_record.get_handshakes().getat(0);
        _test_case.assert((nullptr != parsed_record_handshake) && (tls_handshake_type_t::new_session_ticket == parsed_record_handshake->get_type()), __FUNCTION__,
                          "dispatch NewSessionTicket through the TLS record reader");
    }
    const auto& record_client_secrets = record_client_session.get_tls_protection().get_secrets();
    const auto& record_ticket_state = record_client_session.get_session_info(from_server).get_keyvalue();
    _test_case.assert(ticket_identity == record_client_secrets.get(tls_secret_t::new_session_ticket_pending), __FUNCTION__,
                      "stage the opaque ticket parsed from the TLS record");
    _test_case.assert(1 == record_ticket_state.get(session_ticket_pending), __FUNCTION__, "keep the record-parsed ticket pending until Server Finished");
    _test_case.assert(3600 == record_ticket_state.get(session_ticket_pending_lifetime), __FUNCTION__,
                      "retain the ticket lifetime as pending metadata from the TLS record");
}

void test_tls12_new_session_ticket_requires_client_finished() {
    // Scenario under test: TLS 1.2 NewSessionTicket issuance requires authenticated Client Finished.
    // Action: attempt ticket issuance before and after the client's Finished.
    // Expected: reject premature issuance and allow renewal only after client authentication.

    // RFC 5077: the server issues NewSessionTicket only after authenticating
    // the client's Finished. The client must reject a ticket received earlier.
    _test_case.begin("TLS 1.2 NewSessionTicket requires client Finished");

    const binary_t ticket_identity{0x10, 0x20, 0x30, 0x40};
    tls_session premature_server;
    premature_server.set_type(session_type_t::tls);
    auto& server_protection = premature_server.get_tls_protection();
    server_protection.set_tls_version(tls1_2);
    server_protection.get_secrets().assign(tls_secret_t::new_session_ticket, ticket_identity);
    premature_server.get_session_info(from_server).get_keyvalue().set(session_ticket_lifetime, 3600);

    tls_handshake_new_session_ticket outgoing(&premature_server);
    binary_t premature_wire;
    return_t ret = outgoing.write(from_server, premature_wire);
    _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "refuse to issue a ticket before client Finished is authenticated");
    _test_case.assert(premature_wire.empty(), __FUNCTION__, "emit no NewSessionTicket before client Finished");

    const binary_t valid_ticket_wire{0x04, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x04, 0x10, 0x20, 0x30, 0x40};
    tls_session premature_client;
    premature_client.set_type(session_type_t::tls);
    premature_client.get_tls_protection().set_tls_version(tls1_2);
    tls_handshake_new_session_ticket incoming(&premature_client);
    size_t pos = 0;
    ret = incoming.read(from_server, valid_ticket_wire.data(), valid_ticket_wire.size(), pos);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a ticket received before the client's Finished");
    _test_case.assert(premature_client.get_tls_protection().get_secrets().get(tls_secret_t::new_session_ticket).empty(), __FUNCTION__,
                      "do not publish an out-of-order ticket");
    size_t unexpected_message_count = test_count_fatal_alert(premature_client, from_server, tls_alertdesc_t::unexpected_message);
    _test_case.assert(1 == unexpected_message_count, __FUNCTION__, "queue exactly one fatal unexpected_message for an out-of-order ticket");

    tls_session staged_client;
    staged_client.set_type(session_type_t::tls);
    staged_client.get_tls_protection().set_tls_version(tls1_2);
    staged_client.get_tls_protection().set_cipher_suite(0xc02f);
    staged_client.update_session_status(session_status_client_finished);
    tls_handshake_new_session_ticket staged_incoming(&staged_client);
    size_t staged_pos = 0;
    ret = staged_incoming.read(from_server, valid_ticket_wire.data(), valid_ticket_wire.size(), staged_pos);
    _test_case.test(ret, __FUNCTION__, "accept a TLS 1.2 ticket after the client's Finished");
    auto& staged_secrets = staged_client.get_tls_protection().get_secrets();
    auto& staged_ticket_state = staged_client.get_session_info(from_server).get_keyvalue();
    _test_case.assert(staged_secrets.get(tls_secret_t::new_session_ticket).empty(), __FUNCTION__, "keep the received ticket unpublished before server Finished");
    _test_case.assert(ticket_identity == staged_secrets.get(tls_secret_t::new_session_ticket_pending), __FUNCTION__, "retain the opaque ticket in pending state");
    _test_case.assert(1 == staged_ticket_state.get(session_ticket_pending), __FUNCTION__, "mark the ticket as pending authentication");
    _test_case.assert(0 == staged_ticket_state.get(session_ticket_lifetime), __FUNCTION__, "do not publish lifetime metadata before server Finished");
}

void test_tls12_server_ticket_confirmation_store() {
    // Scenario under test: TLS 1.2 server-side ticket staging and confirmation.
    // Action: stage ticket identities and confirm or decline their cache entries.
    // Expected: expose only confirmed tickets as eligible resumption candidates.

    _test_case.begin("TLS 1.2 server ticket confirmation store");

    tls_session session;
    session.set_type(session_type_t::tls);

    tls1_2_resumption_ticket initial;
    initial.identity = binary_t{0x10, 0x20};
    initial.master_secret = binary_t(48, 0x11);
    initial.server_name = binary_t{'a', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e'};
    initial.alpn = binary_t{'h', '2'};
    initial.lifetime = 3600;
    initial.timestamp = 1000;
    initial.version = tls1_2;
    initial.cipher_suite = 0xc02f;
    initial.extended_master_secret = true;
    initial.encrypt_then_mac = true;

    session.stage_tls1_2_resumption_ticket(initial);
    _test_case.assert(session.get_tls1_2_resumption_tickets().empty(), __FUNCTION__, "keep a newly staged TLS 1.2 ticket out of the active cache");
    _test_case.assert(1 == session.get_pending_tls1_2_resumption_tickets().size(), __FUNCTION__, "retain the staged TLS 1.2 ticket as pending");
    tls1_2_resumption_ticket cached;
    bool cached_found_at_937 = session.find_tls1_2_resumption_ticket(initial.identity, cached);
    _test_case.assert(false == cached_found_at_937, __FUNCTION__, "do not expose an unconfirmed TLS 1.2 ticket to lookup");

    const binary_t initial_identity{0x10, 0x20};
    bool ticket_confirmed = session.confirm_tls1_2_resumption_ticket(initial_identity);
    _test_case.assert(ticket_confirmed, __FUNCTION__, "activate the TLS 1.2 ticket after confirmation");
    _test_case.assert(session.get_pending_tls1_2_resumption_tickets().empty(), __FUNCTION__, "remove the confirmed ticket from pending state");

    bool found = session.find_tls1_2_resumption_ticket(initial_identity, cached);
    _test_case.assert(found, __FUNCTION__, "find the confirmed TLS 1.2 ticket by opaque identity");
    if (found) {
        _test_case.assert(binary_t(48, 0x11) == cached.master_secret, __FUNCTION__, "retain the original 48-byte master secret");
        _test_case.assert(cached.extended_master_secret, __FUNCTION__, "retain the original EMS state");
        _test_case.assert(cached.encrypt_then_mac, __FUNCTION__, "retain the original EtM state");
        _test_case.assert(0xc02f == cached.cipher_suite && tls1_2 == cached.version, __FUNCTION__, "retain the negotiated TLS version and cipher suite");
        _test_case.assert(binary_t{'a', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e'} == cached.server_name, __FUNCTION__, "retain the SNI binding");
        _test_case.assert(binary_t{'h', '2'} == cached.alpn, __FUNCTION__, "retain the ALPN binding");
        _test_case.assert(3600 == cached.lifetime && 1000 == cached.timestamp, __FUNCTION__, "retain ticket lifetime and issuance timestamp");
    }

    tls1_2_resumption_ticket renewal = cached;
    // Reuse the same opaque bytes deliberately: pending TLS 1.2 state must
    // not overwrite the active TLS 1.2 record before confirmation.
    renewal.identity = initial_identity;
    renewal.master_secret = binary_t(48, 0x22);
    session.stage_tls1_2_resumption_ticket(renewal);
    session.discard_tls12_pending_resumption_ticket(renewal.identity);
    _test_case.assert(session.get_pending_tls1_2_resumption_tickets().empty(), __FUNCTION__, "discard an unconfirmed TLS 1.2 ticket with a colliding identity");
    bool cached_found_at_964 = session.find_tls1_2_resumption_ticket(initial_identity, cached);
    _test_case.assert(cached_found_at_964, __FUNCTION__, "preserve the active TLS 1.2 ticket when a colliding renewal is discarded");
    _test_case.assert(binary_t(48, 0x11) == cached.master_secret, __FUNCTION__, "retain the prior Master Secret after discarding a colliding renewal");

    tls_resumption_ticket tls13;
    tls13.identity = initial_identity;
    tls13.psk = binary_t(32, 0x33);
    session.store_resumption_ticket(tls13);
    _test_case.assert(1 == session.get_resumption_tickets().size(), __FUNCTION__, "retain the TLS 1.3 PSK ticket with the same opaque identity bytes");
    _test_case.assert(1 == session.get_tls1_2_resumption_tickets().size(), __FUNCTION__, "keep TLS 1.2 and TLS 1.3 ticket stores independent despite identity collision");
    tls_resumption_ticket cached_tls13;
    bool cached_tls13_found_at_975 = session.find_resumption_ticket(initial_identity, cached_tls13);
    _test_case.assert(cached_tls13_found_at_975, __FUNCTION__, "look up the TLS 1.3 ticket independently by the colliding identity");
    _test_case.assert(binary_t(32, 0x33) == cached_tls13.psk, __FUNCTION__, "retain the TLS 1.3 PSK under its own ticket-store namespace");
    bool cached_found_at_977 = session.find_tls1_2_resumption_ticket(initial_identity, cached);
    _test_case.assert(cached_found_at_977, __FUNCTION__, "retain the TLS 1.2 ticket under its own ticket-store namespace");
    _test_case.assert(binary_t(48, 0x11) == cached.master_secret, __FUNCTION__, "preserve the TLS 1.2 Master Secret beside the TLS 1.3 PSK");

    session.remove_resumption_ticket(initial_identity);
    bool cached_tls13_found_at_981 = session.find_resumption_ticket(initial_identity, cached_tls13);
    _test_case.assert(false == cached_tls13_found_at_981, __FUNCTION__, "remove only the TLS 1.3 ticket from its own store");
    bool cached_found_at_982 = session.find_tls1_2_resumption_ticket(initial_identity, cached);
    _test_case.assert(cached_found_at_982, __FUNCTION__, "do not remove a TLS 1.2 ticket when the TLS 1.3 identity matches");
    session.store_resumption_ticket(tls13);

    session.stage_tls1_2_resumption_ticket(renewal);
    session.reset_session_status();
    _test_case.assert(session.get_pending_tls1_2_resumption_tickets().empty(), __FUNCTION__, "discard pending TLS 1.2 server tickets on handshake reset");
    bool cached_found_at_988 = session.find_tls1_2_resumption_ticket(initial_identity, cached);
    _test_case.assert(cached_found_at_988, __FUNCTION__, "preserve confirmed TLS 1.2 tickets across handshake reset");
    _test_case.assert(binary_t(48, 0x11) == cached.master_secret, __FUNCTION__, "do not let colliding pending state replace the confirmed TLS 1.2 Master Secret");
    _test_case.assert(1 == session.get_resumption_tickets().size(), __FUNCTION__, "preserve TLS 1.3 PSK tickets across TLS 1.2 pending-state cleanup");
    bool cached_tls13_found_at_991 = session.find_resumption_ticket(initial_identity, cached_tls13);
    _test_case.assert(cached_tls13_found_at_991, __FUNCTION__, "preserve the same-identity TLS 1.3 ticket across TLS 1.2 cleanup");

    auto shared_store = std::make_shared<tls1_2_resumption_ticket_store>();
    tls_session issuing_connection;
    tls_session resuming_connection;
    issuing_connection.set_tls1_2_resumption_ticket_store(shared_store);
    resuming_connection.set_tls1_2_resumption_ticket_store(shared_store);

    tls1_2_resumption_ticket cross_connection_ticket = initial;
    cross_connection_ticket.identity = binary_t{0x50, 0x60};
    issuing_connection.stage_tls1_2_resumption_ticket(cross_connection_ticket);
    bool ticket_published = issuing_connection.confirm_tls1_2_resumption_ticket(cross_connection_ticket.identity);
    _test_case.assert(ticket_published, __FUNCTION__, "publish a confirmed ticket to the server-wide store");

    tls1_2_resumption_ticket resumed_ticket;
    bool resumed_ticket_found_at_1006 = resuming_connection.find_tls1_2_resumption_ticket(cross_connection_ticket.identity, resumed_ticket);
    _test_case.assert(resumed_ticket_found_at_1006, __FUNCTION__, "find a ticket issued by a different TLS connection");
    _test_case.assert(cross_connection_ticket.master_secret == resumed_ticket.master_secret, __FUNCTION__,
                      "retain the master secret across independent TLS connection sessions");

    tls_session isolated_connection;
    bool resumed_ticket_found_at_1012 = isolated_connection.find_tls1_2_resumption_ticket(cross_connection_ticket.identity, resumed_ticket);
    _test_case.assert(false == resumed_ticket_found_at_1012, __FUNCTION__, "keep the default per-session ticket store isolated from another server store");

    issuing_connection.remove_tls1_2_resumption_ticket(cross_connection_ticket.identity);
    bool resumed_ticket_found_at_1016 = resuming_connection.find_tls1_2_resumption_ticket(cross_connection_ticket.identity, resumed_ticket);
    _test_case.assert(false == resumed_ticket_found_at_1016, __FUNCTION__, "remove a TLS 1.2 ticket from the shared server store across connection sessions");
    _test_case.assert(1 == session.get_resumption_tickets().size(), __FUNCTION__, "keep the independent TLS 1.3 ticket when removing a TLS 1.2 identity");

    // Confirmation, unlike staging or discard, may replace an active record
    // when a renewed opaque identity happens to collide with the old bytes.
    renewal.master_secret = binary_t(48, 0x22);
    renewal.lifetime = 1800;
    session.stage_tls1_2_resumption_ticket(renewal);
    bool cached_found_at_1025 = session.find_tls1_2_resumption_ticket(initial_identity, cached);
    _test_case.assert(cached_found_at_1025, __FUNCTION__, "keep the old TLS 1.2 ticket visible while a colliding renewal is pending");
    _test_case.assert(binary_t(48, 0x11) == cached.master_secret, __FUNCTION__, "retain the old Master Secret until the colliding renewal is confirmed");
    bool renewal_confirmed = session.confirm_tls1_2_resumption_ticket(initial_identity);
    _test_case.assert(renewal_confirmed, __FUNCTION__, "confirm a renewed TLS 1.2 ticket with the same opaque identity");
    bool cached_found_at_1030 = session.find_tls1_2_resumption_ticket(initial_identity, cached);
    _test_case.assert(cached_found_at_1030, __FUNCTION__, "look up the confirmed replacement under its opaque identity");
    _test_case.assert(binary_t(48, 0x22) == cached.master_secret && 1800 == cached.lifetime, __FUNCTION__, "replace the active TLS 1.2 ticket only after confirmation");
}

void test_tls_transcript_hash_requires_negotiated_cipher_suite() {
    // Scenario under test: transcript hashing before cipher-suite negotiation.
    // Action: update a TLS transcript while no cipher suite has been selected.
    // Expected: report an internal not-ready state, not an unsupported capability.
    _test_case.begin("TLS transcript hash requires a negotiated cipher suite");

    tls_session session;
    session.set_type(session_type_t::tls);
    session.get_tls_protection().set_tls_version(tls1_3);

    const binary_t handshake_message = {0x01, 0x00, 0x00, 0x00};
    return_t ret = session.get_tls_protection().update_transcript_hash(&session, handshake_message.data(), handshake_message.size());
    _test_case.assert(errorcode_t::not_ready == ret, __FUNCTION__, "report transcript hashing as not ready before cipher-suite negotiation");
    _test_case.assert(error_category_t::error_category_severe == error_advisor::get_instance()->categoryof(ret), __FUNCTION__,
                      "classify the missing negotiated cipher suite as a severe state error rather than a skip");
}
