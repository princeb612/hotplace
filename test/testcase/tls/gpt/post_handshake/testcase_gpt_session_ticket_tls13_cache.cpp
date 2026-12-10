/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_session_ticket_tls13_cache.cpp
 * @author GPT
 * @desc   TLS 1.3 client ticket-cache independence, metadata retention, and nonce uniqueness.
 */

#include <algorithm>
#include <chrono>
#include <memory>
#include <type_traits>
#include <utility>
#include <vector>

#include "testcase_gpt_common.hpp"

static void test_tls13_multiple_new_session_tickets_are_cached_independently() {
    // Scenario under test: a TLS 1.3 client retains multiple NewSessionTicket identities independently on one connection.
    // Action: receive two tickets with different nonces, identities, lifetimes, age_add values, SNI, and ALPN context.
    // Expected: retain both independently derived PSKs and all per-ticket metadata without overwriting the earlier ticket.
    _test_case.begin("TLS 1.3 client caches multiple NewSessionTicket messages independently");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    protection.get_secrets().assign(tls_secret_t::res_master, binary_t(32, 0x11));
    const binary_t expected_alpn{0x02, 'h', '2'};
    protection.get_secrets().assign(tls_secret_t::alpn, expected_alpn);
    session.set_client_server_name({'E', 'X', 'A', 'M', 'P', 'L', 'E', '.', 'C', 'O', 'M'});
    return_t finished_ret = session.update_session_status(session_status_server_finished);
    _test_case.test(finished_ret, __FUNCTION__, "model authenticated server Finished before receiving NewSessionTicket");
    if (errorcode_t::success == finished_ret) {
        finished_ret = session.update_session_status(session_status_client_finished);
        _test_case.test(finished_ret, __FUNCTION__, "model client Finished before caching post-handshake NewSessionTicket");
    }

    auto make_ticket = [](uint32 lifetime, uint32 age_add, const binary_t& nonce, const binary_t& identity) {
        uint32 body_size = t_narrow_cast(13 + nonce.size() + identity.size());
        binary_stream stream;
        stream.set_endian(true)
            .append(static_cast<byte_t>(tls_handshake_type_t::new_session_ticket))
            .append24(body_size)
            .append(lifetime)
            .append(age_add)
            .append(static_cast<uint8>(nonce.size()))
            .append(nonce)
            .append(t_narrow_cast<uint16>(identity.size()))
            .append(identity)
            .append(uint16(0));  // empty extensions
        return std::move(stream.get());
    };

    const binary_t nonce1 = {0x01, 0x02};
    const binary_t nonce2 = {0x03, 0x04};
    const binary_t identity1 = {0xa1, 0x01};
    const binary_t identity2 = {0xa2, 0x02};

    static_assert(std::is_same<decltype(t_narrow_cast<uint16>(size_t())), uint16>::value, "an explicitly typed narrow cast returns its destination type");
    const uint16 max_identity_length = t_narrow_cast<uint16>(static_cast<size_t>(0xffff));
    _test_case.assert(0xffff == max_identity_length, __FUNCTION__, "accept the maximum uint16 narrowing boundary");
#ifdef DEBUG
    bool rejected_oversized_identity_length = false;
    try {
        t_narrow_cast<uint16>(static_cast<size_t>(0x10000));
    } catch (const exception& e) {
        rejected_oversized_identity_length = (errorcode_t::miscast_narrow == e.get_errorcode());
    }
    _test_case.assert(rejected_oversized_identity_length, __FUNCTION__, "reject a size_t value beyond the uint16 boundary in DEBUG builds");
#endif

    binary_t wire1 = make_ticket(3600, 0x10203040, nonce1, identity1);
    binary_t wire2 = make_ticket(1800, 0x50607080, nonce2, identity2);

    tls_handshake_new_session_ticket ticket1(&session);
    size_t pos1 = 0;
    return_t ret = ticket1.read(from_server, wire1.data(), wire1.size(), pos1);
    _test_case.test(ret, __FUNCTION__, "receive the first NewSessionTicket");
    _test_case.assert(wire1.size() == pos1, __FUNCTION__, "consume the first complete NewSessionTicket");

    tls_handshake_new_session_ticket ticket2(&session);
    size_t pos2 = 0;
    ret = ticket2.read(from_server, wire2.data(), wire2.size(), pos2);
    _test_case.test(ret, __FUNCTION__, "receive a second NewSessionTicket on the same connection");
    _test_case.assert(wire2.size() == pos2, __FUNCTION__, "consume the second complete NewSessionTicket");

    auto cached_tickets = session.get_resumption_tickets();
    _test_case.assert(2 == cached_tickets.size(), __FUNCTION__, "retain both received ticket entries instead of overwriting the first");
    tls13_resumption_ticket cached1;
    tls13_resumption_ticket cached2;
    bool cached1_found_at_352 = session.find_resumption_ticket(identity1, cached1);
    _test_case.assert(cached1_found_at_352, __FUNCTION__, "find the first ticket by its identity");
    bool cached2_found_at_353 = session.find_resumption_ticket(identity2, cached2);
    _test_case.assert(cached2_found_at_353, __FUNCTION__, "find the second ticket by its identity");
    if (cached1_found_at_352 && cached2_found_at_353) {
        _test_case.assert(nonce1 == cached1.nonce, __FUNCTION__, "retain the first ticket nonce");
        _test_case.assert(nonce2 == cached2.nonce, __FUNCTION__, "retain the second ticket nonce");
        _test_case.assert(cached1.psk != cached2.psk, __FUNCTION__, "retain independently derived PSKs for the two ticket nonces");
        _test_case.assert(3600 == cached1.lifetime && 1800 == cached2.lifetime, __FUNCTION__, "retain each ticket's own lifetime");
        const binary_t expected_server_name = {'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm'};
        _test_case.assert(expected_server_name == cached1.server_name && expected_server_name == cached2.server_name, __FUNCTION__,
                          "associate each received NewSessionTicket with the normalized ClientHello SNI");
        _test_case.assert(expected_alpn == cached1.alpn && expected_alpn == cached2.alpn, __FUNCTION__,
                          "associate each received NewSessionTicket with the negotiated ALPN protocol");
        _test_case.assert(static_cast<uint16>(tls1_3) == cached1.version && static_cast<uint16>(tls1_3) == cached2.version, __FUNCTION__,
                          "retain the TLS version associated with each received ticket");
        _test_case.assert(0x10203040 == cached1.age_add && 0x50607080 == cached2.age_add, __FUNCTION__, "retain each ticket's own age_add");
    }
    _test_case.assert(identity2 == protection.get_secrets().get(tls_secret_t::new_session_ticket), __FUNCTION__,
                      "keep the legacy singleton view pointed at the most recently received ticket");
}

static void test_tls13_new_session_ticket_nonce_uniqueness() {
    // Scenario under test: TLS 1.3 NewSessionTicket nonces are unique within a connection and across connections of one server process.
    // Action: issue multiple tickets on one connection and generate a nonce for a separate connection.
    // Expected: emit complete nonces and never reuse a nonce within or across the tested connections.
    _test_case.begin("TLS 1.3 NewSessionTicket nonce uniqueness per connection");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    protection.get_secrets().assign(tls_secret_t::res_master, binary_t(32, 0x11));
    const binary_t expected_issued_alpn{0x02, 'h', '2'};
    protection.get_secrets().assign(tls_secret_t::alpn, expected_issued_alpn);
    session.get_keyvalue().set(session_client_psk_modes_present, 1);
    session.get_keyvalue().set(session_client_psk_modes, 0x02);
    return_t finished_ret = session.update_session_status(session_status_server_finished);
    _test_case.test(finished_ret, __FUNCTION__, "establish server Finished before issuing NewSessionTicket");

    std::vector<binary_t> nonces;
    for (size_t i = 0; i < 3; ++i) {
        tls_handshake_new_session_ticket ticket(&session);
        binary_t wire;
        return_t ret = ticket.write(from_server, wire);
        _test_case.test(ret, __FUNCTION__, "serialize another NewSessionTicket on the same connection");
        if (errorcode_t::success != ret) {
            continue;
        }

        if (wire.size() < 13) {
            _test_case.assert(false, __FUNCTION__, "emit a complete ticket nonce field");
            continue;
        }
        uint8 nonce_length = wire[12];
        _test_case.assert(24 == nonce_length, __FUNCTION__, "encode the ticket nonce as a 16-byte random prefix and eight-byte sequence");
        if (wire.size() < static_cast<size_t>(13) + nonce_length) {
            _test_case.assert(false, __FUNCTION__, "include the complete ticket nonce in the NST body");
            continue;
        }
        nonces.emplace_back(wire.begin() + 13, wire.begin() + 13 + nonce_length);
    }

    _test_case.assert(3 == nonces.size(), __FUNCTION__, "generate all three NewSessionTicket messages");

    // RFC 8446 requires uniqueness among tickets issued on this connection.
    // The process-wide sequence additionally distinguishes connections in
    // the same process; this is stronger than the per-connection requirement.
    tls_session another_connection;
    another_connection.set_type(session_type_t::tls);
    binary_t another_nonce;
    return_t another_ret = another_connection.generate_ticket_nonce(another_nonce);
    _test_case.test(another_ret, __FUNCTION__, "generate a nonce for a separate TLS connection");
    for (const auto& nonce : nonces) {
        _test_case.assert(nonce != another_nonce, __FUNCTION__, "do not reuse a ticket nonce across connections of the same server process");
    }

    for (size_t i = 0; i < nonces.size(); ++i) {
        for (size_t j = i + 1; j < nonces.size(); ++j) {
            _test_case.assert(nonces[i] != nonces[j], __FUNCTION__, "never reuse a ticket nonce within one connection");
        }
    }

    // A failed per-ticket derivation must not publish a partially updated
    // compatibility view or retain a ticket without its derived PSK.
    {
        tls_session failed_session;
        failed_session.set_type(session_type_t::tls);
        auto& failed_protection = failed_session.get_tls_protection();
        failed_protection.set_tls_version(tls1_3);
        failed_protection.set_cipher_suite(0x1301);
        failed_protection.get_secrets().assign(tls_secret_t::new_session_ticket, binary_t{0xee});
        auto& failed_kv = failed_session.get_session_info(from_server).get_keyvalue();
        failed_kv.set(session_ticket_lifetime, 77);
        failed_kv.set(session_ticket_age_add, 0x11223344);
        failed_kv.set(session_ticket_timestamp, uint64(0x0102030405060708ULL));

        tls_handshake_new_session_ticket failed_ticket(&failed_session);
        binary_t failed_wire;
        return_t failed_ret = failed_ticket.write(from_server, failed_wire);
        _test_case.assert(errorcode_t::success != failed_ret, __FUNCTION__, "do not issue a ticket without resumption_master_secret");
        _test_case.assert(failed_wire.empty(), __FUNCTION__, "do not serialize a partial NewSessionTicket");
        _test_case.assert(failed_session.get_resumption_tickets().empty(), __FUNCTION__, "do not retain a ticket without its derived PSK");
        _test_case.assert(binary_t{0xee} == failed_protection.get_secrets().get(tls_secret_t::new_session_ticket), __FUNCTION__,
                          "preserve the previous ticket identity when issuance fails");
        _test_case.assert(77 == failed_kv.get(session_ticket_lifetime), __FUNCTION__, "preserve the previous ticket lifetime when issuance fails");
        _test_case.assert(0x11223344 == failed_kv.get(session_ticket_age_add), __FUNCTION__, "preserve the previous ticket age_add when issuance fails");
        _test_case.assert(uint64(0x0102030405060708ULL) == failed_kv.get(session_ticket_timestamp), __FUNCTION__,
                          "preserve the previous ticket timestamp when issuance fails");
    }

    auto issued_tickets = session.get_resumption_tickets();
    _test_case.assert(nonces.size() == issued_tickets.size(), __FUNCTION__, "retain every server-issued ticket in the per-ticket store");
    if (nonces.size() == issued_tickets.size()) {
        for (size_t i = 0; i < issued_tickets.size(); ++i) {
            _test_case.assert(nonces[i] == issued_tickets[i].nonce, __FUNCTION__, "associate each issued ticket with its own nonce");
            _test_case.assert(!issued_tickets[i].identity.empty() && !issued_tickets[i].psk.empty(), __FUNCTION__, "retain each issued ticket identity and derived PSK");
            _test_case.assert(static_cast<uint16>(tls1_3) == issued_tickets[i].version, __FUNCTION__, "bind each issued ticket to TLS 1.3");
            _test_case.assert(expected_issued_alpn == issued_tickets[i].alpn, __FUNCTION__, "bind each issued ticket to the negotiated ALPN protocol");
            for (size_t j = i + 1; j < issued_tickets.size(); ++j) {
                _test_case.assert(issued_tickets[i].identity != issued_tickets[j].identity, __FUNCTION__, "issue independently addressable ticket identities");
                _test_case.assert(issued_tickets[i].psk != issued_tickets[j].psk, __FUNCTION__, "derive a distinct PSK for each issued ticket nonce");
            }
        }
    }
}

void testcase_gpt_session_ticket_tls13_cache() {
    test_tls13_multiple_new_session_tickets_are_cached_independently();
    test_tls13_new_session_ticket_nonce_uniqueness();
}
