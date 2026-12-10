/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_store.cpp
 * @author GPT
 * @desc   Independent lifecycle tests for TLS 1.3 resumption-ticket and external-PSK stores.
 */

#include <memory>

#include "testcase_gpt_common.hpp"

static void test_tls13_resumption_ticket_store_api() {
    // Scenario under test: the TLS 1.3 resumption-ticket store preserves its typed CRUD contract.
    // Action: store, snapshot, find, replace, share, and remove opaque ticket identities.
    // Expected: one active entry per identity and visibility only through the configured shared store.
    _test_case.begin("TLS 1.3 resumption ticket store identity lifecycle");

    tls13_resumption_ticket_store store;
    tls13_resumption_ticket ticket;
    ticket.identity = binary_t{0x00, 0x31, 0xff, 0x00};
    ticket.psk = binary_t(32, 0x11);
    ticket.cipher_suite = 0x1301;
    ticket.version = tls1_3;

    store.store(ticket);
    auto snapshot = store.get();
    _test_case.assert(1 == snapshot.size(), __FUNCTION__, "snapshot the stored TLS 1.3 ticket");
    if (1 == snapshot.size()) {
        _test_case.assert(ticket.identity == snapshot[0].identity && ticket.psk == snapshot[0].psk, __FUNCTION__,
                          "preserve the opaque identity and PSK in the typed store");
    }

    tls13_resumption_ticket found;
    bool found_ticket = store.find(ticket.identity, found);
    _test_case.assert(found_ticket, __FUNCTION__, "find a TLS 1.3 ticket by its exact identity");
    if (found_ticket) {
        _test_case.assert(ticket.psk == found.psk && ticket.cipher_suite == found.cipher_suite, __FUNCTION__, "copy the complete ticket record to the lookup result");
    }

    tls13_resumption_ticket replacement = ticket;
    replacement.psk = binary_t(48, 0x22);
    replacement.cipher_suite = 0x1302;
    store.store(replacement);
    snapshot = store.get();
    _test_case.assert(1 == snapshot.size(), __FUNCTION__, "replace an existing identity without adding a duplicate entry");
    if (1 == snapshot.size()) {
        _test_case.assert(replacement.psk == snapshot[0].psk && 0x1302 == snapshot[0].cipher_suite, __FUNCTION__,
                          "replace the ticket payload associated with the same opaque identity");
    }

    auto shared_store = std::make_shared<tls13_resumption_ticket_store>();
    tls_session issuing_connection;
    tls_session resuming_connection;
    issuing_connection.set_tls13_resumption_ticket_store(shared_store);
    resuming_connection.set_tls13_resumption_ticket_store(shared_store);
    issuing_connection.store_resumption_ticket(replacement);
    found_ticket = resuming_connection.find_resumption_ticket(replacement.identity, found);
    _test_case.assert(found_ticket, __FUNCTION__, "share a TLS 1.3 ticket between sessions using the same store");
    _test_case.assert(found_ticket && replacement.psk == found.psk, __FUNCTION__, "preserve the replacement ticket across sessions");

    resuming_connection.remove_resumption_ticket(replacement.identity);
    _test_case.assert(false == issuing_connection.find_resumption_ticket(replacement.identity, found), __FUNCTION__,
                      "remove a ticket from every session sharing the configured store");
    _test_case.assert(store.find(ticket.identity, found), __FUNCTION__, "keep an independent ticket store unaffected by shared-store removal");
    store.remove(ticket.identity);
    _test_case.assert(store.get().empty(), __FUNCTION__, "remove the final TLS 1.3 ticket from its store");
}

static void test_tls13_external_psk_store_api() {
    // Scenario under test: application-provisioned external PSKs remain separate from resumption tickets.
    // Action: provision, retrieve, replace, share, and remove opaque identities; reject malformed records.
    // Expected: exact identity matching and independent shared-store lifecycle.
    _test_case.begin("TLS 1.3 external PSK store provisioning and identity lifecycle");

    tls_external_psk default_psk;
    _test_case.assert(crypto::hash_algorithm_t::sha2_256 == default_psk.hash, __FUNCTION__, "default an unspecified external PSK hash to SHA-256");

    tls_external_psk_store store;
    tls_external_psk psk;
    psk.identity = binary_t{0x00, 0xff, 0x10, 0x00};
    psk.psk = binary_t(16, 0xa5);
    psk.hash = crypto::hash_algorithm_t::sha2_384;
    psk.server_name = binary_t{'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm'};
    psk.alpn = binary_t{0x02, 'h', '2'};

    return_t ret = store.store(psk);
    _test_case.test(ret, __FUNCTION__, "store an application-provisioned external PSK");
    tls_external_psk found;
    bool found_identity = store.find(psk.identity, found);
    _test_case.assert(found_identity, __FUNCTION__, "find an external PSK by its opaque identity");
    if (found_identity) {
        _test_case.assert(psk.psk == found.psk, __FUNCTION__, "retain the provisioned PSK bytes");
        _test_case.assert(psk.hash == found.hash, __FUNCTION__, "retain the PSK-associated hash");
        _test_case.assert(psk.server_name == found.server_name, __FUNCTION__, "retain the optional SNI scope");
        _test_case.assert(psk.alpn == found.alpn, __FUNCTION__, "retain the optional ALPN scope");
    }

    binary_t different_identity = psk.identity;
    different_identity.back() ^= 0x01;
    tls_external_psk missing;
    _test_case.assert(false == store.find(different_identity, missing), __FUNCTION__, "compare opaque identities byte-for-byte");

    tls_external_psk replacement = psk;
    replacement.psk = binary_t(32, 0x5a);
    replacement.hash = crypto::hash_algorithm_t::sha2_256;
    ret = store.store(replacement);
    _test_case.test(ret, __FUNCTION__, "replace an existing external PSK identity");
    auto entries = store.get();
    _test_case.assert(1 == entries.size(), __FUNCTION__, "keep one active record when an identity is reprovisioned");
    if (1 == entries.size()) {
        _test_case.assert(replacement.psk == entries[0].psk && replacement.hash == entries[0].hash, __FUNCTION__,
                          "replace the PSK material and hash atomically for the same identity");
    }

    auto shared_store = std::make_shared<tls_external_psk_store>();
    tls_session first_session;
    tls_session second_session;
    first_session.set_tls13_external_psk_store(shared_store);
    second_session.set_tls13_external_psk_store(shared_store);
    ret = first_session.store_external_psk(psk);
    _test_case.test(ret, __FUNCTION__, "provision an external PSK through the session API");
    tls13_resumption_ticket ticket;
    ticket.identity = psk.identity;
    ticket.psk = binary_t(32, 0x33);
    ticket.cipher_suite = 0x1301;
    first_session.store_resumption_ticket(ticket);
    found_identity = second_session.find_external_psk(psk.identity, found);
    _test_case.assert(found_identity, __FUNCTION__, "share external PSK provisioning across sessions using the same store");
    tls13_resumption_ticket found_ticket;
    _test_case.assert(first_session.find_resumption_ticket(psk.identity, found_ticket), __FUNCTION__,
                      "keep a resumption ticket with the same identity in its separate store");
    auto session_psks = first_session.get_external_psks();
    _test_case.assert(1 == session_psks.size(), __FUNCTION__, "enumerate the configured external PSK store through the session API");

    second_session.remove_external_psk(psk.identity);
    _test_case.assert(false == first_session.find_external_psk(psk.identity, found), __FUNCTION__, "remove an external PSK from every session sharing the store");
    _test_case.assert(first_session.find_resumption_ticket(psk.identity, found_ticket), __FUNCTION__,
                      "removing an external PSK does not remove a resumption ticket with the same identity");

    tls_external_psk invalid = psk;
    invalid.identity.clear();
    _test_case.assert(errorcode_t::invalid_parameter == store.store(invalid), __FUNCTION__, "reject an empty external PSK identity");

    tls_external_psk maximum_identity = psk;
    maximum_identity.identity.assign(0xffff, 0x7f);
    ret = store.store(maximum_identity);
    _test_case.test(ret, __FUNCTION__, "accept an identity at the uint16 wire limit");
    store.remove(maximum_identity.identity);

    invalid = psk;
    invalid.identity.assign(0x10000, 0x01);
    _test_case.assert(errorcode_t::invalid_parameter == store.store(invalid), __FUNCTION__, "reject an identity longer than the uint16 wire limit");

    invalid = psk;
    invalid.psk.assign(15, 0x01);
    _test_case.assert(errorcode_t::invalid_parameter == store.store(invalid), __FUNCTION__, "reject a PSK shorter than the local 128-bit minimum");

    invalid = psk;
    invalid.hash = crypto::hash_algorithm_t::sha1;
    _test_case.assert(errorcode_t::invalid_parameter == store.store(invalid), __FUNCTION__, "reject a hash that is not supported for TLS 1.3 PSK binders");

    invalid = psk;
    invalid.alpn = binary_t{0x03, 'h', '2'};
    _test_case.assert(errorcode_t::invalid_parameter == store.store(invalid), __FUNCTION__, "reject malformed single-ProtocolName ALPN scope");

    store.remove(psk.identity);
    _test_case.assert(false == store.find(psk.identity, found), __FUNCTION__, "remove an external PSK by its exact identity");
}

void testcase_gpt_psk_store() {
    // Exercise each store's CRUD and sharing contract using fresh local stores and sessions.
    test_tls13_resumption_ticket_store_api();
    test_tls13_external_psk_store_api();
}
