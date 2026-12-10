/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_session_ticket_invalid_finished.cpp
 * @author GPT
 * @desc   TLS 1.2 abbreviated SessionTicket renewal rollback after invalid Finished.
 */

#include <chrono>
#include <memory>

#include "testcase_gpt_common.hpp"

class tls12_invalid_finished_handshake : public tls_handshake {
   public:
    explicit tls12_invalid_finished_handshake(tls_session* session) : tls_handshake(tls_handshake_type_t::finished, session) {}

   protected:
    return_t do_write_body(tls_direction_t, binary_t& bin) override {
        // Emit a structurally valid TLS 1.2 Finished body with invalid verify_data.
        bin.assign(12, 0x00);
        return errorcode_t::success;
    }
};

static void test_tls12_abbreviated_ticket_discards_renewal_on_invalid_server_finished() {
    // Scenario under test: client discards an abbreviated-handshake ticket after invalid Server Finished.
    // Action: receive a replacement ticket and then fail Server Finished authentication.
    // Expected: discard the pending renewal instead of publishing it to the client cache.

    // A replacement ticket received in the abbreviated server flight must
    // remain pending until Server Finished has been authenticated.
    _test_case.begin("TLS 1.2 abbreviated renewal is discarded after invalid Server Finished");

    auto client_store = std::make_shared<tls12_resumption_ticket_store>();
    auto server_store = std::make_shared<tls12_resumption_ticket_store>();

    tls12_resumption_ticket original_ticket;
    original_ticket.identity = binary_t{0x91, 0x92, 0x93, 0x94};
    original_ticket.master_secret = binary_t(48, 0x5a);
    original_ticket.lifetime = 3600;
    original_ticket.timestamp = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    original_ticket.version = static_cast<uint16>(tls1_2);
    original_ticket.cipher_suite = 0xc02f;
    original_ticket.extended_master_secret = true;

    tls_session client;
    tls_session server;
    client.set_type(session_type_t::tls);
    server.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_2);
    server.get_tls_protection().set_tls_version(tls1_2);
    client.set_tls1_2_resumption_ticket_store(client_store);
    server.set_tls1_2_resumption_ticket_store(server_store);
    client.stage_tls1_2_resumption_ticket(original_ticket);
    server.stage_tls1_2_resumption_ticket(original_ticket);
    bool client_original_ticket_confirmed = client.confirm_tls1_2_resumption_ticket(original_ticket.identity);
    _test_case.assert(client_original_ticket_confirmed, __FUNCTION__, "activate the client's original ticket");
    bool server_original_ticket_confirmed = server.confirm_tls1_2_resumption_ticket(original_ticket.identity);
    _test_case.assert(server_original_ticket_confirmed, __FUNCTION__, "activate the server's original ticket");

    client.get_keyvalue().set(session_client_session_ticket_offer_enabled, 1);
    auto client_hello = new tls_handshake_client_hello(&client);
    client_hello->get_extensions().add(tls_extension_type_t::extended_master_secret, from_client, client_hello, nullptr);
    return_t ret = client_hello->add_ciphersuite(original_ticket.cipher_suite);
    _test_case.test(ret, __FUNCTION__, "configure the abbreviated ClientHello");
    if (errorcode_t::success != ret) {
        client_hello->release();
        return;
    }

    tls_record_handshake outgoing_client_hello(&client);
    outgoing_client_hello << client_hello;
    binary_t client_hello_wire;
    ret = outgoing_client_hello.write(from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "write ClientHello with the confirmed ticket");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_handshake incoming_client_hello(&server);
    size_t client_hello_pos = 0;
    ret = incoming_client_hello.read(from_client, client_hello_wire.data(), client_hello_wire.size(), client_hello_pos);
    _test_case.test(ret, __FUNCTION__, "accept the original ticket on the server");
    if (errorcode_t::success != ret) {
        return;
    }
    server.get_session_info(from_server).set_status(tls_handshake_type_t::client_hello);
    _test_case.assert(1 == server.get_keyvalue().get(session_tls1_2_ticket_candidate), __FUNCTION__, "select the original ticket for abbreviated resumption");

    auto server_hello = new tls_handshake_server_hello(&server);
    server_hello->set_version(tls1_2);
    ret = server_hello->set_cipher_suite(original_ticket.cipher_suite);
    _test_case.test(ret, __FUNCTION__, "select the original cipher suite");
    server_hello->set_random(binary_t(32, 0x6a));
    tls_record_handshake outgoing_server_hello(&server);
    outgoing_server_hello << server_hello;
    binary_t server_hello_wire;
    ret = outgoing_server_hello.write(from_server, server_hello_wire);
    _test_case.test(ret, __FUNCTION__, "write ServerHello for abbreviated resumption");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_handshake incoming_server_hello(&client);
    size_t server_hello_pos = 0;
    ret = incoming_server_hello.read(from_server, server_hello_wire.data(), server_hello_wire.size(), server_hello_pos);
    _test_case.test(ret, __FUNCTION__, "accept ServerHello and confirm abbreviated resumption");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == client.get_keyvalue().get(session_tls1_2_ticket_resumed), __FUNCTION__, "recognize abbreviated resumption on the client");

    const binary_t renewal_identity{0xa1, 0xa2, 0xa3, 0xa4};
    server.get_tls_protection().get_secrets().assign(tls_secret_t::new_session_ticket, renewal_identity);
    server.get_session_info(from_server).get_keyvalue().set(session_ticket_lifetime, 1800);
    tls_handshake_new_session_ticket outgoing_ticket(&server);
    binary_t ticket_wire;
    ret = outgoing_ticket.write(from_server, ticket_wire);
    _test_case.test(ret, __FUNCTION__, "write a replacement ticket before Server Finished");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_handshake_new_session_ticket incoming_ticket(&client);
    size_t ticket_pos = 0;
    ret = incoming_ticket.read(from_server, ticket_wire.data(), ticket_wire.size(), ticket_pos);
    _test_case.test(ret, __FUNCTION__, "receive the replacement ticket in the abbreviated flight");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(renewal_identity == client.get_tls_protection().get_secrets().get(tls_secret_t::new_session_ticket_pending), __FUNCTION__,
                      "keep the replacement ticket pending before Server Finished");

    tls_record_change_cipher_spec server_ccs(&server);
    binary_t server_ccs_wire;
    ret = server_ccs.write(from_server, server_ccs_wire);
    _test_case.test(ret, __FUNCTION__, "write server CCS");
    if (errorcode_t::success != ret) {
        return;
    }
    tls_records incoming_server_ccs;
    ret = incoming_server_ccs.read(&client, from_server, server_ccs_wire);
    _test_case.test(ret, __FUNCTION__, "read server CCS");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_handshake outgoing_invalid_server_finished(&server);
    outgoing_invalid_server_finished << new tls12_invalid_finished_handshake(&server);
    binary_t invalid_server_finished_wire;
    ret = outgoing_invalid_server_finished.write(from_server, invalid_server_finished_wire);
    _test_case.test(ret, __FUNCTION__, "write a protected Server Finished with invalid verify_data");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records incoming_invalid_server_finished;
    ret = incoming_invalid_server_finished.read(&client, from_server, invalid_server_finished_wire);
    _test_case.assert(errorcode_t::verification_failure == ret, __FUNCTION__, "reject Server Finished whose verify_data does not authenticate the abbreviated handshake");

    const auto& client_secrets = client.get_tls_protection().get_secrets();
    const auto& pending_state = client.get_session_info(from_server).get_keyvalue();
    _test_case.assert(client_secrets.get(tls_secret_t::new_session_ticket_pending).empty(), __FUNCTION__,
                      "discard pending replacement ticket bytes after Server Finished authentication fails");
    _test_case.assert(0 == pending_state.get(session_ticket_pending), __FUNCTION__,
                      "clear the pending replacement ticket flag after Server Finished authentication fails");
    _test_case.assert(0 == pending_state.get(session_ticket_pending_lifetime), __FUNCTION__,
                      "clear pending replacement lifetime after Server Finished authentication fails");
    _test_case.assert(0 == pending_state.get(session_ticket_pending_timestamp), __FUNCTION__,
                      "clear pending replacement timestamp after Server Finished authentication fails");
    tls12_resumption_ticket unconfirmed_renewal;
    bool unconfirmed_renewal_found_at_2650 = client.find_tls1_2_resumption_ticket(renewal_identity, unconfirmed_renewal);
    _test_case.assert(false == unconfirmed_renewal_found_at_2650, __FUNCTION__, "do not publish the unauthenticated replacement ticket");
    tls12_resumption_ticket retained_original;
    bool retained_original_found_at_2653 = client.find_tls1_2_resumption_ticket(original_ticket.identity, retained_original);
    _test_case.assert(retained_original_found_at_2653, __FUNCTION__, "preserve the previously confirmed client ticket");
    if (retained_original_found_at_2653) {
        _test_case.assert(original_ticket.master_secret == retained_original.master_secret, __FUNCTION__,
                          "preserve the original Master Secret after failed replacement authentication");
    }

    size_t handshake_failure_count = test_count_fatal_alert(client, from_server, tls_alertdesc_t::handshake_failure);
    _test_case.assert(1 == handshake_failure_count, __FUNCTION__, "queue exactly one fatal handshake_failure for invalid Server Finished");
}

static void test_tls12_abbreviated_ticket_discards_renewal_on_invalid_client_finished() {
    // Scenario under test: server discards an abbreviated-handshake renewal after invalid Client Finished.
    // Action: stage a replacement ticket and then fail Client Finished authentication.
    // Expected: keep the renewal unpublished and discard it after authentication failure.

    // RFC 5077: a server-side renewal remains pending until the abbreviated
    // handshake's Client Finished has been authenticated.
    _test_case.begin("TLS 1.2 abbreviated renewal is discarded after invalid Client Finished");

    auto client_store = std::make_shared<tls12_resumption_ticket_store>();
    auto server_store = std::make_shared<tls12_resumption_ticket_store>();

    tls12_resumption_ticket original_ticket;
    original_ticket.identity = binary_t{0x91, 0x92, 0x93, 0x94};
    original_ticket.master_secret = binary_t(48, 0x5a);
    original_ticket.lifetime = 3600;
    original_ticket.timestamp = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    original_ticket.version = static_cast<uint16>(tls1_2);
    original_ticket.cipher_suite = 0xc02f;
    original_ticket.extended_master_secret = true;

    tls_session client;
    tls_session server;
    client.set_type(session_type_t::tls);
    server.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_2);
    server.get_tls_protection().set_tls_version(tls1_2);
    client.set_tls1_2_resumption_ticket_store(client_store);
    server.set_tls1_2_resumption_ticket_store(server_store);
    client.stage_tls1_2_resumption_ticket(original_ticket);
    server.stage_tls1_2_resumption_ticket(original_ticket);
    bool client_original_ticket_confirmed = client.confirm_tls1_2_resumption_ticket(original_ticket.identity);
    _test_case.assert(client_original_ticket_confirmed, __FUNCTION__, "activate the client's original ticket");
    bool server_original_ticket_confirmed = server.confirm_tls1_2_resumption_ticket(original_ticket.identity);
    _test_case.assert(server_original_ticket_confirmed, __FUNCTION__, "retain the server's original confirmed ticket");

    client.get_keyvalue().set(session_client_session_ticket_offer_enabled, 1);
    auto client_hello = new tls_handshake_client_hello(&client);
    client_hello->get_extensions().add(tls_extension_type_t::extended_master_secret, from_client, client_hello, nullptr);
    return_t ret = client_hello->add_ciphersuite(original_ticket.cipher_suite);
    _test_case.test(ret, __FUNCTION__, "configure the abbreviated-resumption ClientHello");
    tls_record_handshake outgoing_client_hello(&client);
    outgoing_client_hello << client_hello;
    binary_t client_hello_wire;
    ret = outgoing_client_hello.write(from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "write ClientHello with the confirmed ticket");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_handshake incoming_client_hello(&server);
    size_t client_hello_pos = 0;
    ret = incoming_client_hello.read(from_client, client_hello_wire.data(), client_hello_wire.size(), client_hello_pos);
    _test_case.test(ret, __FUNCTION__, "accept the original ticket on the server");
    if (errorcode_t::success != ret) {
        return;
    }
    server.get_session_info(from_server).set_status(tls_handshake_type_t::client_hello);
    _test_case.assert(1 == server.get_keyvalue().get(session_tls1_2_ticket_candidate), __FUNCTION__, "select the original ticket for abbreviated resumption");

    const binary_t renewal_identity{0xa1, 0xa2, 0xa3, 0xa4};
    server.get_tls_protection().get_secrets().assign(tls_secret_t::new_session_ticket, renewal_identity);
    server.get_session_info(from_server).get_keyvalue().set(session_ticket_lifetime, 1800);

    auto server_hello = new tls_handshake_server_hello(&server);
    server_hello->set_version(tls1_2);
    ret = server_hello->set_cipher_suite(original_ticket.cipher_suite);
    _test_case.test(ret, __FUNCTION__, "select the original cipher suite");
    server_hello->set_random(binary_t(32, 0x6a));
    tls_record_handshake outgoing_server_hello(&server);
    outgoing_server_hello << server_hello;
    binary_t server_hello_wire;
    ret = outgoing_server_hello.write(from_server, server_hello_wire);
    _test_case.test(ret, __FUNCTION__, "write ServerHello for abbreviated resumption");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_handshake incoming_server_hello(&client);
    size_t server_hello_pos = 0;
    ret = incoming_server_hello.read(from_server, server_hello_wire.data(), server_hello_wire.size(), server_hello_pos);
    _test_case.test(ret, __FUNCTION__, "accept ServerHello and confirm abbreviated resumption");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == client.get_keyvalue().get(session_tls1_2_ticket_resumed), __FUNCTION__, "recognize abbreviated resumption on the client");

    tls_handshake_new_session_ticket outgoing_ticket(&server);
    binary_t ticket_wire;
    ret = outgoing_ticket.write(from_server, ticket_wire);
    _test_case.test(ret, __FUNCTION__, "write a replacement ticket before Server Finished");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == server.get_pending_tls1_2_resumption_tickets().size(), __FUNCTION__, "keep the server's replacement ticket pending");

    tls_handshake_new_session_ticket incoming_ticket(&client);
    size_t ticket_pos = 0;
    ret = incoming_ticket.read(from_server, ticket_wire.data(), ticket_wire.size(), ticket_pos);
    _test_case.test(ret, __FUNCTION__, "receive the replacement ticket in the abbreviated flight");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_change_cipher_spec server_ccs(&server);
    binary_t server_ccs_wire;
    ret = server_ccs.write(from_server, server_ccs_wire);
    _test_case.test(ret, __FUNCTION__, "write server CCS");
    if (errorcode_t::success != ret) {
        return;
    }
    tls_records incoming_server_ccs;
    ret = incoming_server_ccs.read(&client, from_server, server_ccs_wire);
    _test_case.test(ret, __FUNCTION__, "read server CCS");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_handshake outgoing_server_finished(&server);
    outgoing_server_finished << new tls_handshake_finished(&server);
    binary_t server_finished_wire;
    ret = outgoing_server_finished.write(from_server, server_finished_wire);
    _test_case.test(ret, __FUNCTION__, "write Server Finished before Client Finished");
    if (errorcode_t::success != ret) {
        return;
    }
    tls_records incoming_server_finished;
    ret = incoming_server_finished.read(&client, from_server, server_finished_wire);
    _test_case.test(ret, __FUNCTION__, "authenticate Server Finished");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == server.get_pending_tls1_2_resumption_tickets().size(), __FUNCTION__, "keep the server's replacement pending after its own Finished");
    tls12_resumption_ticket unconfirmed_renewal;
    bool unconfirmed_renewal_found_at_2793 = server.find_tls1_2_resumption_ticket(renewal_identity, unconfirmed_renewal);
    _test_case.assert(false == unconfirmed_renewal_found_at_2793, __FUNCTION__, "do not expose the replacement before Client Finished authentication");

    tls_record_change_cipher_spec client_ccs(&client);
    binary_t client_ccs_wire;
    ret = client_ccs.write(from_client, client_ccs_wire);
    _test_case.test(ret, __FUNCTION__, "write client CCS");
    if (errorcode_t::success != ret) {
        return;
    }
    tls_records incoming_client_ccs;
    ret = incoming_client_ccs.read(&server, from_client, client_ccs_wire);
    _test_case.test(ret, __FUNCTION__, "read client CCS");
    if (errorcode_t::success != ret) {
        return;
    }

    // The custom message preserves the Finished handshake framing and record
    // protection, but deliberately sends an invalid 12-byte verify_data value.
    tls_record_handshake outgoing_invalid_client_finished(&client);
    outgoing_invalid_client_finished << new tls12_invalid_finished_handshake(&client);
    binary_t invalid_client_finished_wire;
    ret = outgoing_invalid_client_finished.write(from_client, invalid_client_finished_wire);
    _test_case.test(ret, __FUNCTION__, "write a protected Client Finished with invalid verify_data");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records incoming_invalid_client_finished;
    ret = incoming_invalid_client_finished.read(&server, from_client, invalid_client_finished_wire);
    _test_case.assert(errorcode_t::verification_failure == ret, __FUNCTION__, "reject Client Finished whose verify_data does not authenticate the abbreviated handshake");

    _test_case.assert(server.get_pending_tls1_2_resumption_tickets().empty(), __FUNCTION__,
                      "discard the unconfirmed renewal immediately after Client Finished authentication fails");
    bool unconfirmed_renewal_found_at_2827 = server.find_tls1_2_resumption_ticket(renewal_identity, unconfirmed_renewal);
    _test_case.assert(false == unconfirmed_renewal_found_at_2827, __FUNCTION__, "keep the failed renewal out of the active server ticket store");
    tls12_resumption_ticket retained_original;
    bool retained_original_found_at_2830 = server.find_tls1_2_resumption_ticket(original_ticket.identity, retained_original);
    _test_case.assert(retained_original_found_at_2830, __FUNCTION__, "preserve the previously confirmed ticket after failed renewal");
    if (retained_original_found_at_2830) {
        _test_case.assert(original_ticket.master_secret == retained_original.master_secret, __FUNCTION__,
                          "preserve the original ticket's master secret after failed renewal");
    }
    _test_case.assert(0 == server.get_session_status(), __FUNCTION__, "reset handshake status after invalid Client Finished");

    size_t handshake_failure_count = test_count_fatal_alert(server, from_client, tls_alertdesc_t::handshake_failure);
    _test_case.assert(1 == handshake_failure_count, __FUNCTION__, "queue exactly one fatal handshake_failure for invalid Client Finished");
}

void test_tls12_abbreviated_ticket_invalid_finished() {
    test_tls12_abbreviated_ticket_discards_renewal_on_invalid_server_finished();
    test_tls12_abbreviated_ticket_discards_renewal_on_invalid_client_finished();
}
