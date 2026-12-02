/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_renegotiation_composer.cpp
 * @author GPT
 * @desc   TLS 1.2 RFC 5746 composer, socket-send, and server transport integration.
 */

#include <algorithm>
#include <functional>
#include <thread>

#include "testcase_gpt_common.hpp"

class test_trial_tls_client_socket : public trial_tls_client_socket {
   public:
    test_trial_tls_client_socket() : trial_tls_client_socket(tls1_2), _send_count(0), _disconnect_count(0), _close_count(0) {}

    void set_send_handler(std::function<return_t(tls_session*, binary_t&)> handler) { _send_handler = handler; }
    size_t send_count() const { return _send_count; }
    size_t disconnect_count() const { return _disconnect_count; }
    size_t close_count() const { return _close_count; }

   protected:
    virtual return_t do_send(binary_t& wire) override {
        ++_send_count;
        if (_send_handler) {
            return _send_handler(get_session(), wire);
        }
        return errorcode_t::success;
    }

    virtual return_t do_transport_disconnect() override {
        ++_disconnect_count;
        return secure_client_socket::do_transport_disconnect();
    }

    virtual return_t do_close() override {
        ++_close_count;
        return errorcode_t::success;
    }

   private:
    std::function<return_t(tls_session*, binary_t&)> _send_handler;
    size_t _send_count;
    size_t _disconnect_count;
    size_t _close_count;
};

static void configure_tls12_completed_secure_session(tls_session& session, bool enable_renegotiation) {
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_2);
    protection.set_cipher_suite(0xc02f);
    session.get_keyvalue().set(session_tls_version, tls1_2);
    if (enable_renegotiation) {
        session.get_keyvalue().set(session_conf_enable_tls12_renegotiation, 1);
    }
    session.get_keyvalue().set(session_tls12_secure_renegotiation, 1);
    session.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
    session.get_session_info(from_server).set_status(tls_handshake_type_t::finished);
    session.update_session_status(session_status_client_finished);
    session.update_session_status(session_status_server_finished);
    protection.get_secrets().assign(tls_secret_t::client_verifydata, binary_t(12, 0x31));
    protection.get_secrets().assign(tls_secret_t::server_verifydata, binary_t(12, 0x42));
    session.get_session_info(from_client).set_active_cipher_suite(0xc030);
    session.get_session_info(from_server).set_active_cipher_suite(0xc02c);
}

static return_t test_configure_tls12_renegotiation_ccs_session(tls_session& session) {
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_2);
    protection.set_cipher_suite(0xc02f);
    protection.set_flow(tls_flow_t::renegotiation);
    session.get_keyvalue().set(session_tls_version, tls1_2);
    session.get_session_info(from_client).begin_protection();
    session.get_session_info(from_server).begin_protection();
    session.get_session_info(from_client).set_active_cipher_suite(0xc02f);
    session.get_session_info(from_server).set_active_cipher_suite(0xc02f);
    session.update_session_status(session_status_server_key_exchange);
    session.update_session_status(session_status_client_key_exchange);

    auto& secrets = protection.get_secrets();
    secrets.assign(tls_secret_t::client_key, binary_t(16, 0x11));
    secrets.assign(tls_secret_t::client_iv, binary_t(4, 0x21));
    secrets.assign(tls_secret_t::server_key, binary_t(16, 0x12));
    secrets.assign(tls_secret_t::server_iv, binary_t(4, 0x22));

    // Exercise the production TLS 1.2 key-block derivation. The resulting
    // renegotiation keys must remain staged until each direction's CCS.
    const binary_t master_secret(48, 0x31);
    const binary_t client_random(32, 0x41);
    const binary_t server_random(32, 0x42);
    secrets.assign(tls_secret_t::master, master_secret);
    secrets.assign(tls_secret_t::client_hello_random, client_random);
    secrets.assign(tls_secret_t::server_hello_random, server_random);
    return protection.calc_keyblock(hash_algorithm_t::sha2_256, master_secret, client_random, server_random, 0xc02f);
}

static return_t test_configure_tls12_client_reserve_session(tls_session& session, bool renegotiation_enabled) {
    session.set_type(session_type_t::tls);
    return_t ret = test_configure_tls12_renegotiation_ccs_session(session);
    if (errorcode_t::success != ret) {
        return ret;
    }

    auto& protection = session.get_tls_protection();
    protection.set_flow(tls_flow_t::one_rtt);
    session.reset_session_status();
    session.update_session_status(session_status_client_finished);
    session.update_session_status(session_status_server_finished);
    session.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
    session.get_session_info(from_server).set_status(tls_handshake_type_t::finished);
    session.get_keyvalue().set(session_tls_version, tls1_2);
    session.get_keyvalue().set(session_conf_enable_tls12_renegotiation, renegotiation_enabled ? 1 : 0);
    session.get_keyvalue().set(session_tls12_secure_renegotiation, 1);
    session.get_keyvalue().set(session_tls1_2_ticket_resumed, 1);
    protection.get_secrets().assign(tls_secret_t::client_verifydata, binary_t(12, 0x31));
    protection.get_secrets().assign(tls_secret_t::server_verifydata, binary_t(12, 0x42));

    constexpr uint64 sequence_max = ~static_cast<uint64>(0);
    constexpr uint64 sequence_reserve = 65535;
    constexpr uint64 sequence_reserve_start = sequence_max - (sequence_reserve - 1);
    session.set_recordno(from_client, sequence_reserve_start);
    return errorcode_t::success;
}

void test_tls12_composer_reports_renegotiation_refusal() {
    // Scenario: a securely established TLS 1.2 client starts renegotiation,
    // but the peer declines before sending ServerHello.
    // Action: run the client composer with a peer response that restores the
    // established flow without advancing the handshake.
    // Expected: return negotiation_failure, send only ClientHello, preserve
    // both Finished states, and queue no fatal alert.
    _test_case.begin("TLS 1.2 client composer returns when peer declines renegotiation");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_2);
    protection.set_cipher_suite(0xc02f);
    protection.set_flow(tls_flow_t::one_rtt);
    session.get_keyvalue().set(session_tls_version, tls1_2);
    session.get_keyvalue().set(session_conf_enable_tls12_renegotiation, 1);
    session.get_keyvalue().set(session_tls12_secure_renegotiation, 1);
    session.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
    session.get_session_info(from_server).set_status(tls_handshake_type_t::finished);
    session.update_session_status(session_status_client_finished);
    session.update_session_status(session_status_server_finished);
    protection.get_secrets().assign(tls_secret_t::client_verifydata, binary_t(12, 0x31));
    protection.get_secrets().assign(tls_secret_t::server_verifydata, binary_t(12, 0x42));

    tls_composer composer(&session);
    composer.set_minver(tls1_2);
    composer.set_maxver(tls1_2);

    size_t send_count = 0;
    return_t ret = composer.handshake(from_client, 1, [&](tls_session* current, binary_t& wire) -> return_t {
        ++send_count;
        _test_case.assert(false == wire.empty(), __FUNCTION__, "serialize the renegotiation ClientHello before waiting for the peer");

        // Model the state transition performed by tls_record_alert after
        // receiving warning no_renegotiation before ServerHello. The alert
        // parser's state-preservation behavior is covered separately.
        current->reset_session_status();
        current->update_session_status(static_cast<session_status_t>(session_status_client_finished | session_status_server_finished));
        current->get_session_info(from_client).set_status(tls_handshake_type_t::finished);
        current->get_session_info(from_server).set_status(tls_handshake_type_t::finished);
        current->get_tls_protection().set_flow(tls_flow_t::one_rtt);
        return errorcode_t::success;
    });

    _test_case.assert(errorcode_t::negotiation_failure == ret, __FUNCTION__,
                      "return negotiation_failure when the peer restores the established flow without ServerHello");
    _test_case.assert(1 == send_count, __FUNCTION__, "send only the renegotiation ClientHello and no client key-exchange flight");
    _test_case.assert(tls_flow_t::one_rtt == protection.get_flow(), __FUNCTION__, "preserve the established TLS 1.2 flow after peer refusal");
    const uint32 completed_status = session_status_client_finished | session_status_server_finished;
    _test_case.assert(completed_status == (session.get_session_status() & completed_status), __FUNCTION__,
                      "preserve both completed-handshake status bits after peer refusal");
    _test_case.assert(tls_handshake_type_t::finished == session.get_session_info(from_client).get_status(), __FUNCTION__,
                      "preserve the client handshake cursor after peer refusal");
    _test_case.assert(tls_handshake_type_t::finished == session.get_session_info(from_server).get_status(), __FUNCTION__,
                      "preserve the server handshake cursor after peer refusal");
    _test_case.assert(0 == test_count_fatal_alerts(session, from_client), __FUNCTION__, "do not queue a fatal alert for a clean no_renegotiation refusal");
}

void test_tls12_socket_send_triggers_renegotiation() {
    // Scenario: a TLS 1.2 client application send reaches the first reserved
    // write-sequence value, with local renegotiation policy disabled or enabled.
    // Action: send application data through the client socket wrapper.
    // Expected: disabled policy retires without emitting ClientHello; enabled
    // policy renegotiates first and retries application data only after success.
    const char* function_name = __FUNCTION__;
    const binary_t plaintext{'r', 'e', 'n', 'e', 'w'};
    const uint32 completed_status = session_status_client_finished | session_status_server_finished;

    _test_case.begin("TLS 1.2 client socket renegotiates at the application-data sequence reserve");

    {
        test_trial_tls_client_socket client;
        tls_session* session = client.get_session();
        return_t setup_ret = test_configure_tls12_client_reserve_session(*session, false);
        _test_case.test(setup_ret, function_name, "prepare an established TLS 1.2 session with local renegotiation disabled");

        size_t sent = 99;
        return_t ret = client.send((const char*)plaintext.data(), plaintext.size(), &sent);
        _test_case.assert(errorcode_t::negotiation_failure == ret, function_name, "surface the local renegotiation policy refusal");
        _test_case.assert(0 == sent, function_name, "do not report application data sent after local policy refusal");
        _test_case.assert(0 == client.send_count(), function_name, "do not write ClientHello when local renegotiation is disabled");
        _test_case.assert(1 == client.disconnect_count(), function_name, "notify the secure consumer that the connection is terminal");
        _test_case.assert(1 == client.close_count(), function_name, "retire the transport after local policy refusal");
        _test_case.assert(session->is_terminal(), function_name, "prevent further TLS I/O on the retired session");
    }

    {
        test_trial_tls_client_socket client;
        tls_session* session = client.get_session();
        return_t setup_ret = test_configure_tls12_client_reserve_session(*session, true);
        _test_case.test(setup_ret, function_name, "prepare secure TLS 1.2 renegotiation for the peer-refusal case");

        client.set_send_handler([&](tls_session* current, binary_t& wire) -> return_t {
            if (1 == client.send_count()) {
                _test_case.assert((false == wire.empty()) && (tls_content_type_t::handshake == static_cast<tls_content_type_t>(wire[0])), function_name,
                                  "send the renegotiation ClientHello before peer refusal");
                current->reset_session_status();
                current->update_session_status(static_cast<session_status_t>(completed_status));
                current->get_session_info(from_client).set_status(tls_handshake_type_t::finished);
                current->get_session_info(from_server).set_status(tls_handshake_type_t::finished);
                current->get_tls_protection().set_flow(tls_flow_t::one_rtt);
            }
            return errorcode_t::success;
        });

        size_t sent = 99;
        return_t ret = client.send((const char*)plaintext.data(), plaintext.size(), &sent);
        _test_case.assert(errorcode_t::negotiation_failure == ret, function_name, "return the peer's no_renegotiation outcome");
        _test_case.assert(0 == sent, function_name, "do not retry application data after peer refusal");
        _test_case.assert(1 == client.send_count(), function_name, "send only ClientHello and no application-data record");
        _test_case.assert(1 == client.disconnect_count(), function_name, "wake the secure consumer on peer refusal");
        _test_case.assert(1 == client.close_count(), function_name, "retire the refused renegotiation transport");
        _test_case.assert(session->is_terminal(), function_name, "make the refused connection terminal");
    }

    {
        test_trial_tls_client_socket client;
        tls_session* session = client.get_session();
        return_t setup_ret = test_configure_tls12_client_reserve_session(*session, true);
        _test_case.test(setup_ret, function_name, "prepare secure TLS 1.2 abbreviated renegotiation");

        client.set_send_handler([&](tls_session* current, binary_t& wire) -> return_t {
            if (1 == client.send_count()) {
                _test_case.assert((false == wire.empty()) && (tls_content_type_t::handshake == static_cast<tls_content_type_t>(wire[0])), function_name,
                                  "send ClientHello before the simulated server flight");
                auto& protection = current->get_tls_protection();
                auto& secrets = protection.get_secrets();
                const binary_t master_secret = secrets.get(tls_secret_t::master);
                const binary_t client_random = secrets.get(tls_secret_t::client_hello_random);
                const binary_t server_random(32, 0x53);
                secrets.assign(tls_secret_t::server_hello_random, server_random);
                return_t keyblock_ret = protection.calc_keyblock(hash_algorithm_t::sha2_256, master_secret, client_random, server_random, 0xc02f);
                if (errorcode_t::success != keyblock_ret) {
                    return keyblock_ret;
                }
                current->update_session_status(session_status_server_hello);
                current->update_session_status(session_status_server_key_exchange);
                current->update_session_status(session_status_client_key_exchange);
                current->update_session_status(session_status_server_finished);
            }
            return errorcode_t::success;
        });

        size_t sent = 0;
        return_t ret = client.send((const char*)plaintext.data(), plaintext.size(), &sent);
        _test_case.assert(errorcode_t::success == ret, function_name, "complete the abbreviated renegotiation before retrying application data");
        _test_case.assert(plaintext.size() == sent, function_name, "report the original application payload sent after renegotiation");
        _test_case.assert(3 == client.send_count(), function_name, "serialize ClientHello, client CCS/Finished, then retried application data");
        _test_case.assert(0 == client.disconnect_count() && 0 == client.close_count(), function_name, "keep the transport open after successful renegotiation");
        _test_case.assert(false == session->is_terminal(), function_name, "keep the session usable after successful renegotiation");
        _test_case.assert(tls_flow_t::one_rtt == session->get_tls_protection().get_flow(), function_name, "return to one_rtt before retrying application data");
        _test_case.assert(session->get_recordno(from_client) >= 2, function_name, "consume fresh directional sequence numbers for Finished and application data");
    }
}

void test_tls12_server_composer_renegotiation() {
    // Scenario: an established TLS 1.2 server reaches its outbound sequence
    // reserve and must perform an option-enabled RFC 5746 renegotiation.
    // Action: exercise the server composer with callback-simulated full and
    // abbreviated completion, plus the peer no_renegotiation refusal path.
    // Expected: HelloRequest is sent once; both Finished bits are required;
    // peer refusal is not mistaken for a successful handshake.
    _test_case.begin("TLS 1.2 server composer initiates renegotiation and waits for both Finished messages");

    for (int abbreviated_case = 0; abbreviated_case < 2; ++abbreviated_case) {
        const bool abbreviated = (0 != abbreviated_case);
        tls_session server;
        configure_tls12_completed_secure_session(server, true);
        tls_composer composer(&server);
        composer.set_minver(tls1_2);
        composer.set_maxver(tls1_2);

        size_t send_count = 0;
        auto send_hello_request = [&](tls_session* current, binary_t& wire) -> return_t {
            ++send_count;
            _test_case.assert((wire.size() >= 6) && (tls_content_type_t::handshake == static_cast<tls_content_type_t>(wire[0])) &&
                                  (static_cast<byte_t>(tls_handshake_type_t::hello_request) == wire[5]),
                              __FUNCTION__, "send a TLS handshake record containing HelloRequest");
            _test_case.assert(tls_flow_t::renegotiation == current->get_tls_protection().get_flow(), __FUNCTION__,
                              "enter renegotiation flow before waiting for the peer");
            _test_case.assert(0 == current->get_session_status(), __FUNCTION__, "clear the previous Finished status before the new handshake");

            current->update_session_status(session_status_client_hello);
            current->update_session_status(session_status_server_hello);
            if (abbreviated) {
                // RFC 5077 abbreviated order: server Finished precedes client Finished.
                current->update_session_status(session_status_server_finished);
                current->update_session_status(session_status_client_finished);
            } else {
                // Full handshake order: client Finished precedes server Finished.
                current->update_session_status(session_status_client_finished);
                current->update_session_status(session_status_server_finished);
            }
            current->get_tls_protection().set_flow(tls_flow_t::one_rtt);
            return errorcode_t::success;
        };

        return_t ret = composer.handshake(from_server, 100, send_hello_request);
        _test_case.test(ret, __FUNCTION__,
                        abbreviated ? "complete callback-simulated abbreviated server renegotiation" : "complete callback-simulated full server renegotiation");
        _test_case.assert(1 == send_count, __FUNCTION__, "send exactly one HelloRequest for the server-initiated exchange");
        const uint32 completed_status = session_status_client_finished | session_status_server_finished;
        _test_case.assert(completed_status == (server.get_session_status() & completed_status), __FUNCTION__, "wait for both client and server Finished messages");
        _test_case.assert(0 != (server.get_session_status() & session_status_server_hello), __FUNCTION__,
                          "distinguish successful renegotiation from a no_renegotiation refusal");
        _test_case.assert(tls_flow_t::one_rtt == server.get_tls_protection().get_flow(), __FUNCTION__,
                          "return only after the renegotiated connection is back in one_rtt flow");
    }

    {
        tls_session server;
        configure_tls12_completed_secure_session(server, true);
        tls_composer composer(&server);
        composer.set_minver(tls1_2);
        composer.set_maxver(tls1_2);

        size_t send_count = 0;
        auto peer_refuses = [&](tls_session* current, binary_t&) -> return_t {
            ++send_count;
            tls_record_alert refusal(current, tls_alertlevel_t::warning, tls_alertdesc_t::no_renegotiation);
            binary_t alert_wire;
            return refusal.write(from_client, alert_wire);
        };

        return_t ret = composer.handshake(from_server, 100, peer_refuses);
        _test_case.assert(errorcode_t::negotiation_failure == ret, __FUNCTION__, "report peer no_renegotiation instead of treating restored Finished bits as success");
        _test_case.assert(1 == send_count, __FUNCTION__, "send one HelloRequest before processing peer refusal");
        const uint32 completed_status = session_status_client_finished | session_status_server_finished;
        _test_case.assert(completed_status == (server.get_session_status() & completed_status), __FUNCTION__,
                          "restore the established Finished status after peer refusal");
        _test_case.assert(tls_flow_t::one_rtt == server.get_tls_protection().get_flow(), __FUNCTION__, "restore the established flow after peer refusal");
        _test_case.assert(0 == (server.get_session_status() & session_status_server_hello), __FUNCTION__, "do not publish ServerHello for a refused renegotiation");
    }

    {
        tls_session server;
        configure_tls12_completed_secure_session(server, true);
        tls_composer composer(&server);
        composer.set_minver(tls1_2);
        composer.set_maxver(tls1_2);
        size_t send_count = 0;
        auto failed_send = [&](tls_session*, binary_t&) -> return_t {
            ++send_count;
            return errorcode_t::internal_error;
        };

        return_t ret = composer.handshake(from_server, 100, failed_send);
        _test_case.assert(errorcode_t::internal_error == ret, __FUNCTION__, "propagate a HelloRequest transport callback failure without waiting for the peer");
        _test_case.assert(1 == send_count, __FUNCTION__, "do not retry a failed HelloRequest transport callback");
    }

    {
        tls_session server;
        configure_tls12_completed_secure_session(server, true);
        tls_composer composer(&server);
        composer.set_minver(tls1_2);
        composer.set_maxver(tls1_2);
        size_t send_count = 0;
        auto unanswered_peer = [&](tls_session*, binary_t&) -> return_t {
            ++send_count;
            return errorcode_t::success;
        };

        return_t ret = composer.handshake(from_server, 20, unanswered_peer);
        _test_case.assert(errorcode_t::timeout == ret, __FUNCTION__, "time out when the peer neither answers HelloRequest nor declines renegotiation");
        _test_case.assert(1 == send_count, __FUNCTION__, "send only one HelloRequest before the peer-response timeout");
    }

    {
        tls_session server;
        configure_tls12_completed_secure_session(server, false);
        tls_composer composer(&server);
        composer.set_minver(tls1_2);
        composer.set_maxver(tls1_2);
        size_t send_count = 0;
        auto should_not_send = [&](tls_session*, binary_t&) -> return_t {
            ++send_count;
            return errorcode_t::success;
        };

        return_t ret = composer.handshake(from_server, 10, should_not_send);
        _test_case.assert(errorcode_t::negotiation_failure == ret, __FUNCTION__, "honor the default-disabled server renegotiation option");
        _test_case.assert(0 == send_count, __FUNCTION__, "do not send HelloRequest when the option is disabled");
        _test_case.assert(tls_flow_t::one_rtt == server.get_tls_protection().get_flow(), __FUNCTION__,
                          "preserve the established connection when local policy declines initiation");
    }

    {
        tls_session tls13(session_type_t::tls);
        tls13.get_tls_protection().set_tls_version(tls1_3);
        tls_composer composer(&tls13);
        size_t send_count = 0;
        auto should_not_send = [&](tls_session*, binary_t&) -> return_t {
            ++send_count;
            return errorcode_t::success;
        };
        return_t ret = composer.handshake(from_server, 10, should_not_send);
        _test_case.assert(errorcode_t::not_supported == ret, __FUNCTION__, "leave TLS 1.3 server handshake behavior unchanged");
        _test_case.assert(0 == send_count, __FUNCTION__, "do not send HelloRequest for TLS 1.3");
    }

    {
        tls_session dtls(session_type_t::dtls);
        tls_composer composer(&dtls);
        size_t send_count = 0;
        auto should_not_send = [&](tls_session*, binary_t&) -> return_t {
            ++send_count;
            return errorcode_t::success;
        };
        return_t ret = composer.handshake(from_server, 10, should_not_send);
        _test_case.assert(errorcode_t::not_supported == ret, __FUNCTION__, "leave DTLS server handshake behavior unchanged");
        _test_case.assert(0 == send_count, __FUNCTION__, "do not send HelloRequest for DTLS");
    }
}

void test_tls12_server_send_joins_peer_initiated_renegotiation() {
    // Scenario: the peer has already initiated TLS 1.2 renegotiation and its
    // ClientHello has been processed while the server application wants to send.
    // Action: start the server socket send, hold the peer exchange before Finished,
    // then publish ServerHello and both Finished messages.
    // Expected: the application sender waits for the in-progress exchange, does
    // not write an application record while renegotiation is pending, and only
    // attempts the application record after the connection returns to one_rtt.
    _test_case.begin("TLS 1.2 server application send joins peer-initiated renegotiation");

    auto session = new tls_session(session_type_t::tls);
    configure_tls12_completed_secure_session(*session, true);
    auto& protection = session->get_tls_protection();
    protection.set_cipher_suite(0xc02f);
    session->get_session_info(from_server).begin_protection();
    session->get_session_info(from_server).set_active_cipher_suite(0xc02f);
    protection.get_secrets().assign(tls_secret_t::server_key, binary_t(16, 0x12));
    protection.get_secrets().assign(tls_secret_t::server_iv, binary_t(4, 0x22));
    const uint64 initial_recordno = session->get_recordno(from_server);
    const uint32 completed_status = session_status_client_finished | session_status_server_finished;
    session->clear_session_status(completed_status);
    session->get_tls_protection().set_flow(tls_flow_t::renegotiation);
    session->update_session_status(session_status_client_hello);

    socket_context_t context;
    context.handle.session = session;
    trial_tls_server_socket server_socket(tls1_2, tls1_2);

    std::atomic<bool> sender_a_started(false);
    std::atomic<bool> sender_b_started(false);
    std::atomic<bool> sender_a_finished(false);
    std::atomic<bool> sender_b_finished(false);
    return_t send_ret_a = errorcode_t::success;
    return_t send_ret_b = errorcode_t::success;
    size_t sent_a = 99;
    size_t sent_b = 99;
    std::thread sender_a([&]() {
        sender_a_started.store(true, std::memory_order_release);
        send_ret_a = server_socket.send(&context, "a", 1, &sent_a);
        sender_a_finished.store(true, std::memory_order_release);
    });

    while (true) {
        if (sender_a_started.load(std::memory_order_acquire)) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    std::thread sender_b([&]() {
        sender_b_started.store(true, std::memory_order_release);
        send_ret_b = server_socket.send(&context, "b", 1, &sent_b);
        sender_b_finished.store(true, std::memory_order_release);
    });
    while (true) {
        if (sender_b_started.load(std::memory_order_acquire)) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    _test_case.assert(false == sender_a_finished.load(std::memory_order_acquire), __FUNCTION__, "keep sender A blocked while peer renegotiation is incomplete");
    _test_case.assert(false == sender_b_finished.load(std::memory_order_acquire), __FUNCTION__, "keep sender B blocked while peer renegotiation is incomplete");
    _test_case.assert(initial_recordno == session->get_recordno(from_server), __FUNCTION__,
                      "do not advance the server write sequence while either sender awaits peer Finished");

    session->update_session_status(session_status_server_hello);
    session->update_session_status(session_status_client_finished);
    session->get_tls_protection().set_flow(tls_flow_t::one_rtt);
    session->update_session_status(session_status_server_finished);
    sender_a.join();
    sender_b.join();

    _test_case.assert(true == sender_a_finished.load(std::memory_order_acquire), __FUNCTION__, "complete sender A after both Finished messages and transport failure");
    _test_case.assert(true == sender_b_finished.load(std::memory_order_acquire), __FUNCTION__, "complete sender B after the transport is retired");
    _test_case.assert((errorcode_t::success != send_ret_a) && (errorcode_t::success != send_ret_b), __FUNCTION__,
                      "propagate transport failure and reject the queued send after terminal retirement");
    _test_case.assert((0 == sent_a) && (0 == sent_b), __FUNCTION__, "report no application bytes sent when the test socket is unavailable");
    _test_case.assert(initial_recordno + 1 == session->get_recordno(from_server), __FUNCTION__,
                      "serialize only one application record after both Finished messages before terminal retirement");
    _test_case.assert(session->is_terminal(), __FUNCTION__, "retire the TLS 1.2 session after the post-renegotiation application transport fails");
}

void test_tls12_server_outbound_reserve_requires_secure_renegotiation() {
    // Scenario: a TLS 1.2 server's outbound application-data counter reaches
    // the first reserved value, first with renegotiation default-off and then
    // with local opt-in but no negotiated RFC 5746 secure-renegotiation support.
    // Action: call the production server socket send wrapper with each protected
    // session and an invalid transport handle, so no application record is sent.
    // Expected: both cases refuse the reserved record, retire the session, and
    // do not queue a fatal alert or report application bytes sent.
    _test_case.begin("TLS 1.2 server outbound reserve requires policy opt-in and secure renegotiation");

    auto session = new tls_session(session_type_t::tls);
    configure_tls12_completed_secure_session(*session, false);
    session->get_session_info(from_server).begin_protection();

    constexpr uint64 sequence_max = ~static_cast<uint64>(0);
    constexpr uint64 sequence_reserve = 65535;
    constexpr uint64 sequence_reserve_start = sequence_max - (sequence_reserve - 1);
    session->set_recordno(from_server, sequence_reserve_start);

    socket_context_t context;
    context.handle.session = session;
    trial_tls_server_socket server_socket;
    size_t sent = 99;
    return_t ret = server_socket.send(&context, "x", 1, &sent);

    _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "return the TLS 1.2 application-data reserve refusal");
    _test_case.assert(0 == sent, __FUNCTION__, "report no application bytes sent");
    _test_case.assert(session->is_terminal(), __FUNCTION__, "terminalize the server session when default policy forbids renegotiation");
    _test_case.assert(0 == test_count_fatal_alerts(*session, from_server), __FUNCTION__, "do not queue a fatal alert for intentional reserve refusal");
    _test_case.assert(sequence_reserve_start == session->get_recordno(from_server), __FUNCTION__, "do not advance the reserved server record number");
    {
        auto session = new tls_session(session_type_t::tls);
        configure_tls12_completed_secure_session(*session, true);
        // The local option is enabled, but this established connection did not
        // negotiate RFC 5746 secure renegotiation.
        session->get_keyvalue().set(session_tls12_secure_renegotiation, 0);
        session->get_session_info(from_server).begin_protection();

        constexpr uint64 sequence_max = ~static_cast<uint64>(0);
        constexpr uint64 sequence_reserve = 65535;
        constexpr uint64 sequence_reserve_start = sequence_max - (sequence_reserve - 1);
        session->set_recordno(from_server, sequence_reserve_start);

        socket_context_t context;
        context.handle.session = session;
        trial_tls_server_socket server_socket;
        size_t sent = 99;
        return_t ret = server_socket.send(&context, "x", 1, &sent);

        _test_case.assert(1 == session->get_keyvalue().get(session_conf_enable_tls12_renegotiation), __FUNCTION__, "keep the local TLS 1.2 renegotiation option enabled");
        _test_case.assert(0 == session->get_keyvalue().get(session_tls12_secure_renegotiation), __FUNCTION__,
                          "model a connection without negotiated RFC 5746 secure renegotiation");
        _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "refuse the reserved application record when secure renegotiation was not negotiated");
        _test_case.assert(0 == sent, __FUNCTION__, "report no application bytes sent");
        _test_case.assert(session->is_terminal(), __FUNCTION__, "retire the connection when secure renegotiation is unavailable");
        _test_case.assert(0 == test_count_fatal_alerts(*session, from_server), __FUNCTION__, "do not queue a fatal alert for intentional reserve refusal");
        _test_case.assert(sequence_reserve_start == session->get_recordno(from_server), __FUNCTION__, "do not advance the reserved server record number");
    }
}
