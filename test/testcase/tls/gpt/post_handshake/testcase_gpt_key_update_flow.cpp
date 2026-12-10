/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_key_update_flow.cpp
 * @author GPT
 * @desc   TLS 1.3 KeyUpdate failure atomicity, request/response coordination, and PHA transcript continuity.
 */

#include <utility>

#include "testcase_gpt_common.hpp"
static void configure_tls13_key_update_activation_endpoint(tls_session& session, tls_direction_t dir, tls_secret_t traffic_secret, tls_secret_t traffic_key,
                                                           tls_secret_t traffic_iv, session_status_t finished_status) {
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    protection.get_secrets().assign(traffic_secret, binary_t(32, 0x33));
    protection.get_secrets().assign(traffic_key, binary_t(16, 0x55));
    protection.get_secrets().assign(traffic_iv, binary_t(12, 0x66));
    session.update_session_status(session_status_server_hello);
    session.update_session_status(finished_status);
    session.get_session_info(dir).begin_protection();
    session.get_session_info(dir).set_status(tls_handshake_type_t::finished);
}

static void configure_tls13_key_update_response_endpoint(tls_session& session) {
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    auto& secrets = protection.get_secrets();
    secrets.assign(tls_secret_t::c_ap_traffic, binary_t(32, 0x33));
    secrets.assign(tls_secret_t::application_client_key, binary_t(16, 0x55));
    secrets.assign(tls_secret_t::application_client_iv, binary_t(12, 0x66));
    secrets.assign(tls_secret_t::s_ap_traffic, binary_t(32, 0x44));
    secrets.assign(tls_secret_t::application_server_key, binary_t(16, 0x77));
    secrets.assign(tls_secret_t::application_server_iv, binary_t(12, 0x88));
    session.update_session_statuses(session_status_server_hello | session_status_client_finished | session_status_server_finished);
    for (auto dir : {from_client, from_server}) {
        session.get_session_info(dir).begin_protection();
        session.get_session_info(dir).set_status(tls_handshake_type_t::finished);
    }
}

static void configure_tls13_key_update_pha_endpoint(tls_session& session) {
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
    session.get_keyvalue().set(session_client_psk_identity_count, 1);
    session.get_keyvalue().set(session_server_psk_selected_identity, 0);
    // This PHA transcript fixture models ticket resumption; external PSKs cannot use PHA.
    session.get_keyvalue().set(session_server_psk_is_resumption, 1);
    session.get_session_info(from_server).set_status(tls_handshake_type_t::encrypted_extensions);
    session.get_session_info(from_server).begin_protection();
    session.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    session.get_session_info(from_client).begin_protection();
}

class malformed_tls13_key_update : public tls_handshake_key_update {
   public:
    explicit malformed_tls13_key_update(tls_session* session) : tls_handshake_key_update(session) {}

   protected:
    return_t do_write_body(tls_direction_t dir, binary_t& bin) override {
        (void)dir;
        binary_stream builder(std::move(bin));
        builder.set_endian(true).append(uint8(2));
        bin = std::move(builder.get());
        return errorcode_t::success;
    }
};
void test_tls13_key_update_invalid_protected_record_does_not_rotate() {
    // Scenario under test: malformed protected TLS 1.3 KeyUpdate does not rotate traffic keys.
    // Action: send an invalid request_update value inside a protected record.
    // Expected: reject the record, preserve the old traffic material and generation, and queue the protocol alert.
    _test_case.begin("TLS 1.3 malformed protected KeyUpdate does not rotate keys");

    tls_session writer;
    tls_session reader;
    configure_tls13_key_update_activation_endpoint(writer, from_server, tls_secret_t::s_ap_traffic, tls_secret_t::application_server_key,
                                                   tls_secret_t::application_server_iv, session_status_server_finished);
    configure_tls13_key_update_activation_endpoint(reader, from_server, tls_secret_t::s_ap_traffic, tls_secret_t::application_server_key,
                                                   tls_secret_t::application_server_iv, session_status_server_finished);

    const binary_t generation_zero_secret = reader.get_tls_protection().get_secrets().get(tls_secret_t::s_ap_traffic);
    const binary_t generation_zero_key = reader.get_tls_protection().get_secrets().get(tls_secret_t::application_server_key);
    const binary_t generation_zero_iv = reader.get_tls_protection().get_secrets().get(tls_secret_t::application_server_iv);

    tls_record_application_data outgoing(&writer);
    outgoing << new malformed_tls13_key_update(&writer);
    binary_t malformed_wire;
    return_t ret = outgoing.write(from_server, malformed_wire);
    _test_case.test(ret, __FUNCTION__, "protect a deliberately malformed KeyUpdate with the sender's old traffic key");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(false == malformed_wire.empty(), __FUNCTION__, "produce an encrypted malformed KeyUpdate record");

    tls_record_application_data incoming(&reader);
    size_t pos = 0;
    ret = incoming.read(from_server, malformed_wire.data(), malformed_wire.size(), pos);
    _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject invalid request_update in the protected-record parser");
    _test_case.assert(generation_zero_secret == reader.get_tls_protection().get_secrets().get(tls_secret_t::s_ap_traffic), __FUNCTION__,
                      "retain the old server traffic secret when KeyUpdate parsing fails");
    _test_case.assert(generation_zero_key == reader.get_tls_protection().get_secrets().get(tls_secret_t::application_server_key), __FUNCTION__,
                      "retain the old server AEAD key when KeyUpdate parsing fails");
    _test_case.assert(generation_zero_iv == reader.get_tls_protection().get_secrets().get(tls_secret_t::application_server_iv), __FUNCTION__,
                      "retain the old server AEAD IV when KeyUpdate parsing fails");
    _test_case.assert(0 == reader.get_session_info(from_server).get_keyvalue().get(session_tls13_key_update_generation), __FUNCTION__,
                      "do not advance the receive generation for an invalid KeyUpdate");
    _test_case.assert(false == reader.get_session_info(from_client).has_pending_key_update_response(), __FUNCTION__,
                      "do not create a response obligation for an invalid KeyUpdate");
    _test_case.assert(1 == test_count_fatal_alert(reader, from_server, tls_alertdesc_t::illegal_parameter), __FUNCTION__,
                      "queue exactly one fatal illegal_parameter for invalid protected request_update");
    _test_case.assert(0 == incoming.get_handshakes().size(), __FUNCTION__, "do not publish the malformed KeyUpdate to the caller");
}

void test_tls13_key_update_receive_activation_failure_does_not_commit() {
    // Scenario under test: failed receive-side TLS 1.3 KeyUpdate activation does not commit new traffic state.
    // Action: process a valid protected KeyUpdate when the negotiated suite cannot provide next-generation material.
    // Expected: report the fatal activation failure while retaining the prior secret, key, IV, and generation.
    _test_case.begin("TLS 1.3 received KeyUpdate activation failure does not commit");

    tls_session writer;
    tls_session reader;
    configure_tls13_key_update_activation_endpoint(writer, from_server, tls_secret_t::s_ap_traffic, tls_secret_t::application_server_key,
                                                   tls_secret_t::application_server_iv, session_status_server_finished);
    configure_tls13_key_update_activation_endpoint(reader, from_server, tls_secret_t::s_ap_traffic, tls_secret_t::application_server_key,
                                                   tls_secret_t::application_server_iv, session_status_server_finished);

    auto& reader_secrets = reader.get_tls_protection().get_secrets();
    reader_secrets.assign(tls_secret_t::s_ap_traffic, binary_t{});
    const binary_t old_server_key = reader_secrets.get(tls_secret_t::application_server_key);
    const binary_t old_server_iv = reader_secrets.get(tls_secret_t::application_server_iv);

    tls_record_application_data outgoing(&writer);
    outgoing.add(tls_handshake_type_t::key_update, &writer, [](tls_handshake* handshake) -> return_t {
        auto update = dynamic_cast<tls_handshake_key_update*>(handshake);
        if (nullptr == update) {
            return errorcode_t::invalid_parameter;
        }
        update->set_request_update(1);
        return errorcode_t::success;
    });
    binary_t request_wire;
    return_t ret = outgoing.write(from_server, request_wire);
    _test_case.test(ret, __FUNCTION__, "send a valid protected KeyUpdate requesting a peer response");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_application_data incoming(&reader);
    size_t pos = 0;
    ret = incoming.read(from_server, request_wire.data(), request_wire.size(), pos);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "fail receive-side activation when the next traffic secret is unavailable");
    _test_case.assert(reader_secrets.get(tls_secret_t::s_ap_traffic).empty(), __FUNCTION__, "retain the unavailable server traffic secret state");
    _test_case.assert(old_server_key == reader_secrets.get(tls_secret_t::application_server_key), __FUNCTION__,
                      "retain the old server AEAD key after receive-side derivation failure");
    _test_case.assert(old_server_iv == reader_secrets.get(tls_secret_t::application_server_iv), __FUNCTION__,
                      "retain the old server AEAD IV after receive-side derivation failure");
    _test_case.assert(0 == reader.get_session_info(from_server).get_keyvalue().get(session_tls13_key_update_generation), __FUNCTION__,
                      "do not advance the receive generation when activation fails");
    _test_case.assert(false == reader.get_session_info(from_client).has_pending_key_update_response(), __FUNCTION__,
                      "do not create a response obligation when receive-side activation fails");
    _test_case.assert(1 == test_count_fatal_alert(reader, from_server, tls_alertdesc_t::internal_error), __FUNCTION__,
                      "queue exactly one fatal internal_error for receive-side activation failure");

    {
        tls_session unsupported_writer;
        configure_tls13_key_update_activation_endpoint(unsupported_writer, from_server, tls_secret_t::s_ap_traffic, tls_secret_t::application_server_key,
                                                       tls_secret_t::application_server_iv, session_status_server_finished);
        // A negotiated suite that the local advisor cannot resolve is a fatal
        // KeyUpdate processing failure, not a unittest skip/not-supported result.
        unsupported_writer.get_tls_protection().set_cipher_suite(0xFFFF);

        tls_record_application_data unsupported_update(&unsupported_writer);
        unsupported_update.add(tls_handshake_type_t::key_update, &unsupported_writer, [](tls_handshake* handshake) -> return_t {
            auto update = dynamic_cast<tls_handshake_key_update*>(handshake);
            if (nullptr == update) {
                return errorcode_t::invalid_parameter;
            }
            update->set_request_update(0);
            return errorcode_t::success;
        });
        binary_t unsupported_wire;
        return_t unsupported_ret = unsupported_update.write(from_server, unsupported_wire);
        _test_case.assert(errorcode_t::internal_error == unsupported_ret, __FUNCTION__, "map an unsupported negotiated suite to a severe KeyUpdate processing error");
        _test_case.assert(error_category_t::error_category_severe == unsupported_ret.category(), __FUNCTION__,
                          "do not expose not_supported as the result of a fatal KeyUpdate failure");
        _test_case.assert(unsupported_wire.empty(), __FUNCTION__, "emit no KeyUpdate record for an unsupported negotiated suite");
        _test_case.assert(0 == unsupported_writer.get_recordno(from_server), __FUNCTION__, "do not consume the old-key sequence when KeyUpdate prederivation fails");
        _test_case.assert(1 == test_count_fatal_alert(unsupported_writer, from_server, tls_alertdesc_t::internal_error), __FUNCTION__,
                          "queue exactly one fatal internal_error for an unsupported negotiated suite");
    }
}

void test_tls13_key_update_sender_request_acknowledgment() {
    // Scenario under test: TLS 1.3 KeyUpdate request acknowledgment and crossed directional updates.
    // Action: send update_requested messages in both directions, receive peer updates, and send coalesced responses.
    // Expected: clear outstanding requests only on a peer KeyUpdate and maintain independent response obligations and generations.
    _test_case.begin("TLS 1.3 KeyUpdate sender request acknowledgment");

    tls_session client;
    tls_session server;
    configure_tls13_key_update_response_endpoint(client);
    configure_tls13_key_update_response_endpoint(server);

    auto add_key_update = [](tls_record_application_data& record, tls_session* session, uint8 request_update) -> void {
        record.add(tls_handshake_type_t::key_update, session, [request_update](tls_handshake* handshake) -> return_t {
            auto update = dynamic_cast<tls_handshake_key_update*>(handshake);
            if (nullptr == update) {
                return errorcode_t::invalid_parameter;
            }
            update->set_request_update(request_update);
            return errorcode_t::success;
        });
    };

    binary_t client_request_wire;
    tls_record_application_data client_request(&client);
    add_key_update(client_request, &client, 1);
    return_t ret = client_request.write(from_client, client_request_wire);
    _test_case.test(ret, __FUNCTION__, "send the first update_requested KeyUpdate");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(client.get_session_info(from_client).has_outstanding_key_update_request(), __FUNCTION__,
                      "track the sent request until a subsequent peer KeyUpdate arrives");

    {
        binary_t duplicate_wire;
        tls_record_application_data duplicate_request(&client);
        add_key_update(duplicate_request, &client, 1);
        ret = duplicate_request.write(from_client, duplicate_wire);
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "refuse a second update_requested before peer acknowledgment");
        _test_case.assert(duplicate_wire.empty(), __FUNCTION__, "emit no bytes for a prohibited second request");
        _test_case.assert(1 == client.get_session_info(from_client).get_keyvalue().get(session_tls13_key_update_generation), __FUNCTION__,
                          "do not advance generation for the refused request");
    }

    binary_t server_request_wire;
    tls_record_application_data server_request(&server);
    add_key_update(server_request, &server, 1);
    ret = server_request.write(from_server, server_request_wire);
    _test_case.test(ret, __FUNCTION__, "allow the peer's independent update_requested KeyUpdate");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(server.get_session_info(from_server).has_outstanding_key_update_request(), __FUNCTION__, "track the server's independent outstanding request");

    tls_record_application_data client_incoming(&client);
    size_t client_pos = 0;
    ret = client_incoming.read(from_server, server_request_wire.data(), server_request_wire.size(), client_pos);
    _test_case.test(ret, __FUNCTION__, "receive the peer KeyUpdate that acknowledges the client's request");
    if (errorcode_t::success != ret) {
        return;
    }
    tls_record_application_data server_incoming(&server);
    size_t server_pos = 0;
    ret = server_incoming.read(from_client, client_request_wire.data(), client_request_wire.size(), server_pos);
    _test_case.test(ret, __FUNCTION__, "receive the peer KeyUpdate that acknowledges the server's request");
    if (errorcode_t::success != ret) {
        return;
    }

    _test_case.assert(false == client.get_session_info(from_client).has_outstanding_key_update_request(), __FUNCTION__,
                      "clear the client's outstanding request on any subsequent server KeyUpdate");
    _test_case.assert(false == server.get_session_info(from_server).has_outstanding_key_update_request(), __FUNCTION__,
                      "clear the server's outstanding request on any subsequent client KeyUpdate");
    _test_case.assert(client.get_session_info(from_client).has_pending_key_update_response(), __FUNCTION__,
                      "retain the client's response obligation for the server request");
    _test_case.assert(server.get_session_info(from_server).has_pending_key_update_response(), __FUNCTION__,
                      "retain the server's response obligation for the client request");

    // A second peer KeyUpdate while the response is still pending must not
    // create a second response obligation.
    binary_t second_server_update_wire;
    tls_record_application_data second_server_update(&server);
    add_key_update(second_server_update, &server, 0);
    ret = second_server_update.write(from_server, second_server_update_wire);
    _test_case.test(ret, __FUNCTION__, "allow a non-requesting peer KeyUpdate while its response is pending");
    if (errorcode_t::success != ret) {
        return;
    }
    tls_record_application_data second_client_incoming(&client);
    size_t second_client_pos = 0;
    ret = second_client_incoming.read(from_server, second_server_update_wire.data(), second_server_update_wire.size(), second_client_pos);
    _test_case.test(ret, __FUNCTION__, "receive a second peer KeyUpdate before sending the response");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(client.get_session_info(from_client).has_pending_key_update_response(), __FUNCTION__,
                      "coalesce multiple peer KeyUpdates into one pending response obligation");

    tls_composer client_composer(&client);
    tls_composer server_composer(&server);
    binary_t client_response_wire;
    binary_t server_response_wire;
    ret = client_composer.send_key_update_response(from_client, [&](tls_session*, binary_t& wire) -> return_t {
        client_response_wire = wire;
        return errorcode_t::success;
    });
    _test_case.test(ret, __FUNCTION__, "send one response for the client's coalesced peer requests");
    if (errorcode_t::success != ret) {
        return;
    }
    ret = server_composer.send_key_update_response(from_server, [&](tls_session*, binary_t& wire) -> return_t {
        server_response_wire = wire;
        return errorcode_t::success;
    });
    _test_case.test(ret, __FUNCTION__, "send one response for the server's crossed request");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_application_data client_response_incoming(&server);
    size_t server_response_pos = 0;
    ret = client_response_incoming.read(from_client, client_response_wire.data(), client_response_wire.size(), server_response_pos);
    _test_case.test(ret, __FUNCTION__, "receive the client's request_update=0 response");
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "accept the client's response at the server");
    tls_record_application_data server_response_incoming(&client);
    size_t client_response_pos = 0;
    ret = server_response_incoming.read(from_server, server_response_wire.data(), server_response_wire.size(), client_response_pos);
    _test_case.test(ret, __FUNCTION__, "receive the server's request_update=0 response");
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "complete both crossed response transitions");
    _test_case.assert(2 == client.get_session_info(from_client).get_keyvalue().get(session_tls13_key_update_generation), __FUNCTION__,
                      "count the client's request and response generations independently");
    _test_case.assert(3 == client.get_session_info(from_server).get_keyvalue().get(session_tls13_key_update_generation), __FUNCTION__,
                      "count the server's two updates and response in the client receive direction");
    _test_case.assert(3 == server.get_session_info(from_server).get_keyvalue().get(session_tls13_key_update_generation), __FUNCTION__,
                      "count the server's two updates and response generations independently");
    _test_case.assert(2 == server.get_session_info(from_client).get_keyvalue().get(session_tls13_key_update_generation), __FUNCTION__,
                      "count the client's request and response in the server receive direction");
    _test_case.assert(false == client.get_session_info(from_client).has_pending_key_update_response(), __FUNCTION__, "clear the client's single response obligation");
    _test_case.assert(false == server.get_session_info(from_server).has_pending_key_update_response(), __FUNCTION__, "clear the server's response obligation");

    binary_t next_client_request_wire;
    tls_record_application_data next_client_request(&client);
    add_key_update(next_client_request, &client, 1);
    ret = next_client_request.write(from_client, next_client_request_wire);
    _test_case.test(ret, __FUNCTION__, "allow a new update_requested after the peer acknowledgment");
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "permit the next request after acknowledgment");
    _test_case.assert(client.get_session_info(from_client).has_outstanding_key_update_request(), __FUNCTION__, "track the newly outstanding request independently");

    client.reset_session_status();
    _test_case.assert(false == client.get_session_info(from_client).has_outstanding_key_update_request(), __FUNCTION__,
                      "clear outstanding request state when the session is reset");
}

void test_tls13_key_update_requested_response_ordering() {
    // Scenario under test: TLS 1.3 requested KeyUpdate response precedes subsequent Application Data.
    // Action: receive update_requested, attempt premature application output, send the mandatory response, and resume application traffic.
    // Expected: block application output until the response is handed off and use the new traffic key afterward.
    _test_case.begin("TLS 1.3 requested KeyUpdate response ordering");

    tls_session client;
    tls_session server;
    configure_tls13_key_update_response_endpoint(client);
    configure_tls13_key_update_response_endpoint(server);

    tls_record_application_data client_update(&client);
    client_update.add(tls_handshake_type_t::key_update, &client, [](tls_handshake* handshake) -> return_t {
        auto update = dynamic_cast<tls_handshake_key_update*>(handshake);
        if (nullptr == update) {
            return errorcode_t::invalid_parameter;
        }
        update->set_request_update(1);
        return errorcode_t::success;
    });
    binary_t request_wire;
    return_t ret = client_update.write(from_client, request_wire);
    _test_case.test(ret, __FUNCTION__, "send KeyUpdate(request_update=1) under the current client traffic key");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_application_data server_incoming(&server);
    size_t request_pos = 0;
    ret = server_incoming.read(from_client, request_wire.data(), request_wire.size(), request_pos);
    _test_case.test(ret, __FUNCTION__, "receive and activate the requested client-direction update");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(server.get_session_info(from_server).has_pending_key_update_response(), __FUNCTION__,
                      "record a response obligation in the server's outbound direction");

    tls_record_application_data premature_application(&server, std::string("must wait for KeyUpdate response"));
    binary_t premature_wire;
    ret = premature_application.write(from_server, premature_wire);
    _test_case.assert(errorcode_t::unexpected == ret, __FUNCTION__, "refuse Application Data while the requested response is pending");
    _test_case.assert(premature_wire.empty(), __FUNCTION__, "emit no Application Data before the response");
    _test_case.assert(0 == server.get_recordno(from_server), __FUNCTION__, "do not consume the outbound sequence while refusing early Application Data");

    tls_composer composer(&server);
    binary_t response_wire;
    return_t application_during_response_ret = errorcode_t::success;
    binary_t application_during_response_wire;
    ret = composer.send_key_update_response(from_server, [&](tls_session*, binary_t& wire) -> return_t {
        tls_record_application_data application_during_response(&server, std::string("must remain blocked during response send"));
        application_during_response_ret = application_during_response.write(from_server, application_during_response_wire);
        response_wire = wire;
        return errorcode_t::success;
    });
    _test_case.test(ret, __FUNCTION__, "compose and send the mandatory request_update=0 response");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(errorcode_t::unexpected == application_during_response_ret, __FUNCTION__, "keep Application Data blocked while the response is being sent");
    _test_case.assert(application_during_response_wire.empty(), __FUNCTION__, "emit no concurrent Application Data during the response callback");
    _test_case.assert(false == server.get_session_info(from_server).has_pending_key_update_response(), __FUNCTION__,
                      "clear the response obligation only after successful send");
    _test_case.assert(0 == server.get_recordno(from_server), __FUNCTION__, "reset the server send sequence after response encryption");

    tls_record_application_data client_incoming(&client);
    size_t response_pos = 0;
    ret = client_incoming.read(from_server, response_wire.data(), response_wire.size(), response_pos);
    _test_case.test(ret, __FUNCTION__, "receive the response under the old server traffic key");
    if (errorcode_t::success != ret) {
        return;
    }
    auto response = dynamic_cast<tls_handshake_key_update*>(client_incoming.get_handshakes().get(tls_handshake_type_t::key_update));
    _test_case.assert((nullptr != response) && (0 == response->get_request_update()), __FUNCTION__,
                      "encode the response with request_update=0 to prevent a response loop");
    _test_case.assert(false == client.get_session_info(from_client).has_pending_key_update_response(), __FUNCTION__,
                      "do not create a response obligation for request_update=0");

    const std::string application_message = "application data follows the requested KeyUpdate response";
    tls_record_application_data server_application(&server, application_message);
    binary_t application_wire;
    ret = server_application.write(from_server, application_wire);
    _test_case.test(ret, __FUNCTION__, "allow Application Data after the response has been sent");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == server.get_recordno(from_server), __FUNCTION__, "use sequence zero for the first record under the new server key");

    tls_record_application_data client_application(&client);
    size_t application_pos = 0;
    ret = client_application.read(from_server, application_wire.data(), application_wire.size(), application_pos);
    _test_case.test(ret, __FUNCTION__, "decrypt Application Data under the server's new traffic key");
    _test_case.assert(application_message == std::string(client_application.get_binary().begin(), client_application.get_binary().end()), __FUNCTION__,
                      "recover the application payload after the response");

    {
        tls_session failed_server;
        configure_tls13_key_update_response_endpoint(failed_server);
        failed_server.get_session_info(from_server).request_key_update_response();
        tls_composer failed_composer(&failed_server);
        ret = failed_composer.send_key_update_response(from_server, [](tls_session*, binary_t&) -> return_t { return errorcode_t::unexpected; });
        _test_case.assert(errorcode_t::unexpected == ret, __FUNCTION__, "propagate an ambiguous response transport failure");
        _test_case.assert(failed_server.is_terminal(), __FUNCTION__, "retire the session after an ambiguous response send");
        _test_case.assert(failed_server.get_session_info(from_server).has_pending_key_update_response(), __FUNCTION__,
                          "retain the in-flight obligation on the terminal session for diagnostics");
    }

    {
        tls_session reset_session;
        reset_session.get_session_info(from_client).request_key_update_response();
        reset_session.get_session_info(from_server).request_key_update_response();
        reset_session.reset_session_status();
        _test_case.assert(false == reset_session.get_session_info(from_client).has_pending_key_update_response(), __FUNCTION__,
                          "clear client-direction response state on session reset");
        _test_case.assert(false == reset_session.get_session_info(from_server).has_pending_key_update_response(), __FUNCTION__,
                          "clear server-direction response state on session reset");
    }
}

void test_tls13_key_update_preserves_pha_transcript() {
    // Scenario under test: TLS 1.3 KeyUpdate preserves transcript continuity for a subsequent PHA exchange.
    // Action: rotate the client application traffic key before CertificateRequest, Certificate, and PHA Finished processing.
    // Expected: exclude KeyUpdate from the handshake transcript while verifying PHA Finished with the active generation-one traffic secret.
    _test_case.begin("TLS 1.3 KeyUpdate preserves the PHA transcript");

    const binary_t request_context{0x50, 0x48};
    const auto configure_pha_endpoint = [&](tls_session& session) -> void {
        configure_tls13_key_update_pha_endpoint(session);
        session.update_session_status(session_status_client_hello);
        session.update_session_status(session_status_server_finished);
        session.update_session_status(session_status_client_finished);
        session.get_keyvalue().set(session_client_post_handshake_auth, 1);
        auto& secrets = session.get_tls_protection().get_secrets();
        secrets.assign(tls_secret_t::application_client_key, binary_t(16, 0x77));
        secrets.assign(tls_secret_t::application_client_iv, binary_t(12, 0x88));
        session.get_tls_protection().get_protection_context().add_signature_algorithm(tls_sigscheme_t::rsa_pss_rsae_sha256);
    };
    const auto transcript_digest = [](tls_session& session, binary_t& digest) -> return_t {
        auto hash = session.get_tls_protection().get_transcript_hash();
        if (nullptr == hash) {
            return errorcode_t::not_supported;
        }
        auto snapshot = hash->dup();
        hash->release();
        if (nullptr == snapshot) {
            return errorcode_t::unknown;
        }
        return_t ret = snapshot->digest(digest);
        snapshot->release();
        return ret;
    };
    const auto read_handshake = [](tls_session& session, tls_direction_t dir, const binary_t& wire) -> return_t {
        size_t pos = 0;
        auto parsed = tls_handshake::read(&session, dir, wire.data(), wire.size(), pos);
        if (nullptr == parsed) {
            return errorcode_t::bad_format;
        }
        parsed->release();
        return (pos == wire.size()) ? errorcode_t::success : errorcode_t::bad_format;
    };

    tls_session server;
    tls_session client_writer;
    tls_session client_reader;
    tls_session expected;
    configure_pha_endpoint(server);
    configure_pha_endpoint(client_writer);
    configure_pha_endpoint(client_reader);
    configure_pha_endpoint(expected);

    binary_t server_digest_before;
    binary_t client_digest_before;
    binary_t reader_digest_before;
    return_t ret = transcript_digest(server, server_digest_before);
    _test_case.test(ret, __FUNCTION__, "snapshot the server transcript before KeyUpdate");
    ret = transcript_digest(client_writer, client_digest_before);
    _test_case.test(ret, __FUNCTION__, "snapshot the client writer transcript before KeyUpdate");
    _test_case.assert(server_digest_before == client_digest_before, __FUNCTION__, "start the KeyUpdate/PHA exchange from the same transcript at both endpoints");
    ret = transcript_digest(client_reader, reader_digest_before);
    _test_case.test(ret, __FUNCTION__, "snapshot the client reader transcript before KeyUpdate");

    const binary_t client_generation_zero_secret = client_writer.get_tls_protection().get_secrets().get(tls_secret_t::c_ap_traffic);
    tls_record_application_data outgoing_update(&client_writer);
    outgoing_update.add(tls_handshake_type_t::key_update, &client_writer, [](tls_handshake* handshake) -> return_t {
        auto update = dynamic_cast<tls_handshake_key_update*>(handshake);
        if (nullptr == update) {
            return errorcode_t::invalid_parameter;
        }
        update->set_request_update(0);
        return errorcode_t::success;
    });
    binary_t key_update_wire;
    ret = outgoing_update.write(from_client, key_update_wire);
    _test_case.test(ret, __FUNCTION__, "write a protected client-direction KeyUpdate before the PHA request");
    if (errorcode_t::success != ret) {
        return;
    }

    binary_t client_digest_after_write;
    ret = transcript_digest(client_writer, client_digest_after_write);
    _test_case.assert(errorcode_t::success == ret && client_digest_before == client_digest_after_write, __FUNCTION__,
                      "exclude the locally written KeyUpdate from the client transcript");

    const auto read_key_update = [&](tls_session& endpoint, const char* message) -> return_t {
        tls_record_application_data incoming_update(&endpoint);
        size_t pos = 0;
        return_t read_ret = incoming_update.read(from_client, key_update_wire.data(), key_update_wire.size(), pos);
        _test_case.test(read_ret, __FUNCTION__, message);
        if (errorcode_t::success != read_ret) {
            return read_ret;
        }
        _test_case.assert(key_update_wire.size() == pos, __FUNCTION__, "consume the complete protected client KeyUpdate record");
        _test_case.assert(1 == incoming_update.get_handshakes().size(), __FUNCTION__, "publish the protected client KeyUpdate");
        return errorcode_t::success;
    };

    ret = read_key_update(server, "read the protected client KeyUpdate before composing the PHA request");
    if (errorcode_t::success != ret) {
        return;
    }
    ret = read_key_update(client_reader, "read the protected client KeyUpdate on the PHA peer-verification endpoint");
    if (errorcode_t::success != ret) {
        return;
    }
    ret = read_key_update(expected, "advance the expected PHA transcript endpoint through the client KeyUpdate");
    if (errorcode_t::success != ret) {
        return;
    }

    const binary_t client_generation_one_secret = client_writer.get_tls_protection().get_secrets().get(tls_secret_t::c_ap_traffic);
    _test_case.assert(client_generation_zero_secret != client_generation_one_secret, __FUNCTION__,
                      "replace the client application traffic secret at the protected KeyUpdate boundary");
    for (tls_session* endpoint : {&client_writer, &server, &client_reader, &expected}) {
        _test_case.assert(1 == endpoint->get_session_info(from_client).get_keyvalue().get(session_tls13_key_update_generation), __FUNCTION__,
                          "track generation one for each endpoint after client KeyUpdate");
        _test_case.assert(client_generation_one_secret == endpoint->get_tls_protection().get_secrets().get(tls_secret_t::c_ap_traffic), __FUNCTION__,
                          "retain the same active generation-one client traffic secret at each endpoint");
    }

    binary_t server_digest_after_update;
    binary_t client_digest_after_update;
    binary_t reader_digest_after_update;
    ret = transcript_digest(server, server_digest_after_update);
    _test_case.assert(errorcode_t::success == ret && server_digest_before == server_digest_after_update, __FUNCTION__,
                      "exclude the received client KeyUpdate from the server transcript");
    ret = transcript_digest(client_reader, reader_digest_after_update);
    _test_case.assert(errorcode_t::success == ret && reader_digest_before == reader_digest_after_update, __FUNCTION__,
                      "exclude the received client KeyUpdate from the PHA peer transcript");
    ret = transcript_digest(client_writer, client_digest_after_update);
    _test_case.assert(errorcode_t::success == ret && client_digest_before == client_digest_after_update, __FUNCTION__,
                      "preserve the client transcript after sending KeyUpdate");

    tls_handshake_certificate_request certificate_request(&server);
    certificate_request.set_request_context(request_context);
    auto signature_algorithms = new tls_extension_signature_algorithms(&certificate_request);
    signature_algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
    certificate_request.get_extensions().add(signature_algorithms);
    binary_t certificate_request_wire;
    ret = certificate_request.write(from_server, certificate_request_wire);
    _test_case.test(ret, __FUNCTION__, "write a PHA CertificateRequest after KeyUpdate");
    if (errorcode_t::success != ret) {
        return;
    }

    ret = read_handshake(client_writer, from_server, certificate_request_wire);
    _test_case.test(ret, __FUNCTION__, "read the post-KeyUpdate CertificateRequest on the client writer");
    if (errorcode_t::success != ret) {
        return;
    }
    ret = read_handshake(client_reader, from_server, certificate_request_wire);
    _test_case.test(ret, __FUNCTION__, "read the post-KeyUpdate CertificateRequest on the peer verifier");
    if (errorcode_t::success != ret) {
        return;
    }
    ret = read_handshake(expected, from_server, certificate_request_wire);
    _test_case.test(ret, __FUNCTION__, "initialize the expected PHA transcript from the same CertificateRequest");
    if (errorcode_t::success != ret) {
        return;
    }

    binary_t server_request_digest;
    binary_t client_request_digest;
    binary_t peer_request_digest;
    binary_t expected_request_digest;
    transcript_digest(server, server_request_digest);
    transcript_digest(client_writer, client_request_digest);
    transcript_digest(client_reader, peer_request_digest);
    transcript_digest(expected, expected_request_digest);
    _test_case.assert(server_request_digest == client_request_digest && server_request_digest == peer_request_digest && server_request_digest == expected_request_digest,
                      __FUNCTION__, "continue one identical transcript after KeyUpdate and the PHA CertificateRequest");

    tls_handshake_certificate certificate(&client_writer);
    certificate.set_request_context(request_context);
    binary_t certificate_wire;
    ret = certificate.write(from_client, certificate_wire);
    _test_case.test(ret, __FUNCTION__, "write the empty PHA Certificate response after KeyUpdate");
    if (errorcode_t::success != ret) {
        return;
    }
    ret = read_handshake(client_reader, from_client, certificate_wire);
    _test_case.test(ret, __FUNCTION__, "read the PHA Certificate response before Finished verification");
    if (errorcode_t::success != ret) {
        return;
    }
    ret = read_handshake(expected, from_client, certificate_wire);
    _test_case.test(ret, __FUNCTION__, "append the same PHA Certificate to the expected transcript");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_secret_t expected_secret{};
    binary_t expected_verify_data;
    hash_algorithm_t hash_algorithm = tls_advisor::get_instance()->algof_hash(0x1301);
    ret = expected.get_tls_protection().calc_finished(from_client, hash_algorithm, 32, expected_secret, expected_verify_data, tls_secret_t::c_ap_traffic);
    _test_case.test(ret, __FUNCTION__, "calculate PHA Finished from the transcript that excludes KeyUpdate and the active generation-one client traffic secret");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(tls_secret_t::c_ap_traffic == expected_secret, __FUNCTION__, "select the active client application traffic secret for PHA Finished");
    _test_case.assert(client_generation_one_secret == expected.get_tls_protection().get_secrets().get(expected_secret), __FUNCTION__,
                      "calculate expected PHA Finished from the active generation-one client traffic secret");

    tls_handshake_finished outgoing_finished(&client_writer);
    binary_t finished_wire;
    ret = outgoing_finished.write(from_client, finished_wire);
    _test_case.test(ret, __FUNCTION__, "write PHA Finished after the intervening KeyUpdate");
    if (errorcode_t::success != ret || finished_wire.size() < expected_verify_data.size()) {
        return;
    }
    binary_t actual_verify_data(finished_wire.end() - expected_verify_data.size(), finished_wire.end());
    _test_case.assert(expected_verify_data == actual_verify_data, __FUNCTION__,
                      "authenticate PHA Finished using the transcript without KeyUpdate and the active generation-one client traffic secret");

    ret = read_handshake(client_reader, from_client, finished_wire);
    _test_case.test(ret, __FUNCTION__, "verify PHA Finished after KeyUpdate at the peer");
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "accept PHA Finished with continuous transcript state");
    _test_case.assert(false == client_writer.is_pha_certificate_response_active(), __FUNCTION__, "retire the local PHA response after successful Finished serialization");
    _test_case.assert(false == client_reader.is_pha_certificate_response_active(), __FUNCTION__, "retire the peer PHA response after successful Finished verification");
    _test_case.assert(0 == test_count_fatal_alerts(client_writer, from_client), __FUNCTION__, "do not queue a local fatal alert");
    _test_case.assert(0 == test_count_fatal_alerts(client_reader, from_client), __FUNCTION__, "do not queue a peer fatal alert");
}
