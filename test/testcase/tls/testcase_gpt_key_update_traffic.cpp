/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_key_update.cpp
 * @author GPT
 * @desc   TLS 1.3 KeyUpdate payload, directional traffic-key rotation, response ordering, and transcript-continuity tests.
 */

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
    session.update_session_status(static_cast<session_status_t>(session_status_server_hello | session_status_client_finished | session_status_server_finished));
    for (auto dir : {from_client, from_server}) {
        session.get_session_info(dir).begin_protection();
        session.get_session_info(dir).set_status(tls_handshake_type_t::finished);
    }
}

void test_tls13_key_update_traffic_material_derivation() {
    // Scenario under test: TLS 1.3 KeyUpdate derives the next directional traffic secret, AEAD key, and IV.
    // Action: derive next-generation material from the current application traffic secret.
    // Expected: produce the expected HKDF-derived values without prematurely committing the active generation.
    _test_case.begin("TLS 1.3 KeyUpdate directional traffic material derivation");

    {
        tls_session session;
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);  // TLS_AES_128_GCM_SHA256
        auto& secrets = protection.get_secrets();
        const binary_t client_secret(32, 0x33);
        const binary_t server_secret(32, 0x44);
        const binary_t client_key(16, 0xa1);
        const binary_t server_key(16, 0xb2);
        const binary_t client_iv(12, 0xc3);
        const binary_t server_iv(12, 0xd4);
        secrets.assign(tls_secret_t::c_ap_traffic, client_secret);
        secrets.assign(tls_secret_t::s_ap_traffic, server_secret);
        secrets.assign(tls_secret_t::application_client_key, client_key);
        secrets.assign(tls_secret_t::application_server_key, server_key);
        secrets.assign(tls_secret_t::application_client_iv, client_iv);
        secrets.assign(tls_secret_t::application_server_iv, server_iv);
        session.set_recordno(from_client, 17);
        session.set_recordno(from_server, 29);

        binary_t next_secret, next_key, next_iv;
        return_t ret = protection.derive_next_application_traffic_material(&session, from_client, next_secret, next_key, next_iv);
        _test_case.test(ret, __FUNCTION__, "derive client generation-one material with SHA-256");
        const binary_t expected_client_secret{0xde, 0x6f, 0x95, 0x59, 0xa2, 0x91, 0x65, 0x91, 0x57, 0x53, 0x78, 0x27, 0x3b, 0x03, 0x9c, 0x0e,
                                              0x9b, 0x7b, 0x27, 0x04, 0x70, 0x9e, 0x95, 0xd7, 0x9c, 0x60, 0x2d, 0xa0, 0xfc, 0xbf, 0xf7, 0xa6};
        const binary_t expected_client_key{0x6a, 0x54, 0x0a, 0xe4, 0xfa, 0xf1, 0x05, 0x4e, 0x18, 0xf1, 0x00, 0x1a, 0xb2, 0x21, 0xf5, 0xa1};
        const binary_t expected_client_iv{0x65, 0x99, 0xed, 0xe7, 0x0f, 0xdc, 0x61, 0x46, 0x2a, 0xfb, 0xeb, 0x11};
        _test_case.assert(expected_client_secret == next_secret, __FUNCTION__, "derive the client next traffic secret using the traffic upd label");
        _test_case.assert(expected_client_key == next_key, __FUNCTION__, "derive the client next AEAD key");
        _test_case.assert(expected_client_iv == next_iv, __FUNCTION__, "derive the client next AEAD IV");

        ret = protection.derive_next_application_traffic_material(&session, from_server, next_secret, next_key, next_iv);
        _test_case.test(ret, __FUNCTION__, "derive server generation-one material independently");
        const binary_t expected_server_secret{0x9c, 0xa8, 0x8c, 0xbd, 0x5f, 0xb2, 0x79, 0x42, 0xc7, 0x10, 0x5d, 0xae, 0x23, 0x56, 0x6e, 0xbe,
                                              0x0e, 0xe3, 0xe2, 0xc3, 0x1a, 0x26, 0x26, 0x19, 0x45, 0x40, 0xd2, 0xcf, 0x21, 0x69, 0xa5, 0x3a};
        const binary_t expected_server_key{0xd0, 0x6e, 0xaf, 0x26, 0x95, 0xa0, 0xb0, 0x8c, 0x07, 0x95, 0x5b, 0x1e, 0x7b, 0xa9, 0xa2, 0xcc};
        const binary_t expected_server_iv{0x5f, 0x55, 0x7e, 0xc1, 0x96, 0x80, 0x55, 0x95, 0x69, 0x7e, 0xa3, 0x62};
        _test_case.assert(expected_server_secret == next_secret, __FUNCTION__, "derive the server next traffic secret independently");
        _test_case.assert(expected_server_key == next_key, __FUNCTION__, "derive the server next AEAD key");
        _test_case.assert(expected_server_iv == next_iv, __FUNCTION__, "derive the server next AEAD IV");

        _test_case.assert(client_secret == secrets.get(tls_secret_t::c_ap_traffic), __FUNCTION__, "retain active client traffic secret until explicit activation");
        _test_case.assert(server_secret == secrets.get(tls_secret_t::s_ap_traffic), __FUNCTION__, "retain active server traffic secret until explicit activation");
        _test_case.assert(client_key == secrets.get(tls_secret_t::application_client_key), __FUNCTION__, "retain active client key until explicit activation");
        _test_case.assert(server_key == secrets.get(tls_secret_t::application_server_key), __FUNCTION__, "retain active server key until explicit activation");
        _test_case.assert(client_iv == secrets.get(tls_secret_t::application_client_iv), __FUNCTION__, "retain active client IV until explicit activation");
        _test_case.assert(server_iv == secrets.get(tls_secret_t::application_server_iv), __FUNCTION__, "retain active server IV until explicit activation");
        _test_case.assert(17 == session.get_recordno(from_client), __FUNCTION__, "derivation does not reset client record sequence");
        _test_case.assert(29 == session.get_recordno(from_server), __FUNCTION__, "derivation does not reset server record sequence");
    }

    {
        tls_session session;
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1302);  // TLS_AES_256_GCM_SHA384
        protection.get_secrets().assign(tls_secret_t::s_ap_traffic, binary_t(48, 0x44));

        binary_t next_secret, next_key, next_iv;
        return_t ret = protection.derive_next_application_traffic_material(&session, from_server, next_secret, next_key, next_iv);
        _test_case.test(ret, __FUNCTION__, "derive SHA-384 traffic material");
        const binary_t expected_secret{0x7d, 0xb4, 0xea, 0x2b, 0x49, 0x63, 0x90, 0x62, 0xcc, 0x8f, 0x6f, 0xcd, 0x68, 0x10, 0x6e, 0xe5,
                                       0xc8, 0xb8, 0x08, 0xc5, 0xbc, 0x27, 0x88, 0x29, 0xc1, 0x00, 0x6d, 0x54, 0x40, 0x28, 0xc1, 0x3f,
                                       0xbc, 0x5a, 0xc2, 0x58, 0xd2, 0xa2, 0x09, 0xfa, 0x74, 0xc2, 0x1e, 0x8d, 0xf0, 0xa9, 0x8b, 0x57};
        const binary_t expected_key{0x58, 0xa0, 0x49, 0xa2, 0x79, 0x89, 0xb1, 0xb0, 0x06, 0x0b, 0x51, 0x6c, 0x7d, 0xd5, 0x75, 0x6a,
                                    0xd6, 0x7c, 0x06, 0x1c, 0xf8, 0xc4, 0x9d, 0x58, 0xd6, 0x6c, 0x18, 0xf4, 0x1d, 0x4f, 0xde, 0xb5};
        const binary_t expected_iv{0x61, 0x0f, 0x94, 0xc6, 0x87, 0x7b, 0x80, 0x4a, 0xaa, 0x76, 0x45, 0x16};
        _test_case.assert(expected_secret == next_secret, __FUNCTION__, "derive SHA-384 next traffic secret");
        _test_case.assert(expected_key == next_key, __FUNCTION__, "derive SHA-384 next AEAD key");
        _test_case.assert(expected_iv == next_iv, __FUNCTION__, "derive SHA-384 next AEAD IV");
    }

    {
        tls_session session;
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        binary_t next_secret{0xaa};
        binary_t next_key{0xbb};
        binary_t next_iv{0xcc};
        return_t ret = protection.derive_next_application_traffic_material(&session, from_client, next_secret, next_key, next_iv);
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "reject derivation when the directional traffic secret is absent");
        _test_case.assert(binary_t{0xaa} == next_secret, __FUNCTION__, "preserve caller output on derivation failure");
        _test_case.assert(binary_t{0xbb} == next_key, __FUNCTION__, "preserve key output on derivation failure");
        _test_case.assert(binary_t{0xcc} == next_iv, __FUNCTION__, "preserve IV output on derivation failure");
    }

    {
        tls_session session;
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_2);
        protection.set_cipher_suite(0x1301);
        protection.get_secrets().assign(tls_secret_t::c_ap_traffic, binary_t(32, 0x33));
        binary_t next_secret, next_key, next_iv;
        return_t ret = protection.derive_next_application_traffic_material(&session, from_client, next_secret, next_key, next_iv);
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "reject traffic update derivation outside TLS 1.3");
    }
}

void test_tls13_key_update_traffic_material_activation() {
    // Scenario under test: TLS 1.3 KeyUpdate activates client and server traffic material independently.
    // Action: activate each direction in turn while tracking record sequence and usage counters.
    // Expected: replace only the selected direction's secret/key/IV and reset only its counters.
    _test_case.begin("TLS 1.3 KeyUpdate directional traffic material activation");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);

    auto& secrets = protection.get_secrets();
    const binary_t client_secret(32, 0x33);
    const binary_t server_secret(32, 0x44);
    const binary_t client_key(16, 0xa1);
    const binary_t server_key(16, 0xb2);
    const binary_t client_iv(12, 0xc3);
    const binary_t server_iv(12, 0xd4);
    secrets.assign(tls_secret_t::c_ap_traffic, client_secret);
    secrets.assign(tls_secret_t::s_ap_traffic, server_secret);
    secrets.assign(tls_secret_t::application_client_key, client_key);
    secrets.assign(tls_secret_t::application_server_key, server_key);
    secrets.assign(tls_secret_t::application_client_iv, client_iv);
    secrets.assign(tls_secret_t::application_server_iv, server_iv);

    session.set_recordno(from_client, 17);
    session.set_recordno(from_server, 29);
    session.get_session_info(from_client).get_keyvalue().set(session_tls13_key_usage_bytes, 4096);
    session.get_session_info(from_server).get_keyvalue().set(session_tls13_key_usage_bytes, 8192);

    return_t ret = protection.activate_next_application_traffic_material(&session, from_client);
    _test_case.test(ret, __FUNCTION__, "activate the client direction's next traffic generation");

    const binary_t expected_client_secret{0xde, 0x6f, 0x95, 0x59, 0xa2, 0x91, 0x65, 0x91, 0x57, 0x53, 0x78, 0x27, 0x3b, 0x03, 0x9c, 0x0e,
                                          0x9b, 0x7b, 0x27, 0x04, 0x70, 0x9e, 0x95, 0xd7, 0x9c, 0x60, 0x2d, 0xa0, 0xfc, 0xbf, 0xf7, 0xa6};
    const binary_t expected_client_key{0x6a, 0x54, 0x0a, 0xe4, 0xfa, 0xf1, 0x05, 0x4e, 0x18, 0xf1, 0x00, 0x1a, 0xb2, 0x21, 0xf5, 0xa1};
    const binary_t expected_client_iv{0x65, 0x99, 0xed, 0xe7, 0x0f, 0xdc, 0x61, 0x46, 0x2a, 0xfb, 0xeb, 0x11};
    _test_case.assert(expected_client_secret == secrets.get(tls_secret_t::c_ap_traffic), __FUNCTION__, "replace only the client traffic secret");
    _test_case.assert(expected_client_key == secrets.get(tls_secret_t::application_client_key), __FUNCTION__, "replace the client AEAD key");
    _test_case.assert(expected_client_iv == secrets.get(tls_secret_t::application_client_iv), __FUNCTION__, "replace the client AEAD IV");
    _test_case.assert(server_secret == secrets.get(tls_secret_t::s_ap_traffic), __FUNCTION__, "preserve the server traffic secret");
    _test_case.assert(server_key == secrets.get(tls_secret_t::application_server_key), __FUNCTION__, "preserve the server AEAD key");
    _test_case.assert(server_iv == secrets.get(tls_secret_t::application_server_iv), __FUNCTION__, "preserve the server AEAD IV");
    _test_case.assert(0 == session.get_recordno(from_client), __FUNCTION__, "reset only the client record sequence");
    _test_case.assert(29 == session.get_recordno(from_server), __FUNCTION__, "preserve the server record sequence");
    _test_case.assert(0 == session.get_session_info(from_client).get_keyvalue().get(session_tls13_key_usage_bytes), __FUNCTION__,
                      "reset the client per-key plaintext usage counter");
    _test_case.assert(8192 == session.get_session_info(from_server).get_keyvalue().get(session_tls13_key_usage_bytes), __FUNCTION__,
                      "preserve the server per-key plaintext usage counter");

    ret = protection.activate_next_application_traffic_material(&session, from_server);
    _test_case.test(ret, __FUNCTION__, "activate the server direction independently");
    const binary_t expected_server_secret{0x9c, 0xa8, 0x8c, 0xbd, 0x5f, 0xb2, 0x79, 0x42, 0xc7, 0x10, 0x5d, 0xae, 0x23, 0x56, 0x6e, 0xbe,
                                          0x0e, 0xe3, 0xe2, 0xc3, 0x1a, 0x26, 0x26, 0x19, 0x45, 0x40, 0xd2, 0xcf, 0x21, 0x69, 0xa5, 0x3a};
    const binary_t expected_server_key{0xd0, 0x6e, 0xaf, 0x26, 0x95, 0xa0, 0xb0, 0x8c, 0x07, 0x95, 0x5b, 0x1e, 0x7b, 0xa9, 0xa2, 0xcc};
    const binary_t expected_server_iv{0x5f, 0x55, 0x7e, 0xc1, 0x96, 0x80, 0x55, 0x95, 0x69, 0x7e, 0xa3, 0x62};
    _test_case.assert(expected_server_secret == secrets.get(tls_secret_t::s_ap_traffic), __FUNCTION__, "replace the server traffic secret");
    _test_case.assert(expected_server_key == secrets.get(tls_secret_t::application_server_key), __FUNCTION__, "replace the server AEAD key");
    _test_case.assert(expected_server_iv == secrets.get(tls_secret_t::application_server_iv), __FUNCTION__, "replace the server AEAD IV");
    _test_case.assert(0 == session.get_recordno(from_server), __FUNCTION__, "reset the server record sequence");
    _test_case.assert(0 == session.get_session_info(from_server).get_keyvalue().get(session_tls13_key_usage_bytes), __FUNCTION__,
                      "reset the server per-key plaintext usage counter");
}

void test_tls13_key_update_protected_record_activation() {
    // Scenario under test: protected TLS 1.3 KeyUpdate rotates traffic keys at the record boundary.
    // Action: exchange protected KeyUpdate records in both directions and inspect endpoint key generations.
    // Expected: encrypt and authenticate KeyUpdate with the old key, then use the next key for subsequent records.
    _test_case.begin("TLS 1.3 protected KeyUpdate record activation");

    auto exercise_direction = [](tls_direction_t dir, tls_secret_t traffic_secret, tls_secret_t traffic_key, tls_secret_t traffic_iv, session_status_t finished_status,
                                 const char* direction_name) -> void {
        tls_session writer;
        tls_session reader;
        configure_tls13_key_update_activation_endpoint(writer, dir, traffic_secret, traffic_key, traffic_iv, finished_status);
        configure_tls13_key_update_activation_endpoint(reader, dir, traffic_secret, traffic_key, traffic_iv, finished_status);

        const binary_t old_traffic_secret = writer.get_tls_protection().get_secrets().get(traffic_secret);
        tls_record_application_data outgoing_update(&writer);
        outgoing_update.add(tls_handshake_type_t::key_update, &writer, [](tls_handshake* handshake) -> return_t {
            auto update = dynamic_cast<tls_handshake_key_update*>(handshake);
            if (nullptr == update) {
                return errorcode_t::invalid_parameter;
            }
            update->set_request_update(0);
            return errorcode_t::success;
        });

        binary_t update_wire;
        return_t ret = outgoing_update.write(dir, update_wire);
        _test_case.test(ret, __FUNCTION__, direction_name);
        if (errorcode_t::success != ret) {
            return;
        }

        const binary_t writer_next_secret = writer.get_tls_protection().get_secrets().get(traffic_secret);
        _test_case.assert(old_traffic_secret != writer_next_secret, __FUNCTION__, "activate the sender's next traffic secret after encrypting KeyUpdate");
        _test_case.assert(1 == writer.get_session_info(dir).get_keyvalue().get(session_tls13_key_update_generation), __FUNCTION__,
                          "advance only the sender's active directional generation after KeyUpdate");
        _test_case.assert(0 == writer.get_recordno(dir), __FUNCTION__, "reset sender sequence after KeyUpdate record encryption");

        tls_record_application_data incoming_update(&reader);
        size_t update_pos = 0;
        ret = incoming_update.read(dir, update_wire.data(), update_wire.size(), update_pos);
        _test_case.test(ret, __FUNCTION__, "decrypt and parse KeyUpdate under the old traffic key");
        if (errorcode_t::success != ret) {
            return;
        }
        _test_case.assert(update_wire.size() == update_pos, __FUNCTION__, "consume the complete KeyUpdate record");
        _test_case.assert(1 == incoming_update.get_handshakes().size(), __FUNCTION__, "publish the parsed KeyUpdate");
        _test_case.assert(writer_next_secret == reader.get_tls_protection().get_secrets().get(traffic_secret), __FUNCTION__,
                          "activate the receiver's matching next traffic secret after parsing");
        _test_case.assert(1 == reader.get_session_info(dir).get_keyvalue().get(session_tls13_key_update_generation), __FUNCTION__,
                          "advance the receiver's matching directional generation after parsing");
        _test_case.assert(0 == reader.get_recordno(dir), __FUNCTION__, "reset receiver sequence after KeyUpdate record decryption");

        const std::string application_message = "application data after KeyUpdate";
        tls_record_application_data outgoing_application(&writer, application_message);
        binary_t application_wire;
        ret = outgoing_application.write(dir, application_wire);
        _test_case.test(ret, __FUNCTION__, "encrypt following Application Data with the new traffic key");
        if (errorcode_t::success != ret) {
            return;
        }
        _test_case.assert(1 == writer.get_recordno(dir), __FUNCTION__, "start the new sender sequence at zero");

        // Reuse the reader object deliberately: stale parsed handshakes from
        // the previous record must not trigger another key generation.
        tls_record_application_data& incoming_application = incoming_update;
        size_t application_pos = 0;
        ret = incoming_application.read(dir, application_wire.data(), application_wire.size(), application_pos);
        _test_case.test(ret, __FUNCTION__, "decrypt following Application Data with the new traffic key");
        _test_case.assert(application_message == std::string(incoming_application.get_binary().begin(), incoming_application.get_binary().end()), __FUNCTION__,
                          "recover Application Data after the key transition");
        _test_case.assert(writer_next_secret == reader.get_tls_protection().get_secrets().get(traffic_secret), __FUNCTION__,
                          "do not activate a stale KeyUpdate again while reusing the record object");
        _test_case.assert(1 == writer.get_session_info(dir).get_keyvalue().get(session_tls13_key_update_generation), __FUNCTION__,
                          "keep the sender generation unchanged for subsequent Application Data");
        _test_case.assert(1 == reader.get_session_info(dir).get_keyvalue().get(session_tls13_key_update_generation), __FUNCTION__,
                          "keep the receiver generation unchanged when reusing the record object");
        _test_case.assert(1 == reader.get_recordno(dir), __FUNCTION__, "start the new receiver sequence at zero");

        tls_record_application_data outgoing_second_update(&writer);
        outgoing_second_update.add(tls_handshake_type_t::key_update, &writer, [](tls_handshake* handshake) -> return_t {
            auto update = dynamic_cast<tls_handshake_key_update*>(handshake);
            if (nullptr == update) {
                return errorcode_t::invalid_parameter;
            }
            update->set_request_update(0);
            return errorcode_t::success;
        });
        binary_t second_update_wire;
        ret = outgoing_second_update.write(dir, second_update_wire);
        _test_case.test(ret, __FUNCTION__, "send a second KeyUpdate from the active generation-one key");
        if (errorcode_t::success != ret) {
            return;
        }
        _test_case.assert(2 == writer.get_session_info(dir).get_keyvalue().get(session_tls13_key_update_generation), __FUNCTION__,
                          "count repeated KeyUpdate transitions in the sender direction");

        tls_record_application_data incoming_second_update(&reader);
        size_t second_update_pos = 0;
        ret = incoming_second_update.read(dir, second_update_wire.data(), second_update_wire.size(), second_update_pos);
        _test_case.test(ret, __FUNCTION__, "receive a second KeyUpdate under the generation-one key");
        if (errorcode_t::success != ret) {
            return;
        }
        _test_case.assert(second_update_wire.size() == second_update_pos, __FUNCTION__, "consume the complete second KeyUpdate record");
        _test_case.assert(2 == reader.get_session_info(dir).get_keyvalue().get(session_tls13_key_update_generation), __FUNCTION__,
                          "count repeated KeyUpdate transitions in the receiver direction");
        _test_case.assert(0 == writer.get_recordno(dir), __FUNCTION__, "reset sender sequence for generation two");
        _test_case.assert(0 == reader.get_recordno(dir), __FUNCTION__, "reset receiver sequence for generation two");
    };

    exercise_direction(from_client, tls_secret_t::c_ap_traffic, tls_secret_t::application_client_key, tls_secret_t::application_client_iv, session_status_client_finished,
                       "activate client-direction keys at the protected record boundary");
    exercise_direction(from_server, tls_secret_t::s_ap_traffic, tls_secret_t::application_server_key, tls_secret_t::application_server_iv, session_status_server_finished,
                       "activate server-direction keys at the protected record boundary");

    {
        tls_session writer;
        configure_tls13_key_update_activation_endpoint(writer, from_server, tls_secret_t::s_ap_traffic, tls_secret_t::application_server_key,
                                                       tls_secret_t::application_server_iv, session_status_server_finished);
        writer.get_tls_protection().get_secrets().assign(tls_secret_t::s_ap_traffic, binary_t{});
        tls_record_application_data outgoing_update(&writer);
        outgoing_update.add(tls_handshake_type_t::key_update, &writer, [](tls_handshake* handshake) -> return_t {
            auto update = dynamic_cast<tls_handshake_key_update*>(handshake);
            if (nullptr == update) {
                return errorcode_t::invalid_parameter;
            }
            update->set_request_update(0);
            return errorcode_t::success;
        });
        binary_t wire;
        return_t ret = outgoing_update.write(from_server, wire);
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "fail closed when next traffic material cannot be derived");
        _test_case.assert(wire.empty(), __FUNCTION__, "do not expose a KeyUpdate record whose key transition failed");
        _test_case.assert(writer.get_session_info(from_server).has_alert(tls_alertlevel_t::fatal), __FUNCTION__,
                          "queue a fatal internal_error before any record sequence is consumed");
        _test_case.assert(0 == writer.get_recordno(from_server), __FUNCTION__, "preserve the old-key sequence because the failed KeyUpdate record was not emitted");
        _test_case.assert(0 == writer.get_session_info(from_server).get_keyvalue().get(session_tls13_key_update_generation), __FUNCTION__,
                          "do not advance the generation when next traffic material cannot be derived");

        tls_session reader;
        configure_tls13_key_update_activation_endpoint(reader, from_server, tls_secret_t::s_ap_traffic, tls_secret_t::application_server_key,
                                                       tls_secret_t::application_server_iv, session_status_server_finished);
        binary_t alert_wire;
        ret = tls_flush_alerts(&writer, from_server, from_server, [&](binary_t& wire) -> return_t {
            alert_wire = wire;
            return errorcode_t::success;
        });
        _test_case.test(ret, __FUNCTION__, "serialize the queued fatal alert under the unchanged old traffic key");
        if (errorcode_t::success == ret) {
            _test_case.assert(false == alert_wire.empty(), __FUNCTION__, "produce protected alert bytes after KeyUpdate derivation failure");
            tls_record_application_data incoming_alert(&reader);
            size_t alert_pos = 0;
            ret = incoming_alert.read(from_server, alert_wire.data(), alert_wire.size(), alert_pos);
            _test_case.test(ret, __FUNCTION__, "authenticate the fatal alert at the peer's expected old-key sequence");
            _test_case.assert(alert_wire.size() == alert_pos, __FUNCTION__, "consume the complete protected fatal alert");
            _test_case.assert(1 == test_count_fatal_alert(reader, from_server, tls_alertdesc_t::internal_error), __FUNCTION__,
                              "deliver exactly one fatal internal_error to the peer");
            _test_case.assert(1 == writer.get_recordno(from_server), __FUNCTION__, "advance the sender sequence only for the successfully emitted alert");
            _test_case.assert(1 == reader.get_recordno(from_server), __FUNCTION__, "authenticate the alert at sequence zero and advance the peer sequence");
        }
    }
}

void test_tls13_key_update_generation_limit() {
    // Scenario under test: TLS 1.3 KeyUpdate enforces the sender's maximum traffic-key generation.
    // Action: test the last permitted generation, an over-limit update, a suppressed response, and peer receive behavior.
    // Expected: refuse only local generation overflow without consuming a record sequence or incorrectly limiting peer generations.
    _test_case.begin("TLS 1.3 KeyUpdate sender generation limit");

    constexpr uint64 generation_max = tls13_key_update_generation_limit;

    {
        tls_session writer;
        configure_tls13_key_update_activation_endpoint(writer, from_server, tls_secret_t::s_ap_traffic, tls_secret_t::application_server_key,
                                                       tls_secret_t::application_server_iv, session_status_server_finished);
        writer.get_session_info(from_server).get_keyvalue().set(session_tls13_key_update_generation, generation_max - 1);

        tls_record_application_data final_update(&writer);
        final_update.add(tls_handshake_type_t::key_update, &writer, [](tls_handshake* handshake) -> return_t {
            auto update = dynamic_cast<tls_handshake_key_update*>(handshake);
            if (nullptr == update) {
                return errorcode_t::invalid_parameter;
            }
            update->set_request_update(0);
            return errorcode_t::success;
        });
        binary_t wire;
        return_t ret = final_update.write(from_server, wire);
        _test_case.test(ret, __FUNCTION__, "allow the final permitted KeyUpdate from generation 2^48-2");
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "permit transition to generation 2^48-1");
        _test_case.assert(generation_max == writer.get_session_info(from_server).get_keyvalue().get(session_tls13_key_update_generation), __FUNCTION__,
                          "stop at the maximum permitted sending generation");
        _test_case.assert(false == wire.empty(), __FUNCTION__, "serialize the final permitted KeyUpdate");
    }

    {
        tls_session writer;
        configure_tls13_key_update_activation_endpoint(writer, from_server, tls_secret_t::s_ap_traffic, tls_secret_t::application_server_key,
                                                       tls_secret_t::application_server_iv, session_status_server_finished);
        writer.get_session_info(from_server).get_keyvalue().set(session_tls13_key_update_generation, generation_max);

        tls_record_application_data blocked_update(&writer);
        blocked_update.add(tls_handshake_type_t::key_update, &writer, [](tls_handshake* handshake) -> return_t {
            auto update = dynamic_cast<tls_handshake_key_update*>(handshake);
            if (nullptr == update) {
                return errorcode_t::invalid_parameter;
            }
            update->set_request_update(0);
            return errorcode_t::success;
        });
        binary_t wire;
        return_t ret = blocked_update.write(from_server, wire);
        _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "refuse a local KeyUpdate that would exceed generation 2^48-1");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no record at the sender generation limit");
        _test_case.assert(generation_max == writer.get_session_info(from_server).get_keyvalue().get(session_tls13_key_update_generation), __FUNCTION__,
                          "leave the sender generation at its maximum");
        _test_case.assert(0 == writer.get_recordno(from_server), __FUNCTION__, "do not consume a record sequence for a refused update");
    }

    {
        tls_session server;
        configure_tls13_key_update_response_endpoint(server);
        auto& response_state = server.get_session_info(from_server);
        response_state.get_keyvalue().set(session_tls13_key_update_generation, generation_max);
        response_state.request_key_update_response();

        tls_composer composer(&server);
        bool send_called = false;
        binary_t wire;
        return_t ret = composer.send_key_update_response(from_server, [&](tls_session*, binary_t&) -> return_t {
            send_called = true;
            return errorcode_t::success;
        });
        _test_case.test(ret, __FUNCTION__, "ignore a requested response that would exceed the sender generation limit");
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "treat the suppressed response as a handled request");
        _test_case.assert(false == send_called, __FUNCTION__, "do not invoke transport for the prohibited response");
        _test_case.assert(false == response_state.has_pending_key_update_response(), __FUNCTION__, "consume the ignored response obligation");
        _test_case.assert(generation_max == response_state.get_keyvalue().get(session_tls13_key_update_generation), __FUNCTION__,
                          "do not advance generation when the response is suppressed");
        _test_case.assert(0 == server.get_recordno(from_server), __FUNCTION__, "do not consume a record sequence for the suppressed response");
        _test_case.assert(false == server.is_terminal(), __FUNCTION__, "keep the session usable after ignoring update_requested");
    }

    {
        tls_session reader;
        reader.set_type(session_type_t::tls);
        reader.get_tls_protection().set_tls_version(tls1_3);
        reader.update_session_status(session_status_server_finished);
        reader.get_session_info(from_server).get_keyvalue().set(session_tls13_key_update_generation, generation_max);
        const binary_t message{static_cast<byte_t>(tls_handshake_type_t::key_update), 0x00, 0x00, 0x01, 0x00};
        size_t pos = 0;
        tls_handshake* decoded = tls_handshake::read(&reader, from_server, message.data(), message.size(), pos);
        _test_case.assert(nullptr != decoded, __FUNCTION__, "do not enforce the sender-only generation cap while receiving KeyUpdate");
        if (decoded) {
            decoded->release();
        }
        _test_case.assert(0 == test_count_fatal_alert(reader, from_server, tls_alertdesc_t::illegal_parameter), __FUNCTION__,
                          "do not queue illegal_parameter for a peer generation beyond the local sending cap");
    }
}
