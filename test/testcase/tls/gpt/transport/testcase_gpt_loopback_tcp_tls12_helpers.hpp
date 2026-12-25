/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp_tls12_helpers.hpp
 * @author GPT
 * @desc   Shared TLS 1.2 loopback peer-session and ClientHello record fixtures.
 */

#ifndef __HOTPLACE_TEST_TESTCASE_TLS_TESTCASEGPTLOOPBACKTCPTLS12HELPERS__
#define __HOTPLACE_TEST_TESTCASE_TLS_TESTCASEGPTLOOPBACKTCPTLS12HELPERS__

#include "testcase_gpt_loopback_tcp_common.hpp"

static inline return_t test_configure_tls12_loopback_renegotiation_session(tls_session& session) {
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

static inline return_t test_configure_tls12_live_peer_session(tls_session& session) {
    session.set_type(session_type_t::tls);
    return_t ret = test_configure_tls12_loopback_renegotiation_session(session);
    if (errorcode_t::success != ret) {
        return ret;
    }

    auto& protection = session.get_tls_protection();
    protection.set_flow(tls_flow_t::one_rtt);
    session.reset_session_status();
    session.get_keyvalue().set(session_tls1_2_ticket_resumed, 1);
    session.update_session_status(session_status_client_finished);
    session.update_session_status(session_status_server_finished);
    session.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
    session.get_session_info(from_server).set_status(tls_handshake_type_t::finished);
    session.get_session_info(from_client).set_active_cipher_suite(0xc02f);
    session.get_session_info(from_server).set_active_cipher_suite(0xc02f);
    session.get_keyvalue().set(session_tls_version, tls1_2);
    session.get_keyvalue().set(session_conf_enable_tls12_renegotiation, 1);
    session.get_keyvalue().set(session_tls12_secure_renegotiation, 1);
    protection.get_secrets().assign(tls_secret_t::client_verifydata, binary_t(12, 0x31));
    protection.get_secrets().assign(tls_secret_t::server_verifydata, binary_t(12, 0x42));
    session.set_recordno(from_client, 0);
    session.set_recordno(from_server, 0);
    return errorcode_t::success;
}

static inline return_t test_write_tls12_renegotiation_client_hello_record(tls_session& session, binary_t& wire, uint16 selected_cipher_suite = 0xc02f) {
    tls_record_builder builder;
    tls_record* record = builder.set(&session).set(tls_content_type_t::handshake).set(from_client).construct().build();
    if (nullptr == record) {
        return errorcode_t::internal_error;
    }

    record->add(tls_handshake_type_t::client_hello, &session, [selected_cipher_suite](tls_handshake* handshake) -> return_t {
        auto hello = static_cast<tls_handshake_client_hello*>(handshake);
        return_t ret = hello->add_ciphersuite(selected_cipher_suite);
        if (errorcode_t::success != ret) {
            return ret;
        }

        // RFC 5746 requires the renegotiation_info extension on a
        // renegotiating ClientHello; its writer uses the session's
        // client_verifydata for the verify_connection binding.
        hello->get_extensions().add(new tls_extension_renegotiation_info(hello));

        // Advertise the P-256 group used by this TLS 1.2 ECDHE_RSA fixture.
        auto supported_groups = new tls_extension_supported_groups(hello);
        supported_groups->add(tls_group_t::secp256r1);
        hello->get_extensions().add(supported_groups);

        // Advertise RSA/SHA-256 for the TLS 1.2 ECDHE_RSA ServerKeyExchange.
        auto signature_algorithms = new tls_extension_signature_algorithms(hello);
        signature_algorithms->add(tls_sigscheme_t::rsa_pkcs1_sha256);
        hello->get_extensions().add(signature_algorithms);

        auto supported_versions = new tls_extension_client_supported_versions(hello);
        supported_versions->add(tls1_2);
        hello->get_extensions().add(supported_versions);
        return errorcode_t::success;
    });

    return_t ret = record->write(from_client, wire);
    record->release();
    return ret;
}

#endif
