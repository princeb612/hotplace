/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_renegotiation_negotiation_helpers.hpp
 * @author GPT
 * @desc   Shared TLS renegotiation test-session and ClientHello fixtures.
 */

#ifndef __HOTPLACE_TEST_TESTCASE_TLS_TESTCASEGPTRENEGOTIATIONNEGOTIATIONHELPERS__
#define __HOTPLACE_TEST_TESTCASE_TLS_TESTCASEGPTRENEGOTIATIONNEGOTIATIONHELPERS__

#include <algorithm>

#include "testcase_gpt_common.hpp"

static inline void configure_tls12_completed_secure_session(tls_session& session, bool enable_renegotiation) {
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

static inline return_t write_tls12_renegotiation_client_hello(tls_session& session, binary_t& wire) {
    tls_handshake_client_hello hello(&session);
    hello.add_ciphersuite(0xc02f);
    auto versions = new tls_extension_client_supported_versions(&hello);
    versions->add(tls1_2);
    hello.get_extensions().add(versions);
    return hello.write(from_client, wire);
}

static inline return_t configure_tls12_directional_renegotiation_ccs_session(tls_session& session) {
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_2);
    protection.set_cipher_suite(0xc02f);  // New renegotiated suite: AES-128-GCM.
    protection.set_flow(tls_flow_t::renegotiation);
    session.get_keyvalue().set(session_tls_version, tls1_2);

    // The existing connection deliberately uses distinct AES-256-GCM suites by direction:
    // client writes ECDHE-RSA, server writes ECDHE-ECDSA.
    session.get_session_info(from_client).begin_protection();
    session.get_session_info(from_server).begin_protection();
    session.get_session_info(from_client).set_active_cipher_suite(0xc030);
    session.get_session_info(from_server).set_active_cipher_suite(0xc02c);
    session.update_session_status(session_status_server_key_exchange);
    session.update_session_status(session_status_client_key_exchange);

    auto& secrets = protection.get_secrets();
    secrets.assign(tls_secret_t::client_key, binary_t(32, 0x11));
    secrets.assign(tls_secret_t::client_iv, binary_t(4, 0x21));
    secrets.assign(tls_secret_t::server_key, binary_t(32, 0x12));
    secrets.assign(tls_secret_t::server_iv, binary_t(4, 0x22));

    const binary_t master_secret(48, 0x31);
    const binary_t client_random(32, 0x41);
    const binary_t server_random(32, 0x42);
    secrets.assign(tls_secret_t::master, master_secret);
    secrets.assign(tls_secret_t::client_hello_random, client_random);
    secrets.assign(tls_secret_t::server_hello_random, server_random);
    return protection.calc_keyblock(hash_algorithm_t::sha2_256, master_secret, client_random, server_random, 0xc02f);
}

static inline return_t test_configure_tls12_renegotiation_ccs_session(tls_session& session) {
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

#endif
