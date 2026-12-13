/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_session_lightweight.cpp
 * @author GPT
 * @desc   TLS 1.2 and TLS 1.3 lightweight-session secret-retention scenarios.
 */

#include "testcase_gpt_common.hpp"

void test_tls_lightweight_session_default_retains_full_secret_store() {
    // Scenario: a completed TLS session uses the default full-history secret-retention policy.
    // Action: populate transient secrets, mark both Finished messages complete, and inspect the store.
    // Expected: lightweight retention remains disabled and every seeded secret stays available.
    _test_case.begin("TLS sessions retain full secret history by default");

    tls_session session;
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    auto& secrets = protection.get_secrets();
    secrets.assign(tls_secret_t::early_secret, binary_t(32, 0x11));
    secrets.assign(tls_secret_t::handshake, binary_t(32, 0x22));
    secrets.assign(tls_secret_t::shared_secret, binary_t(32, 0x33));

    session.update_session_statuses(session_status_server_finished | session_status_client_finished);

    _test_case.assert(0 == session.get_keyvalue().get(session_conf_lightweight_session), __FUNCTION__, "keep lightweight-session configuration disabled by default");
    _test_case.assert(32 == secrets.get(tls_secret_t::early_secret).size(), __FUNCTION__, "retain Early Secret in the default full session");
    _test_case.assert(32 == secrets.get(tls_secret_t::handshake).size(), __FUNCTION__, "retain Handshake Secret in the default full session");
    _test_case.assert(32 == secrets.get(tls_secret_t::shared_secret).size(), __FUNCTION__, "retain the shared secret in the default full session");
}

void test_tls13_lightweight_session_compacts_transient_secrets() {
    // Scenario: a TLS 1.3 session opts into lightweight retention after its handshake completes.
    // Action: seed transient and operational secrets, compact at a record boundary, then derive KeyUpdate and ticket material.
    // Expected: transient secrets are erased while application traffic, exporter, and resumption material remain usable.
    _test_case.begin("TLS 1.3 lightweight sessions discard transient secrets and retain operational material");

    tls_session session;
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    session.get_keyvalue().set(session_conf_lightweight_session, 1);

    auto& secrets = protection.get_secrets();
    secrets.assign(tls_secret_t::early_secret, binary_t(32, 0x11));
    secrets.assign(tls_secret_t::handshake_derived, binary_t(32, 0x12));
    secrets.assign(tls_secret_t::handshake, binary_t(32, 0x13));
    secrets.assign(tls_secret_t::shared_secret, binary_t(32, 0x14));
    secrets.assign(tls_secret_t::c_hs_traffic, binary_t(32, 0x15));
    secrets.assign(tls_secret_t::s_hs_traffic, binary_t(32, 0x16));
    secrets.assign(tls_secret_t::handshake_client_key, binary_t(16, 0x17));
    secrets.assign(tls_secret_t::handshake_server_key, binary_t(16, 0x18));
    secrets.assign(tls_secret_t::application_derived, binary_t(32, 0x19));
    secrets.assign(tls_secret_t::application, binary_t(32, 0x1a));
    secrets.assign(tls_secret_t::c_ap_traffic, binary_t(32, 0x21));
    secrets.assign(tls_secret_t::s_ap_traffic, binary_t(32, 0x22));
    secrets.assign(tls_secret_t::application_client_key, binary_t(16, 0x23));
    secrets.assign(tls_secret_t::application_client_iv, binary_t(12, 0x24));
    secrets.assign(tls_secret_t::application_server_key, binary_t(16, 0x25));
    secrets.assign(tls_secret_t::application_server_iv, binary_t(12, 0x26));
    secrets.assign(tls_secret_t::exp_master, binary_t(32, 0x27));
    secrets.assign(tls_secret_t::res_master, binary_t(32, 0x28));

    session.update_session_statuses(session_status_server_finished | session_status_client_finished);
    session.compact_secrets_at_record_boundary();

    _test_case.assert(secrets.get(tls_secret_t::early_secret).empty(), __FUNCTION__, "erase Early Secret after handshake completion");
    _test_case.assert(secrets.get(tls_secret_t::handshake).empty(), __FUNCTION__, "erase Handshake Secret after handshake completion");
    _test_case.assert(secrets.get(tls_secret_t::shared_secret).empty(), __FUNCTION__, "erase shared secret after handshake completion");
    _test_case.assert(secrets.get(tls_secret_t::c_hs_traffic).empty(), __FUNCTION__, "erase handshake traffic secrets after handshake completion");
    _test_case.assert(secrets.get(tls_secret_t::handshake_client_key).empty(), __FUNCTION__, "erase handshake traffic keys after handshake completion");
    _test_case.assert(secrets.get(tls_secret_t::application).empty(), __FUNCTION__, "erase the intermediate Application Secret after traffic-key derivation");

    _test_case.assert(32 == secrets.get(tls_secret_t::c_ap_traffic).size(), __FUNCTION__, "retain client application traffic secret for KeyUpdate");
    _test_case.assert(32 == secrets.get(tls_secret_t::s_ap_traffic).size(), __FUNCTION__, "retain server application traffic secret for KeyUpdate");
    _test_case.assert(16 == secrets.get(tls_secret_t::application_client_key).size(), __FUNCTION__, "retain client application record key");
    _test_case.assert(12 == secrets.get(tls_secret_t::application_server_iv).size(), __FUNCTION__, "retain server application record IV");
    _test_case.assert(32 == secrets.get(tls_secret_t::exp_master).size(), __FUNCTION__, "retain exporter master secret");
    _test_case.assert(32 == secrets.get(tls_secret_t::res_master).size(), __FUNCTION__, "retain resumption master secret for ticket issuance");

    binary_t next_traffic_secret;
    binary_t next_key;
    binary_t next_iv;
    return_t ret = protection.derive_next_application_traffic_material(&session, from_server, next_traffic_secret, next_key, next_iv);
    _test_case.test(ret, __FUNCTION__, "derive the next server traffic-key generation from retained application traffic secret");
    _test_case.assert((errorcode_t::success == ret) && (32 == next_traffic_secret.size()) && (16 == next_key.size()) && (12 == next_iv.size()), __FUNCTION__,
                      "keep KeyUpdate derivation operational after compaction");

    binary_t ticket_psk;
    ret = protection.calc_resumption_ticket_psk(binary_t{0x01, 0x02, 0x03}, ticket_psk);
    _test_case.test(ret, __FUNCTION__, "derive a resumption PSK from the retained resumption master secret");
    _test_case.assert((errorcode_t::success == ret) && (false == ticket_psk.empty()), __FUNCTION__, "keep post-handshake ticket derivation operational");
}

void test_tls12_lightweight_session_preserves_active_record_material() {
    // Scenario: a completed TLS 1.2 session opts into lightweight secret retention.
    // Action: seed the shared/master secrets and active directional record keys/IVs, then compact.
    // Expected: erase the completed shared secret but retain the master secret and active record material.
    _test_case.begin("TLS 1.2 lightweight sessions preserve active record and resumption material");

    tls_session session;
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_2);
    protection.set_cipher_suite(0xc02f);
    session.get_keyvalue().set(session_conf_lightweight_session, 1);

    auto& secrets = protection.get_secrets();
    secrets.assign(tls_secret_t::shared_secret, binary_t(32, 0x11));
    secrets.assign(tls_secret_t::master, binary_t(48, 0x22));
    secrets.assign(tls_secret_t::client_key, binary_t(16, 0x33));
    secrets.assign(tls_secret_t::server_key, binary_t(16, 0x44));
    secrets.assign(tls_secret_t::client_iv, binary_t(4, 0x55));
    secrets.assign(tls_secret_t::server_iv, binary_t(4, 0x66));

    session.update_session_statuses(session_status_server_finished | session_status_client_finished);
    session.compact_secrets_at_record_boundary();

    _test_case.assert(secrets.get(tls_secret_t::shared_secret).empty(), __FUNCTION__, "erase the completed TLS 1.2 shared secret");
    _test_case.assert(48 == secrets.get(tls_secret_t::master).size(), __FUNCTION__, "retain TLS 1.2 master secret for tickets and renegotiation");
    _test_case.assert(16 == secrets.get(tls_secret_t::client_key).size(), __FUNCTION__, "retain active client record key");
    _test_case.assert(16 == secrets.get(tls_secret_t::server_key).size(), __FUNCTION__, "retain active server record key");
    _test_case.assert(4 == secrets.get(tls_secret_t::client_iv).size(), __FUNCTION__, "retain active client record IV");
    _test_case.assert(4 == secrets.get(tls_secret_t::server_iv).size(), __FUNCTION__, "retain active server record IV");
}

void test_trial_server_socket_builder_enables_lightweight_sessions() {
    // Scenario: Trial TLS server sessions created through the builder use lightweight retention by policy.
    // Action: accept once through server_socket_builder and once through a directly constructed Trial socket.
    // Expected: enable retention only for the builder-created session; preserve the direct-socket default.
    _test_case.begin("server_socket_builder enables lightweight retention for Trial TLS sessions");

    auto advisor = tls_advisor::get_instance();
    auto collect_enabled_suites = [&advisor](std::set<uint16>& enabled) {
        advisor->enum_cipher_suites([&](const tls_cipher_suite_t* suite) {
            if ((nullptr != suite) && advisor->test_ciphersuite(suite->code)) {
                enabled.insert(suite->code);
            }
        });
    };
    test_tls_cipher_suite_guard original_policy_guard;
    std::string supported_suite_names;
    advisor->enum_cipher_suites([&](const tls_cipher_suite_t* suite) {
        if ((nullptr != suite) && (0 != (tls_flag_support & suite->flags))) {
            std::string name = (nullptr != suite->name_iana) ? suite->name_iana : advisor->nameof_tls_cipher_suite(suite->code);
            if (false == name.empty()) {
                if (false == supported_suite_names.empty()) {
                    supported_suite_names += ":";
                }
                supported_suite_names += name;
            }
        }
    });
    return_t policy_ret = advisor->set_ciphersuites(supported_suite_names.c_str());
    _test_case.test(policy_ret, __FUNCTION__, "configure a restricted allow-list containing every locally supported cipher suite");
    if (errorcode_t::success != policy_ret) {
        return;
    }
    std::set<uint16> original_enabled_suites;
    collect_enabled_suites(original_enabled_suites);
    {
        test_tls_group_policy_guard group_policy_guard;
        test_tls_cipher_suite_guard cipher_suite_guard;
        server_socket_builder builder;
        server_socket* server = builder.set(socket_scheme_tls | socket_scheme_trial).set_ciphersuites("TLS_AES_128_GCM_SHA256").build();
        _test_case.assert(nullptr != server, __FUNCTION__, "build a Trial TLS server socket");

        if (nullptr != server) {
            socket_context_t* context = nullptr;
            return_t ret = server->tls_accept(&context, INVALID_SOCKET);
            _test_case.test(ret, __FUNCTION__, "create a Trial TLS session through the server socket builder");
            if ((errorcode_t::success == ret) && (nullptr != context) && (nullptr != context->handle.session)) {
                _test_case.assert(1 == context->handle.session->get_keyvalue().get(session_conf_lightweight_session), __FUNCTION__,
                                  "automatically enable lightweight secret retention on the accepted Trial session");
            }
            if (nullptr != context) {
                server->close(context);
            }
            delete server;
        }

        // Direct Trial socket construction is intentionally opt-in and keeps the
        // session configuration default (0), unlike the builder's server policy.
        trial_tls_server_socket direct_server;
        socket_context_t* direct_context = nullptr;
        return_t ret = direct_server.tls_accept(&direct_context, INVALID_SOCKET);
        _test_case.test(ret, __FUNCTION__, "create a session from a directly constructed Trial TLS server");
        if ((errorcode_t::success == ret) && (nullptr != direct_context) && (nullptr != direct_context->handle.session)) {
            _test_case.assert(0 == direct_context->handle.session->get_keyvalue().get(session_conf_lightweight_session), __FUNCTION__,
                              "leave lightweight retention disabled for direct Trial socket construction");
        }
        if (nullptr != direct_context) {
            direct_server.close(direct_context);
        }
    }
    std::set<uint16> restored_enabled_suites;
    collect_enabled_suites(restored_enabled_suites);
    _test_case.assert(original_enabled_suites == restored_enabled_suites, __FUNCTION__,
                      "restore the caller's complete supported cipher-suite allow-list after the builder test");
}
