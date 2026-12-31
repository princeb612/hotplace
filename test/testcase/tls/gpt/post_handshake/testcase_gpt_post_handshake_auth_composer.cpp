/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_post_handshake_auth_composer.cpp
 * @author GPT
 * @desc   TLS 1.3 post-handshake certificate authentication composer and ticket-resumption tests.
 */

#include "testcase_gpt_common.hpp"

class test_tls_extension_writer_failure : public tls_extension {
   public:
    explicit test_tls_extension_writer_failure(tls_handshake* handshake) : tls_extension(static_cast<tls_extension_type_t>(0xfffc), handshake) {}

   protected:
    return_t do_write_body(tls_direction_t, binary_t&) override { return errorcode_t::bad_format; }
};

static void test_tls13_post_handshake_request_extension_writer_failure_alert() {
    // Scenario: a PHA CertificateRequest extension writer fails before record protection.
    // Action: compose the request and inspect the protected alert sent in its place.
    // Expected: the peer receives fatal internal_error, and the server does not retain a partial PHA request.
    _test_case.begin("TLS 1.3 PHA CertificateRequest extension writer failure sends fatal alert");

    tls_session server;
    tls_session client;
    server.set_type(session_type_t::tls);
    client.set_type(session_type_t::tls);
    test_configure_tls13_inner_plaintext_session(server, true, true);
    test_configure_tls13_inner_plaintext_session(client, true, true);
    server.get_keyvalue().set(session_client_post_handshake_auth, 1);
    client.get_keyvalue().set(session_client_post_handshake_auth, 1);

    const binary_t request_context{0x70, 0x68, 0x61, 0x03};
    binary_t alert_wire;
    return_t ret = server.get_tls_composer()->request_post_handshake_auth(
        request_context,
        [](tls_handshake_certificate_request* request) -> return_t {
            auto algorithms = new tls_extension_signature_algorithms(request);
            algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
            request->get_extensions().add(algorithms);
            request->get_extensions().add(new test_tls_extension_writer_failure(request));
            return errorcode_t::success;
        },
        [&](tls_session*, binary_t& output) -> return_t {
            alert_wire = output;
            return errorcode_t::success;
        });

    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "return handshake_failure after successfully sending the fatal alert");
    _test_case.assert(false == alert_wire.empty(), __FUNCTION__, "send a protected alert instead of returning a bare serialization failure");
    _test_case.assert(false == server.is_terminal(), __FUNCTION__, "keep record protection reusable until the peer-facing fatal alert is flushed");
    _test_case.assert(server.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "do not register a PHA request whose extension failed to serialize");

    if (false == alert_wire.empty()) {
        tls_records alerts;
        ret = alerts.read(&client, from_server, alert_wire);
        _test_case.test(ret, __FUNCTION__, "receive the protected fatal alert at the TLS 1.3 peer");
        if (errorcode_t::success == ret) {
            _test_case.assert(1 == alerts.size(), __FUNCTION__, "send exactly one protected alert record");
            _test_case.assert(1 == test_count_fatal_alert(client, from_server, tls_alertdesc_t::internal_error), __FUNCTION__,
                              "report one fatal internal_error to the peer");
        }
    }
}

void test_tls13_post_handshake_certificate_authentication_composer() {
    test_tls13_post_handshake_request_extension_writer_failure_alert();
    // Scenario under test: TLS 1.3 client completes a non-empty PHA Certificate, CertificateVerify, and Finished response.
    // Action: compose and authenticate a complete non-empty client PHA response.
    // Inputs: a pending request with a request-scoped RSA-PSS scheme and a configured client identity.
    // Expected: Certificate echoes request_context, CertificateVerify uses the request policy,
    // and Finished authenticates with the client application traffic secret.
    _test_case.begin("TLS 1.3 post-handshake client Certificate/CertificateVerify/Finished composer");

    tls_session server;
    tls_session client;
    server.set_type(session_type_t::tls);
    client.set_type(session_type_t::tls);
    test_configure_tls13_inner_plaintext_session(server, true, true);
    test_configure_tls13_inner_plaintext_session(client, true, true);
    server.get_keyvalue().set(session_client_post_handshake_auth, 1);
    client.get_keyvalue().set(session_client_post_handshake_auth, 1);

    const binary_t request_context{0x70, 0x68, 0x61, 0x02};
    binary_t request_wire;
    return_t ret = server.get_tls_composer()->request_post_handshake_auth(
        request_context,
        [](tls_handshake_certificate_request* request) -> return_t {
            auto algorithms = new tls_extension_signature_algorithms(request);
            algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
            request->get_extensions().add(algorithms);
            return errorcode_t::success;
        },
        [&](tls_session*, binary_t& output) -> return_t {
            request_wire = output;
            return errorcode_t::success;
        });
    _test_case.test(ret, __FUNCTION__, "compose the protected PHA CertificateRequest");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records request_records;
    ret = request_records.read(&client, from_server, request_wire);
    _test_case.test(ret, __FUNCTION__, "receive the PHA CertificateRequest at the client");
    if (errorcode_t::success != ret) {
        return;
    }

    const bool identity_ready = test_install_tls13_client_identity(client);
    _test_case.assert(identity_ready, __FUNCTION__, "install a matching client certificate and private key");
    if (false == identity_ready) {
        return;
    }

    server.update_session_status(session_status_server_cert_verified);
    client.update_session_status(session_status_server_cert_verified);
    server.update_session_status(session_status_client_hello);
    server.update_session_status(session_status_encrypted_extensions);
    client.update_session_status(session_status_client_hello);
    client.update_session_status(session_status_encrypted_extensions);

    const binary_t client_application_traffic_secret(32, 0x5a);
    server.get_tls_protection().get_secrets().assign(tls_secret_t::c_ap_traffic, client_application_traffic_secret);
    client.get_tls_protection().get_secrets().assign(tls_secret_t::c_ap_traffic, client_application_traffic_secret);

    binary_t response_wire;
    ret = client.get_tls_composer()->authenticate_post_handshake_auth(request_context, [&](tls_session*, binary_t& output) -> return_t {
        response_wire = output;
        return errorcode_t::success;
    });
    _test_case.test(ret, __FUNCTION__, "compose the non-empty Certificate, CertificateVerify, and Finished response");
    if (errorcode_t::success != ret) {
        return;
    }

    _test_case.assert(false == response_wire.empty() && (tls_content_type_t::application_data == static_cast<tls_content_type_t>(response_wire[0])), __FUNCTION__,
                      "protect the complete authenticated PHA response as application_data");
    _test_case.assert(1 == client.get_recordno(from_client), __FUNCTION__, "consume one client application record number");
    _test_case.assert(false == client.is_pha_certificate_response_active(), __FUNCTION__, "retire the client's active PHA response");
    _test_case.assert(client.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "retire the matching client request context");
    _test_case.assert(0 != (client.get_session_status() & session_status_client_cert_verified), __FUNCTION__, "complete client CertificateVerify before Finished");

    tls_records response_records;
    ret = response_records.read(&server, from_client, response_wire);
    _test_case.test(ret, __FUNCTION__, "authenticate the complete PHA response at the server");
    if (errorcode_t::success == ret) {
        _test_case.assert(1 == response_records.size(), __FUNCTION__, "compose Certificate, CertificateVerify, and Finished in one protected record");
        _test_case.assert(1 == server.get_recordno(from_client), __FUNCTION__, "consume one server read application record number");
        _test_case.assert(false == server.is_pha_certificate_response_active(), __FUNCTION__, "retire the server's active PHA response");
        _test_case.assert(server.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "retire the matching server request context");
        _test_case.assert(0 != (server.get_session_status() & session_status_client_cert_verified), __FUNCTION__, "verify the client's CertificateVerify");
        _test_case.assert(0 == test_count_fatal_alerts(server, from_client), __FUNCTION__, "accept the authenticated PHA response without a fatal alert");
    }

    // RFC 8446 4.3.2 permits an empty PHA request_context; it must only be unique
    // within the connection. Exercise the authenticated response, not just parsing.
    if (errorcode_t::success == ret) {
        const binary_t empty_request_context;
        binary_t empty_request_wire;
        ret = server.get_tls_composer()->request_post_handshake_auth(
            empty_request_context,
            [](tls_handshake_certificate_request* request) -> return_t {
                auto algorithms = new tls_extension_signature_algorithms(request);
                algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                request->get_extensions().add(algorithms);
                return errorcode_t::success;
            },
            [&](tls_session*, binary_t& output) -> return_t {
                empty_request_wire = output;
                return errorcode_t::success;
            });
        _test_case.test(ret, __FUNCTION__, "compose a PHA CertificateRequest with a unique empty request_context");

        if (errorcode_t::success == ret) {
            tls_records empty_request_records;
            ret = empty_request_records.read(&client, from_server, empty_request_wire);
            _test_case.test(ret, __FUNCTION__, "receive the PHA request with an empty request_context");
            _test_case.assert(client.has_pending_certificate_request_context(empty_request_context), __FUNCTION__,
                              "retain the unique empty request_context at the client");
        }

        if (errorcode_t::success == ret) {
            binary_t empty_response_wire;
            ret = client.get_tls_composer()->authenticate_post_handshake_auth(empty_request_context, [&](tls_session*, binary_t& output) -> return_t {
                empty_response_wire = output;
                return errorcode_t::success;
            });
            _test_case.test(ret, __FUNCTION__, "compose authenticated PHA response using an empty request_context");

            if (errorcode_t::success == ret) {
                tls_records empty_response_records;
                ret = empty_response_records.read(&server, from_client, empty_response_wire);
                _test_case.test(ret, __FUNCTION__, "authenticate the empty-context PHA response at the server");
                if (errorcode_t::success == ret) {
                    _test_case.assert(1 == empty_response_records.size(), __FUNCTION__, "protect the empty-context response in one application record");
                    _test_case.assert(client.get_pending_certificate_request_contexts().empty(), __FUNCTION__,
                                      "retire the client's empty request_context after Finished");
                    _test_case.assert(server.get_pending_certificate_request_contexts().empty(), __FUNCTION__,
                                      "retire the server's empty request_context after Finished");
                    _test_case.assert(false == client.is_pha_certificate_response_active(), __FUNCTION__,
                                      "complete the client's empty-context authenticated PHA response");
                    _test_case.assert(false == server.is_pha_certificate_response_active(), __FUNCTION__,
                                      "complete the server's empty-context authenticated PHA response");
                    _test_case.assert(0 == test_count_fatal_alerts(server, from_client), __FUNCTION__,
                                      "accept the empty-context authenticated PHA response without a fatal alert");
                }
            }
        }
    }

    // The decline path must accept the same unique empty request_context.
    {
        tls_session decline_server;
        tls_session decline_client;
        decline_server.set_type(session_type_t::tls);
        decline_client.set_type(session_type_t::tls);
        test_configure_tls13_inner_plaintext_session(decline_server, true, true);
        test_configure_tls13_inner_plaintext_session(decline_client, true, true);
        for (auto session : {&decline_server, &decline_client}) {
            session->update_session_status(session_status_client_hello);
            session->update_session_status(session_status_encrypted_extensions);
        }
        decline_server.get_keyvalue().set(session_client_post_handshake_auth, 1);
        decline_client.get_keyvalue().set(session_client_post_handshake_auth, 1);
        decline_server.update_session_status(session_status_server_cert_verified);
        decline_client.update_session_status(session_status_server_cert_verified);

        const binary_t empty_decline_context;
        binary_t decline_request_wire;
        ret = decline_server.get_tls_composer()->request_post_handshake_auth(
            empty_decline_context,
            [](tls_handshake_certificate_request* request) -> return_t {
                auto algorithms = new tls_extension_signature_algorithms(request);
                algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                request->get_extensions().add(algorithms);
                return errorcode_t::success;
            },
            [&](tls_session*, binary_t& output) -> return_t {
                decline_request_wire = output;
                return errorcode_t::success;
            });
        _test_case.test(ret, __FUNCTION__, "compose a PHA decline request with an empty request_context");

        if (errorcode_t::success == ret) {
            tls_records decline_request_records;
            ret = decline_request_records.read(&decline_client, from_server, decline_request_wire);
            _test_case.test(ret, __FUNCTION__, "receive the empty-context PHA decline request");
        }

        if (errorcode_t::success == ret) {
            const binary_t client_application_traffic_secret(32, 0x6b);
            decline_server.get_tls_protection().get_secrets().assign(tls_secret_t::c_ap_traffic, client_application_traffic_secret);
            decline_client.get_tls_protection().get_secrets().assign(tls_secret_t::c_ap_traffic, client_application_traffic_secret);

            binary_t decline_response_wire;
            ret = decline_client.get_tls_composer()->decline_post_handshake_auth(empty_decline_context, [&](tls_session*, binary_t& output) -> return_t {
                decline_response_wire = output;
                return errorcode_t::success;
            });
            _test_case.test(ret, __FUNCTION__, "compose empty Certificate and Finished using an empty request_context");

            if (errorcode_t::success == ret) {
                tls_records decline_response_records;
                ret = decline_response_records.read(&decline_server, from_client, decline_response_wire);
                _test_case.test(ret, __FUNCTION__, "authenticate the empty-context PHA decline response");
                if (errorcode_t::success == ret) {
                    _test_case.assert(1 == decline_response_records.size(), __FUNCTION__, "protect the empty-context decline response in one application record");
                    _test_case.assert(decline_client.get_pending_certificate_request_contexts().empty(), __FUNCTION__,
                                      "retire the client's empty decline request_context after Finished");
                    _test_case.assert(decline_server.get_pending_certificate_request_contexts().empty(), __FUNCTION__,
                                      "retire the server's empty decline request_context after Finished");
                    _test_case.assert(false == decline_client.is_pha_certificate_response_active(), __FUNCTION__, "complete the client's empty-context decline response");
                    _test_case.assert(false == decline_server.is_pha_certificate_response_active(), __FUNCTION__, "complete the server's empty-context decline response");
                    _test_case.assert(0 == (decline_server.get_session_status() & session_status_client_cert_verified), __FUNCTION__,
                                      "do not mark client authentication verified after an empty-context decline");
                    _test_case.assert(0 == test_count_fatal_alerts(decline_server, from_client), __FUNCTION__,
                                      "accept the empty-context decline response without a fatal alert");
                }
            }
        }
    }

    // Missing client identity is rejected before response state or transcript mutation.
    tls_session no_identity;
    no_identity.set_type(session_type_t::tls);
    test_configure_tls13_inner_plaintext_session(no_identity, true, true);
    no_identity.update_session_status(session_status_server_cert_verified);
    no_identity.update_session_status(session_status_client_hello);
    no_identity.update_session_status(session_status_encrypted_extensions);
    no_identity.register_certificate_request_context(binary_t{0x70, 0x68, 0x61, 0x03}, true);
    no_identity.set_certificate_request_signature_algorithms(binary_t{0x70, 0x68, 0x61, 0x03}, std::vector<tls_sigscheme_t>{tls_sigscheme_t::rsa_pss_rsae_sha256});
    no_identity.get_keyvalue().set(session_client_post_handshake_auth, 1);
    binary_t rejected_wire;
    ret = no_identity.get_tls_composer()->authenticate_post_handshake_auth(binary_t{0x70, 0x68, 0x61, 0x03}, [&](tls_session*, binary_t& output) -> return_t {
        rejected_wire = output;
        return errorcode_t::success;
    });
    _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "refuse authenticated PHA when no client identity is configured");
    _test_case.assert(rejected_wire.empty(), __FUNCTION__, "emit no bytes when the client identity is missing");
    _test_case.assert(false == no_identity.is_terminal(), __FUNCTION__, "keep the session usable after a preflight refusal");
    _test_case.assert(no_identity.has_pending_certificate_request_context(binary_t{0x70, 0x68, 0x61, 0x03}), __FUNCTION__,
                      "preserve the pending request after a preflight refusal");
}

void test_tls13_pha_client_composer_accepts_ticket_resumption() {
    // Scenario under test: TLS 1.3 PHA client response composition after ticket resumption and RFC 9973 type-33 external PSK.
    // Action: compose authenticated and declined responses for both permitted PSK authentication profiles.
    // Expected: ticket resumption and negotiated type 33 authorize PHA; ordinary external PSK does not.
    _test_case.begin("TLS 1.3 PHA client response composer enforces PSK authentication profiles");

    const binary_t application_secret(32, 0x5a);
    auto configure_resumed_session = [&](tls_session& session) {
        session.set_type(session_type_t::tls);
        test_configure_tls13_inner_plaintext_session(session, true, true);
        auto& values = session.get_keyvalue();
        values.set(session_client_post_handshake_auth, 1);
        values.set(session_client_psk_identity_count, 1);
        values.set(session_server_psk_selected_identity, 0);
        values.set(session_server_psk_is_resumption, 1);
        session.get_tls_protection().get_secrets().assign(tls_secret_t::c_ap_traffic, application_secret);
    };
    auto configure_type33_session = [&](tls_session& session) {
        configure_resumed_session(session);
        auto& values = session.get_keyvalue();
        values.set(session_server_psk_is_resumption, 0);
        values.set(session_client_cert_with_extern_psk_negotiated, 1);
    };
    auto send_request = [&](tls_session& server, tls_session& client, const binary_t& request_context) -> return_t {
        binary_t request_wire;
        return_t request_ret = server.get_tls_composer()->request_post_handshake_auth(
            request_context,
            [](tls_handshake_certificate_request* request) -> return_t {
                auto algorithms = new tls_extension_signature_algorithms(request);
                algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                request->get_extensions().add(algorithms);
                return errorcode_t::success;
            },
            [&](tls_session*, binary_t& output) -> return_t {
                request_wire = output;
                return errorcode_t::success;
            });
        if (errorcode_t::success != request_ret) {
            return request_ret;
        }
        tls_records request_records;
        return request_records.read(&client, from_server, request_wire);
    };
    auto complete_handshake_phase = [](tls_session& session) {
        session.update_session_status(session_status_client_hello);
        session.update_session_status(session_status_encrypted_extensions);
    };

    // Authenticated response: no server Certificate was exchanged; the client
    // relies on the locally confirmed ticket identity and sends Certificate/CV/Finished.
    {
        timescope scenario(_test_case, "ticket.auth");
        tls_session server;
        tls_session client;
        configure_resumed_session(server);
        configure_resumed_session(client);
        const binary_t request_context{0x70, 0x73, 0x6b, 0x41};
        return_t ret = send_request(server, client, request_context);
        _test_case.test(ret, __FUNCTION__, "send and parse a PHA request on a ticket-resumed session");
        if (errorcode_t::success != ret) {
            return;
        }

        const bool identity_ready = test_install_tls13_client_identity(client);
        _test_case.assert(identity_ready, __FUNCTION__, "install the client certificate and private key for the authenticated response");
        if (false == identity_ready) {
            return;
        }
        complete_handshake_phase(server);
        complete_handshake_phase(client);
        _test_case.assert(0 == (client.get_session_status() & session_status_server_cert_verified), __FUNCTION__,
                          "represent PSK server authentication without a server-certificate verification status");

        binary_t response_wire;
        ret = client.get_tls_composer()->authenticate_post_handshake_auth(request_context, [&](tls_session*, binary_t& output) -> return_t {
            response_wire = output;
            return errorcode_t::success;
        });
        _test_case.test(ret, __FUNCTION__, "compose Certificate, CertificateVerify, and Finished using ticket-resumption authentication");
        if (errorcode_t::success != ret) {
            return;
        }
        tls_records response_records;
        ret = response_records.read(&server, from_client, response_wire);
        _test_case.test(ret, __FUNCTION__, "authenticate the resumed-session PHA response at the server");
        if (errorcode_t::success == ret) {
            _test_case.assert(server.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "retire the matching server request context after PHA Finished");
            _test_case.assert(0 != (server.get_session_status() & session_status_client_cert_verified), __FUNCTION__,
                              "verify the client's CertificateVerify without a server certificate");
            _test_case.assert(0 == test_count_fatal_alerts(server, from_client), __FUNCTION__,
                              "accept the authenticated resumed-session PHA response without a fatal alert");
        }
    }

    // Declined response: a client without an identity sends empty Certificate + Finished.
    {
        timescope scenario(_test_case, "ticket.decl");
        tls_session server;
        tls_session client;
        configure_resumed_session(server);
        configure_resumed_session(client);
        const binary_t request_context{0x70, 0x73, 0x6b, 0x42};
        return_t ret = send_request(server, client, request_context);
        _test_case.test(ret, __FUNCTION__, "send and parse a second PHA request on a ticket-resumed session");
        if (errorcode_t::success != ret) {
            return;
        }
        complete_handshake_phase(server);
        complete_handshake_phase(client);
        _test_case.assert(nullptr == tls_advisor::get_instance()->get_cert(&client, KID_TLS_CLIENT_CERTIFICATE_PUBLIC), __FUNCTION__,
                          "leave the client identity unconfigured for the decline response");

        binary_t response_wire;
        ret = client.get_tls_composer()->decline_post_handshake_auth(request_context, [&](tls_session*, binary_t& output) -> return_t {
            response_wire = output;
            return errorcode_t::success;
        });
        _test_case.test(ret, __FUNCTION__, "compose empty Certificate and Finished using ticket-resumption authentication");
        if (errorcode_t::success != ret) {
            return;
        }
        tls_records response_records;
        ret = response_records.read(&server, from_client, response_wire);
        _test_case.test(ret, __FUNCTION__, "authenticate the resumed-session PHA decline at the server");
        if (errorcode_t::success == ret) {
            _test_case.assert(server.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "retire the declined request context after PHA Finished");
            _test_case.assert(0 == (server.get_session_status() & session_status_client_cert_verified), __FUNCTION__,
                              "do not mark an empty Certificate response as client-certificate authenticated");
            _test_case.assert(0 == test_count_fatal_alerts(server, from_client), __FUNCTION__, "accept the resumed-session PHA decline without a fatal alert");
        }
    }

    // RFC 9973 type 33 permits both authenticated and declined client responses
    // after an external-PSK handshake whose server certificate was verified.
    {
        timescope scenario(_test_case, "type33.auth");
        tls_session server;
        tls_session client;
        configure_type33_session(server);
        configure_type33_session(client);
        const binary_t request_context{0x70, 0x73, 0x6b, 0x45};
        return_t ret = send_request(server, client, request_context);
        _test_case.test(ret, __FUNCTION__, "send and parse PHA CertificateRequest on a type-33 external-PSK session");
        if (errorcode_t::success != ret) {
            return;
        }

        const bool identity_ready = test_install_tls13_client_identity(client);
        _test_case.assert(identity_ready, __FUNCTION__, "install the client identity for type-33 authenticated PHA");
        if (false == identity_ready) {
            return;
        }
        complete_handshake_phase(server);
        complete_handshake_phase(client);

        binary_t response_wire;
        ret = client.get_tls_composer()->authenticate_post_handshake_auth(request_context, [&](tls_session*, binary_t& output) -> return_t {
            response_wire = output;
            return errorcode_t::success;
        });
        _test_case.test(ret, __FUNCTION__, "compose authenticated PHA response after negotiated type-33 external PSK");
        if (errorcode_t::success != ret) {
            return;
        }
        tls_records response_records;
        ret = response_records.read(&server, from_client, response_wire);
        _test_case.test(ret, __FUNCTION__, "verify type-33 external-PSK PHA Certificate and CertificateVerify");
        if (errorcode_t::success == ret) {
            _test_case.assert(server.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "retire the type-33 authenticated PHA request context");
            _test_case.assert(0 != (server.get_session_status() & session_status_client_cert_verified), __FUNCTION__, "verify the type-33 client's CertificateVerify");
            _test_case.assert(0 == test_count_fatal_alerts(server, from_client), __FUNCTION__, "accept authenticated type-33 PHA without a fatal alert");
        }
    }
    {
        timescope scenario(_test_case, "type33.decl");
        tls_session server;
        tls_session client;
        configure_type33_session(server);
        configure_type33_session(client);
        const binary_t request_context{0x70, 0x73, 0x6b, 0x46};
        return_t ret = send_request(server, client, request_context);
        _test_case.test(ret, __FUNCTION__, "send and parse a second PHA request on a type-33 external-PSK session");
        if (errorcode_t::success != ret) {
            return;
        }
        complete_handshake_phase(server);
        complete_handshake_phase(client);

        binary_t response_wire;
        ret = client.get_tls_composer()->decline_post_handshake_auth(request_context, [&](tls_session*, binary_t& output) -> return_t {
            response_wire = output;
            return errorcode_t::success;
        });
        _test_case.test(ret, __FUNCTION__, "compose empty-Certificate PHA decline after negotiated type-33 external PSK");
        if (errorcode_t::success != ret) {
            return;
        }
        tls_records response_records;
        ret = response_records.read(&server, from_client, response_wire);
        _test_case.test(ret, __FUNCTION__, "verify the type-33 external-PSK PHA decline");
        if (errorcode_t::success == ret) {
            _test_case.assert(server.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "retire the declined type-33 PHA request context");
            _test_case.assert(0 == (server.get_session_status() & session_status_client_cert_verified), __FUNCTION__,
                              "do not authenticate a client that declines type-33 PHA");
            _test_case.assert(0 == test_count_fatal_alerts(server, from_client), __FUNCTION__, "accept the type-33 PHA decline without a fatal alert");
        }
    }

    // An ordinary selected external PSK without negotiated type 33 must not authorize
    // either response form. Preflight refusal preserves the pending request.
    {
        timescope scenario(_test_case, "psk.authrej");
        tls_session external_psk;
        configure_resumed_session(external_psk);
        external_psk.get_keyvalue().set(session_server_psk_is_resumption, 0);
        const binary_t request_context{0x70, 0x73, 0x6b, 0x43};
        external_psk.register_certificate_request_context(request_context, true);
        external_psk.set_certificate_request_signature_algorithms(request_context, std::vector<tls_sigscheme_t>{tls_sigscheme_t::rsa_pss_rsae_sha256});
        const bool identity_ready = test_install_tls13_client_identity(external_psk);
        _test_case.assert(identity_ready, __FUNCTION__, "install an identity so the external-PSK rejection tests the authentication gate");
        if (identity_ready) {
            binary_t rejected_wire;
            return_t ret = external_psk.get_tls_composer()->authenticate_post_handshake_auth(request_context, [&](tls_session*, binary_t& output) -> return_t {
                rejected_wire = output;
                return errorcode_t::success;
            });
            _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "reject authenticated PHA after an external PSK selection");
            _test_case.assert(rejected_wire.empty(), __FUNCTION__, "emit no bytes for external-PSK authenticated PHA");
            _test_case.assert(external_psk.has_pending_certificate_request_context(request_context), __FUNCTION__,
                              "preserve the pending request after external-PSK preflight refusal");
            _test_case.assert(false == external_psk.is_terminal(), __FUNCTION__, "keep the session nonterminal after external-PSK preflight refusal");
        }
    }
    {
        timescope scenario(_test_case, "psk.declrej");
        tls_session external_psk;
        configure_resumed_session(external_psk);
        external_psk.get_keyvalue().set(session_server_psk_is_resumption, 0);
        const binary_t request_context{0x70, 0x73, 0x6b, 0x44};
        external_psk.register_certificate_request_context(request_context, true);
        binary_t rejected_wire;
        return_t ret = external_psk.get_tls_composer()->decline_post_handshake_auth(request_context, [&](tls_session*, binary_t& output) -> return_t {
            rejected_wire = output;
            return errorcode_t::success;
        });
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "reject empty-Certificate PHA after an external PSK selection");
        _test_case.assert(rejected_wire.empty(), __FUNCTION__, "emit no bytes for external-PSK PHA decline");
        _test_case.assert(external_psk.has_pending_certificate_request_context(request_context), __FUNCTION__,
                          "preserve the decline request after external-PSK preflight refusal");
        _test_case.assert(false == external_psk.is_terminal(), __FUNCTION__, "keep the decline session nonterminal after preflight refusal");
    }
}

void test_tls13_post_handshake_certificate_request_composer() {
    // Scenario under test: TLS 1.3 server sends a protected PHA CertificateRequest and client declines with an empty Certificate.
    // Action: compose a protected server PHA CertificateRequest and a client empty-Certificate/Finished decline.
    // Inputs/preconditions: completed one-RTT certificate-authenticated TLS 1.3 peers; the client offered
    // post_handshake_auth, and the request uses a caller-supplied request_context.
    // Execution: deliver and parse the request, compose the client decline, then authenticate it at the server.
    // Expected: request-scoped signature policy is retained and the matched request retires on both peers.
    // Exclusions: non-empty client certificate response, socket orchestration, resumed-PSK PHA, and external-PSK policy.
    _test_case.begin("TLS 1.3 post-handshake CertificateRequest composer");

    tls_session writer;
    tls_session reader;
    writer.set_type(session_type_t::tls);
    reader.set_type(session_type_t::tls);
    test_configure_tls13_inner_plaintext_session(writer, true, true);
    test_configure_tls13_inner_plaintext_session(reader, true, true);
    writer.get_keyvalue().set(session_client_post_handshake_auth, 1);
    reader.get_keyvalue().set(session_client_post_handshake_auth, 1);

    const binary_t request_context{0x70, 0x68, 0x61, 0x01};
    binary_t wire;
    auto composer = writer.get_tls_composer();
    return_t ret = composer->request_post_handshake_auth(
        request_context,
        [](tls_handshake_certificate_request* request) -> return_t {
            auto algorithms = new tls_extension_signature_algorithms(request);
            algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
            request->get_extensions().add(algorithms);
            return errorcode_t::success;
        },
        [&](tls_session*, binary_t& output) -> return_t {
            wire = output;
            return errorcode_t::success;
        });
    _test_case.test(ret, __FUNCTION__, "compose and deliver a protected PHA CertificateRequest");
    if (errorcode_t::success != ret) {
        return;
    }

    _test_case.assert(false == wire.empty() && (tls_content_type_t::application_data == static_cast<tls_content_type_t>(wire[0])), __FUNCTION__,
                      "encapsulate the post-handshake request in a protected TLS 1.3 application_data record");
    _test_case.assert(1 == writer.get_recordno(from_server), __FUNCTION__, "consume one server application record number");
    _test_case.assert(1 == writer.get_pending_certificate_request_contexts().size(), __FUNCTION__, "register one pending request context at the server");
    _test_case.assert(writer.has_pending_certificate_request_context(request_context), __FUNCTION__, "retain the exact request context at the server");

    tls_records incoming;
    ret = incoming.read(&reader, from_server, wire);
    _test_case.test(ret, __FUNCTION__, "authenticate and parse the composed CertificateRequest at the client");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == incoming.size(), __FUNCTION__, "emit exactly one protected TLS record");
    _test_case.assert(1 == reader.get_recordno(from_server), __FUNCTION__, "consume one client read record number");
    _test_case.assert(1 == reader.get_pending_certificate_request_contexts().size(), __FUNCTION__, "register one pending request context at the client");
    _test_case.assert(reader.has_pending_certificate_request_context(request_context), __FUNCTION__, "preserve the exact echoed request context");
    std::vector<tls_sigscheme_t> actual_algorithms;
    const bool has_request_policy = reader.get_certificate_request_signature_algorithms(request_context, actual_algorithms);
    _test_case.assert(has_request_policy && (actual_algorithms == std::vector<tls_sigscheme_t>{tls_sigscheme_t::rsa_pss_rsae_sha256}), __FUNCTION__,
                      "retain the request-scoped signature policy after parsing");

    // The empty-Certificate decline is a complete PHA response: Certificate
    // followed by Finished under the client application traffic secret.
    writer.update_session_status(session_status_server_cert_verified);
    reader.update_session_status(session_status_server_cert_verified);
    writer.update_session_status(session_status_client_hello);
    writer.update_session_status(session_status_encrypted_extensions);
    reader.update_session_status(session_status_client_hello);
    reader.update_session_status(session_status_encrypted_extensions);
    const binary_t client_application_traffic_secret(32, 0x5a);
    writer.get_tls_protection().get_secrets().assign(tls_secret_t::c_ap_traffic, client_application_traffic_secret);
    reader.get_tls_protection().get_secrets().assign(tls_secret_t::c_ap_traffic, client_application_traffic_secret);

    binary_t response_wire;
    ret = reader.get_tls_composer()->decline_post_handshake_auth(request_context, [&](tls_session*, binary_t& output) -> return_t {
        response_wire = output;
        return errorcode_t::success;
    });
    _test_case.test(ret, __FUNCTION__, "compose the client empty-Certificate and Finished PHA decline");
    if (errorcode_t::success == ret) {
        _test_case.assert(false == response_wire.empty() && (tls_content_type_t::application_data == static_cast<tls_content_type_t>(response_wire[0])), __FUNCTION__,
                          "protect the complete PHA decline in an application_data record");
        _test_case.assert(1 == reader.get_recordno(from_client), __FUNCTION__, "consume one client application record number");
        _test_case.assert(false == reader.is_pha_certificate_response_active(), __FUNCTION__, "retire the client PHA response after Finished");
        _test_case.assert(reader.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "retire the matched client request context");

        tls_records response_records;
        ret = response_records.read(&writer, from_client, response_wire);
        _test_case.test(ret, __FUNCTION__, "authenticate the empty-Certificate and Finished response at the server");
        if (errorcode_t::success == ret) {
            _test_case.assert(1 == response_records.size(), __FUNCTION__, "send Certificate and Finished in one protected record");
            _test_case.assert(1 == writer.get_recordno(from_client), __FUNCTION__, "consume one server read record number");
            _test_case.assert(false == writer.is_pha_certificate_response_active(), __FUNCTION__, "retire the server PHA response after Finished");
            _test_case.assert(writer.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "retire the matched server request context");
            _test_case.assert(0 == test_count_fatal_alerts(writer, from_client), __FUNCTION__, "accept a valid empty-Certificate PHA decline without a fatal alert");
        }
    }

    binary_t duplicate_response_wire;
    return_t duplicate_ret = reader.get_tls_composer()->decline_post_handshake_auth(request_context, [&](tls_session*, binary_t& output) -> return_t {
        duplicate_response_wire = output;
        return errorcode_t::success;
    });
    _test_case.assert(errorcode_t::bad_request == duplicate_ret, __FUNCTION__, "reject a second response after the request context has been retired");
    _test_case.assert(duplicate_response_wire.empty(), __FUNCTION__, "emit no bytes for a retired request context");
    _test_case.assert(false == reader.is_terminal(), __FUNCTION__, "keep the session nonterminal when refusing an unstarted duplicate response");

    {
        tls_session no_offer;
        no_offer.set_type(session_type_t::tls);
        test_configure_tls13_inner_plaintext_session(no_offer, true, true);
        binary_t rejected_wire;
        ret = no_offer.get_tls_composer()->request_post_handshake_auth(
            request_context,
            [](tls_handshake_certificate_request* request) -> return_t {
                auto algorithms = new tls_extension_signature_algorithms(request);
                algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                request->get_extensions().add(algorithms);
                return errorcode_t::success;
            },
            [&](tls_session*, binary_t& output) -> return_t {
                rejected_wire = output;
                return errorcode_t::success;
            });
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "refuse PHA composition when the client did not offer post_handshake_auth");
        _test_case.assert(rejected_wire.empty(), __FUNCTION__, "emit no bytes when the client did not offer PHA");
    }

    {
        tls_session incomplete;
        incomplete.set_type(session_type_t::tls);
        test_configure_tls13_inner_plaintext_session(incomplete, true, false);
        incomplete.get_keyvalue().set(session_client_post_handshake_auth, 1);
        binary_t rejected_wire;
        ret = incomplete.get_tls_composer()->request_post_handshake_auth(
            request_context,
            [](tls_handshake_certificate_request* request) -> return_t {
                auto algorithms = new tls_extension_signature_algorithms(request);
                algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                request->get_extensions().add(algorithms);
                return errorcode_t::success;
            },
            [&](tls_session*, binary_t& output) -> return_t {
                rejected_wire = output;
                return errorcode_t::success;
            });
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "refuse PHA composition before both Finished messages");
        _test_case.assert(rejected_wire.empty(), __FUNCTION__, "emit no bytes before the initial handshake is complete");
    }
}
