/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt.cpp
 * @author GPT
 * @desc   Test group dispatcher.
 */

#include "sample.hpp"

void testcase_gpt_negotiation();
void testcase_gpt_certificate();
void testcase_gpt_extended_master_secret();
void testcase_gpt_key_exchange();
void testcase_gpt_client_hello_failure();
void testcase_gpt_ccs();
void testcase_gpt_record_sequence();
void testcase_gpt_handshake_protection();
void testcase_gpt_record();
void testcase_gpt_finished();
void testcase_gpt_session();
void testcase_gpt_post_handshake_auth();
void testcase_gpt_key_update();
void testcase_gpt_session_ticket();
void testcase_gpt_session_ticket_tls13();
void testcase_gpt_psk_ticket_age();
void testcase_gpt_psk();
void testcase_gpt_psk_binder();
void testcase_gpt_helloretryrequest();
void testcase_gpt_psk_hrr_suite();
void testcase_gpt_psk_hrr_binder();
void testcase_gpt_psk_offer();
void testcase_gpt_early_data();
void testcase_gpt_early_data_buffer();
void testcase_gpt_renegotiation();
void testcase_gpt_secure_prosumer();
void testcase_gpt_network_session_adapter();
void testcase_gpt_server_socket_adapter_lifecycle();
void testcase_gpt_tls_backend_cross_interop();
void testcase_gpt_http_server_client_cross_interop();
void testcase_gpt_http_server_builder_applet_interop();
void testcase_gpt_loopback_tcp();
void testcase_gpt_openssl_external_psk();
void testcase_gpt_openssl_type33();
void testcase_gpt_loopback_tcp_tls12();
void testcase_gpt_signature_algorithms_tls12();

void testcase_gpt(test_case& tc) {
    auto measure = [&tc](const char* testcase, const char* scope_name, void (*action)()) {
        tc.begin(testcase);
        timescope elapsed(tc, scope_name);
        action();
    };

    tc.begin("gpt.all");
    timescope total(tc, "total");
    // Basic handshake negotiation and certificate policy.
    measure("gpt.negotiation", "dispatch", testcase_gpt_negotiation);
    measure("gpt.certificate", "dispatch", testcase_gpt_certificate);
    // Keep TLS 1.2 signature policy as its own measured group, not a nested certificate-dispatch call.
    measure("gpt.signature_algorithms_tls12", "dispatch", testcase_gpt_signature_algorithms_tls12);

    // TLS 1.2 EMS wire validation and ClientKeyExchange key-schedule failure.
    measure("gpt.ems", "dispatch", testcase_gpt_extended_master_secret);
    measure("gpt.key_exchange", "dispatch", testcase_gpt_key_exchange);
    // Inject a ClientHello extension serialization failure and verify that no wire bytes are emitted.
    measure("gpt.client_hello_failure", "dispatch", testcase_gpt_client_hello_failure);

    // Record-state transitions and protected-record behavior.
    measure("gpt.ccs", "dispatch", testcase_gpt_ccs);
    measure("gpt.record_sequence", "dispatch", testcase_gpt_record_sequence);
    measure("gpt.handshake_protection", "dispatch", testcase_gpt_handshake_protection);
    measure("gpt.record", "dispatch", testcase_gpt_record);
    measure("gpt.finished", "dispatch", testcase_gpt_finished);
    // Retain session secrets according to protocol version and server-construction policy.
    measure("gpt.session", "dispatch", testcase_gpt_session);
    // TLS 1.3 post-handshake authentication request/response and composer lifecycle.
    measure("gpt.post_handshake_auth", "dispatch", testcase_gpt_post_handshake_auth);

    // TLS 1.3 post-handshake traffic-key transition.
    measure("gpt.key_update", "dispatch", testcase_gpt_key_update);

    // Ticket and PSK foundations, followed by HRR and offer integration.
    measure("gpt.session_ticket", "dispatch", testcase_gpt_session_ticket);
    measure("gpt.session_ticket_tls13", "dispatch", testcase_gpt_session_ticket_tls13);
    measure("gpt.psk_ticket_age", "dispatch", testcase_gpt_psk_ticket_age);
    measure("gpt.psk", "dispatch", testcase_gpt_psk);
    measure("gpt.psk_binder", "dispatch", testcase_gpt_psk_binder);
    measure("gpt.helloretryrequest", "dispatch", testcase_gpt_helloretryrequest);
    measure("gpt.psk_hrr_suite", "dispatch", testcase_gpt_psk_hrr_suite);
    measure("gpt.psk_hrr_binder", "dispatch", testcase_gpt_psk_hrr_binder);
    measure("gpt.psk_offer", "dispatch", testcase_gpt_psk_offer);

    // Early-data state/buffering and TLS 1.2 renegotiation.
    measure("gpt.early_data", "dispatch", testcase_gpt_early_data);
    measure("gpt.early_data_buffer", "dispatch", testcase_gpt_early_data_buffer);
    measure("gpt.renegotiation", "dispatch", testcase_gpt_renegotiation);

    // Local queue lifecycle, then live transport integration.
    measure("gpt.secure_prosumer", "dispatch", testcase_gpt_secure_prosumer);
    // TLS Adapter boundary: Session queue ownership, Adapter reentrancy, input errors, and close-after-flush.
    measure("gpt.network_session_adapter", "dispatch", testcase_gpt_network_session_adapter);
    // Server TLS Adapter resource ownership without HTTP listeners or runtime clients.
    measure("gpt.server_socket_adapter_lifecycle", "dispatch", testcase_gpt_server_socket_adapter_lifecycle);
    // Cross OpenSSL/Trial TLS 1.3 client-server interoperability in both directions.
    measure("gpt.tls_backend_cross_interop", "dispatch", testcase_gpt_tls_backend_cross_interop);
    // Cross OpenSSL/Trial HTTP/1.1 server-client requests in both directions.
    measure("gpt.http_server_client_cross_interop", "dispatch", testcase_gpt_http_server_client_cross_interop);
    // Reproduce the httpserver1 http_server_builder, listener, callback, and adapter configuration in unittest.
    measure("gpt.http_server_builder_applet_interop", "dispatch", testcase_gpt_http_server_builder_applet_interop);
    measure("gpt.loopback_tcp", "dispatch", testcase_gpt_loopback_tcp);
    // Independent OpenSSL TLS 1.3 external-PSK interoperability (ordinary PSK and certificate fallback).
    measure("gpt.openssl_external_psk", "dispatch", testcase_gpt_openssl_external_psk);
    // Retained RFC 9973 type-33 diagnostic; stock OpenSSL 4.0.3 is recorded as an unsupported peer.
    measure("gpt.openssl_type33", "dispatch", testcase_gpt_openssl_type33);
    measure("gpt.loopback_tcp_tls12", "dispatch", testcase_gpt_loopback_tcp_tls12);
}
