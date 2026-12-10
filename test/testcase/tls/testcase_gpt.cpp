/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt.cpp
 * @author GPT
 * @desc   Test group dispatcher.
 */

void testcase_gpt_negotiation();
void testcase_gpt_certificate();
void testcase_gpt_extended_master_secret();
void testcase_gpt_key_exchange();
void testcase_gpt_ccs();
void testcase_gpt_record_sequence();
void testcase_gpt_handshake_protection();
void testcase_gpt_record();
void testcase_gpt_finished();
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
void testcase_gpt_loopback_tcp();
void testcase_gpt_openssl_external_psk();
void testcase_gpt_openssl_type33();
void testcase_gpt_loopback_tcp_tls12();

void testcase_gpt() {
    // Basic handshake negotiation and certificate policy.
    testcase_gpt_negotiation();
    testcase_gpt_certificate();

    // TLS 1.2 EMS wire validation and ClientKeyExchange key-schedule failure.
    testcase_gpt_extended_master_secret();
    testcase_gpt_key_exchange();

    // Record-state transitions and protected-record behavior.
    testcase_gpt_ccs();
    testcase_gpt_record_sequence();
    testcase_gpt_handshake_protection();
    testcase_gpt_record();
    testcase_gpt_finished();
    // TLS 1.3 post-handshake authentication request/response and composer lifecycle.
    testcase_gpt_post_handshake_auth();

    // TLS 1.3 post-handshake traffic-key transition.
    testcase_gpt_key_update();

    // Ticket and PSK foundations, followed by HRR and offer integration.
    testcase_gpt_session_ticket();
    testcase_gpt_session_ticket_tls13();
    testcase_gpt_psk_ticket_age();
    testcase_gpt_psk();
    testcase_gpt_psk_binder();
    testcase_gpt_helloretryrequest();
    testcase_gpt_psk_hrr_suite();
    testcase_gpt_psk_hrr_binder();
    testcase_gpt_psk_offer();

    // Early-data state/buffering and TLS 1.2 renegotiation.
    testcase_gpt_early_data();
    testcase_gpt_early_data_buffer();
    testcase_gpt_renegotiation();

    // Local queue lifecycle, then live transport integration.
    testcase_gpt_secure_prosumer();
    testcase_gpt_loopback_tcp();
    // Independent OpenSSL TLS 1.3 external-PSK interoperability (ordinary PSK and certificate fallback).
    testcase_gpt_openssl_external_psk();
    // Retained RFC 9973 type-33 diagnostic; stock OpenSSL 4.0.3 is recorded as an unsupported peer.
    testcase_gpt_openssl_type33();
    testcase_gpt_loopback_tcp_tls12();
}
