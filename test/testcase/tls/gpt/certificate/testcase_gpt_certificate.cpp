/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_certificate.cpp
 * @author GPT
 * @desc   TLS CertificateVerify, server Certificate, and main-handshake CertificateRequest testcase dispatcher.
 */

#include "testcase_gpt_common.hpp"

void test_tls13_certificate_verify_signature_policy();
void testcase_gpt_server_certificate();
void test_tls13_certificate_verify_signature_failure();
void test_tls13_certificate_verify_rejects_before_server_hello();
void test_tls12_certificate_verify_requires_client_key_exchange();
void test_tls12_certificate_verify_signature_policy();
void test_tls12_client_certificate_fixed_dh_policy();
void test_tls13_certificate_request_signature_algorithms();
void test_tls13_certificate_request_rejects_selected_psk_on_read();
void test_tls13_certificate_request_rejects_selected_psk_on_write();
void test_tls13_certificate_request_allows_declined_psk();
void test_tls13_certificate_request_allows_type33_external_psk();
void test_tls13_certificate_request_rejects_client_finished_without_server_finished();
void test_tls13_certificate_request_rejects_server_finished_only_state();
void test_tls13_certificate_request_direction_and_tls12_compatibility();
void test_tls13_certificate_request_rejects_after_server_certificate();
void test_tls13_certificate_request_rejects_before_server_hello();
void test_tls12_certificate_request_rejects_before_server_hello();

void testcase_gpt_certificate() {
    // CertificateVerify progresses from scheme eligibility and handshake state to cryptographic validation.
    test_tls13_certificate_verify_signature_policy();
    test_tls13_certificate_verify_rejects_before_server_hello();
    test_tls12_certificate_verify_requires_client_key_exchange();
    test_tls12_certificate_verify_signature_policy();
    // RFC 10015 Table 5 fixed-DH / fixed-ECDH client certificate policy.
    test_tls12_client_certificate_fixed_dh_policy();
    test_tls13_certificate_verify_signature_failure();

    // Server Certificate identity and chain policy are independent of CertificateVerify message validation.
    testcase_gpt_server_certificate();
    test_tls13_certificate_request_signature_algorithms();
    // Main-handshake PSK selection/decline and CertificateRequest compatibility.
    test_tls13_certificate_request_rejects_selected_psk_on_read();
    test_tls13_certificate_request_rejects_selected_psk_on_write();
    test_tls13_certificate_request_allows_declined_psk();
    test_tls13_certificate_request_allows_type33_external_psk();

    test_tls13_certificate_request_rejects_client_finished_without_server_finished();
    test_tls13_certificate_request_rejects_server_finished_only_state();
    test_tls13_certificate_request_direction_and_tls12_compatibility();
    test_tls13_certificate_request_rejects_after_server_certificate();
    test_tls13_certificate_request_rejects_before_server_hello();
    test_tls12_certificate_request_rejects_before_server_hello();
}
