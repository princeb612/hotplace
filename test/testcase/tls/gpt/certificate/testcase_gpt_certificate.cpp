/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_certificate.cpp
 * @author GPT
 * @desc   TLS CertificateVerify and main-handshake CertificateRequest testcase dispatcher.
 */

#include "testcase_gpt_common.hpp"

void test_tls13_certificate_verify_signature_policy();
void test_tls_server_certificate_requires_2048_bit_rsa_modulus();
void test_tls13_server_identity_selects_registered_credential_variants();
void test_tls13_server_certificate_chain_selection_and_policy();
void test_tls13_certificate_verify_signature_failure();
void test_tls13_certificate_verify_rejects_before_server_hello();
void test_tls12_certificate_verify_requires_client_key_exchange();
void test_tls12_certificate_verify_signature_policy();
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
    // Server Certificate identity policy, CertificateVerify, and main-handshake CertificateRequest checks.
    test_tls13_certificate_verify_signature_policy();
    test_tls_server_certificate_requires_2048_bit_rsa_modulus();
    test_tls13_server_identity_selects_registered_credential_variants();
    test_tls13_server_certificate_chain_selection_and_policy();
    test_tls13_certificate_verify_signature_failure();
    test_tls13_certificate_verify_rejects_before_server_hello();
    test_tls12_certificate_verify_requires_client_key_exchange();
    test_tls12_certificate_verify_signature_policy();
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
