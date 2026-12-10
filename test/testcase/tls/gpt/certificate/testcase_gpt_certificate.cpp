/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_certificate.cpp
 * @author GPT
 * @desc   TLS CertificateVerify and main-handshake CertificateRequest testcase dispatcher.
 */

#include "testcase_gpt_common.hpp"

void test_tls13_certificate_verify_signature_policy();
void test_tls13_certificate_verify_signature_failure();
void test_tls13_certificate_request_signature_algorithms();
void testcase_gpt_signature_algorithms_tls12();
void test_tls13_certificate_request_rejects_selected_psk_on_read();
void test_tls13_certificate_request_rejects_selected_psk_on_write();
void test_tls13_certificate_request_allows_declined_psk();
void test_tls13_certificate_request_allows_type33_external_psk();
void test_tls13_certificate_request_rejects_client_finished_without_server_finished();
void test_tls13_certificate_request_rejects_server_finished_only_state();
void test_tls13_certificate_request_direction_and_tls12_compatibility();
void test_tls13_certificate_request_rejects_after_server_certificate();

void testcase_gpt_certificate() {
    // CertificateVerify and main-handshake CertificateRequest signature-policy checks.
    test_tls13_certificate_verify_signature_policy();
    test_tls13_certificate_verify_signature_failure();
    test_tls13_certificate_request_signature_algorithms();
    // Keep TLS 1.2 signature-algorithm compatibility in its own focused testcase group.
    testcase_gpt_signature_algorithms_tls12();
    // Main-handshake PSK selection/decline and CertificateRequest compatibility.
    test_tls13_certificate_request_rejects_selected_psk_on_read();
    test_tls13_certificate_request_rejects_selected_psk_on_write();
    test_tls13_certificate_request_allows_declined_psk();
    test_tls13_certificate_request_allows_type33_external_psk();
    test_tls13_certificate_request_rejects_client_finished_without_server_finished();
    test_tls13_certificate_request_rejects_server_finished_only_state();
    test_tls13_certificate_request_direction_and_tls12_compatibility();
    test_tls13_certificate_request_rejects_after_server_certificate();
}
