/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_certificate.cpp
 * @author GPT
 * @desc   Certificate-related testcase group dispatcher.
 */

#include "testcase_gpt_common.hpp"

void test_tls13_pha_certificate_context_and_empty_decline();
void test_tls13_session_reset_retires_pha_context_state();
void test_tls13_pending_certificate_request_context_lifecycle();
void test_tls13_certificate_verify_signature_policy();
void test_tls13_certificate_verify_signature_failure();
void test_tls13_certificate_request_signature_algorithms();
void test_tls12_client_hello_signature_algorithms_vector();
void test_tls13_pha_certificate_request_signature_policy_correlation();
void test_tls13_empty_certificate_list_direction_policy();
void test_tls13_post_handshake_certificate_request_composer();
void test_tls13_post_handshake_certificate_authentication_composer();
void test_tls13_pha_client_composer_accepts_ticket_resumption();
void test_tls13_post_handshake_certificate_request_gate();
void test_tls13_certificate_request_rejects_selected_psk_on_read();
void test_tls13_certificate_request_rejects_selected_psk_on_write();
void test_tls13_certificate_request_allows_declined_psk();
void test_tls13_certificate_request_allows_psk_post_handshake_when_offered();
void test_tls13_certificate_request_rejects_psk_post_handshake_without_offer();
void test_tls13_certificate_request_rejects_client_finished_without_server_finished();
void test_tls13_certificate_request_rejects_server_finished_only_state();
void test_tls13_certificate_request_post_handshake_offer_gate();
void test_tls13_certificate_request_direction_and_tls12_compatibility();
void test_tls13_certificate_request_rejects_after_server_certificate();

void testcase_gpt_certificate() {
    test_tls13_pha_certificate_context_and_empty_decline();
    test_tls13_session_reset_retires_pha_context_state();
    test_tls13_pending_certificate_request_context_lifecycle();
    test_tls13_certificate_verify_signature_policy();
    test_tls13_certificate_verify_signature_failure();
    test_tls13_certificate_request_signature_algorithms();
    test_tls12_client_hello_signature_algorithms_vector();
    test_tls13_pha_certificate_request_signature_policy_correlation();
    test_tls13_empty_certificate_list_direction_policy();
    test_tls13_post_handshake_certificate_request_composer();
    test_tls13_post_handshake_certificate_authentication_composer();
    test_tls13_pha_client_composer_accepts_ticket_resumption();
    test_tls13_post_handshake_certificate_request_gate();
    test_tls13_certificate_request_rejects_selected_psk_on_read();
    test_tls13_certificate_request_rejects_selected_psk_on_write();
    test_tls13_certificate_request_allows_declined_psk();
    test_tls13_certificate_request_allows_psk_post_handshake_when_offered();
    test_tls13_certificate_request_rejects_psk_post_handshake_without_offer();
    test_tls13_certificate_request_rejects_client_finished_without_server_finished();
    test_tls13_certificate_request_rejects_server_finished_only_state();
    test_tls13_certificate_request_post_handshake_offer_gate();
    test_tls13_certificate_request_direction_and_tls12_compatibility();
    test_tls13_certificate_request_rejects_after_server_certificate();
}
