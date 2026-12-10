/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_finished.cpp
 * @author GPT
 * @desc   Ordered dispatcher for TLS Finished testcase scenarios.
 */

#include "testcase_gpt_common.hpp"

void test_finished_calculation_propagates_invalid_algorithm();
void test_tls_lightweight_session_default_retains_full_secret_store();
void test_tls13_lightweight_session_compacts_transient_secrets();
void test_tls12_lightweight_session_preserves_active_record_material();
void test_trial_server_socket_builder_enables_lightweight_sessions();
void test_tls13_finished_postprocess_unsupported_local_cipher_suite_is_terminal();
void test_tls13_finished_requires_cipher_suite();
void test_finished_record_sequence_transition();
void test_tls13_finished_record_boundary();
void test_tls13_finished_application_epoch_integration();
void test_tls13_pha_finished_uses_client_application_traffic_secret();
void test_tls13_pha_finished_failure_keeps_request_pending();
void test_tls13_pha_finished_requires_certificate_verify_after_nonempty_certificate();
void test_tls13_pha_response_rejects_interleaved_handshake_messages();
void test_tls13_psk_finished_without_certificate_authentication();
void test_tls13_finished_rejects_invalid_verify_data_with_decrypt_error();
void test_tls13_alert_flush_uses_opposite_protected_direction();
void test_tls12_finished_record_sequence_integration();
void test_tls12_finished_rejects_invalid_verify_data_without_ticket_activation();
void test_tls12_abbreviated_finished_rejects_invalid_client_verify_data_without_ticket_activation();

void testcase_gpt_finished() {
    // Calculation and prerequisite checks, followed by record-sequence transitions.
    test_finished_calculation_propagates_invalid_algorithm();
    test_tls_lightweight_session_default_retains_full_secret_store();
    test_tls13_lightweight_session_compacts_transient_secrets();
    test_tls12_lightweight_session_preserves_active_record_material();
    test_trial_server_socket_builder_enables_lightweight_sessions();
    test_tls13_finished_postprocess_unsupported_local_cipher_suite_is_terminal();
    test_tls13_finished_requires_cipher_suite();
    test_finished_record_sequence_transition();
    test_tls13_finished_record_boundary();
    test_tls13_finished_application_epoch_integration();
    // TLS 1.3 PHA and PSK Finished completion paths.
    test_tls13_pha_finished_uses_client_application_traffic_secret();
    test_tls13_pha_finished_failure_keeps_request_pending();
    test_tls13_pha_finished_requires_certificate_verify_after_nonempty_certificate();
    test_tls13_pha_response_rejects_interleaved_handshake_messages();
    test_tls13_psk_finished_without_certificate_authentication();
    // Invalid Finished verification, protected alerts, and TLS 1.2 resumption cases.
    test_tls13_finished_rejects_invalid_verify_data_with_decrypt_error();
    test_tls13_alert_flush_uses_opposite_protected_direction();
    test_tls12_finished_record_sequence_integration();
    test_tls12_finished_rejects_invalid_verify_data_without_ticket_activation();
    test_tls12_abbreviated_finished_rejects_invalid_client_verify_data_without_ticket_activation();
}
