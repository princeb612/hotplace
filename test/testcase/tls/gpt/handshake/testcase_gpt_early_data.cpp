/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_early_data.cpp
 * @author GPT
 * @desc   Ordered dispatcher for TLS 1.3 early-data testcase scenarios.
 */

#include "testcase_gpt_common.hpp"

void test_tls13_fatal_reset_clears_hrr_flow();
void test_tls13_encrypted_extensions_failure_after_hrr_disables_client_protection();
void test_tls13_encrypted_extensions_failure_clears_selected_psk_state();
void test_tls13_end_of_early_data_usage_reset();
void test_tls13_end_of_early_data_requires_server_finished();
void test_tls13_end_of_early_data_read_validation();
void test_tls13_end_of_early_data_read_prerequisite_boundaries();
void test_tls13_finished_requires_end_of_early_data_on_read();
void test_tls13_application_data_finished_direction_policy();
void test_tls13_server_rejects_early_data_for_nonzero_selected_identity();
void test_tls13_server_requires_early_data_ticket_permission();
void test_tls13_client_requires_psk_for_early_data_offer();
void test_tls13_server_records_early_data_offer_during_extension_parse();
void test_tls13_client_validates_early_data_acceptance_parameters();
void test_tls13_client_sends_bounded_early_data();
void test_tls13_server_requires_consistent_early_data_acceptance_signal();
void test_tls13_encrypted_extensions_rejects_truncated_extension_header();
void test_tls13_early_data_extension_controls_client_protection();

void testcase_gpt_early_data() {
    // Begin with fatal-reset, HRR, and EndOfEarlyData state invariants.
    test_tls13_fatal_reset_clears_hrr_flow();
    test_tls13_encrypted_extensions_failure_after_hrr_disables_client_protection();
    test_tls13_encrypted_extensions_failure_clears_selected_psk_state();
    test_tls13_end_of_early_data_usage_reset();
    test_tls13_end_of_early_data_requires_server_finished();
    test_tls13_end_of_early_data_read_validation();
    test_tls13_end_of_early_data_read_prerequisite_boundaries();
    test_tls13_finished_requires_end_of_early_data_on_read();
    test_tls13_application_data_finished_direction_policy();
    test_tls13_server_rejects_early_data_for_nonzero_selected_identity();
    // Server-side acceptance policy, then client offer/acceptance and bounded writes.
    test_tls13_server_requires_early_data_ticket_permission();
    test_tls13_client_requires_psk_for_early_data_offer();
    test_tls13_server_records_early_data_offer_during_extension_parse();
    test_tls13_client_validates_early_data_acceptance_parameters();
    test_tls13_client_sends_bounded_early_data();
    test_tls13_server_requires_consistent_early_data_acceptance_signal();
    test_tls13_encrypted_extensions_rejects_truncated_extension_header();
    test_tls13_early_data_extension_controls_client_protection();
}
