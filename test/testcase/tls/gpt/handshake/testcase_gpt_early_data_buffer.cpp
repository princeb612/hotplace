/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_early_data_buffer.cpp
 * @author GPT
 * @desc   Dispatcher for TLS 1.3 in-flight and rejected early-data test groups.
 */

#include "testcase_gpt_common.hpp"

void test_tls13_pending_early_data_buffer_limits();
void test_tls13_server_defers_inflight_early_data_until_encrypted_extensions();
void test_tls13_client_hello_resets_rejected_early_data_counters();
void test_tls13_hrr_drains_buffered_early_data();
void test_tls13_server_discards_rejected_early_data_records();
void test_tls13_rejected_early_data_trial_decrypt_success();
void test_tls13_rejected_early_data_trial_decryption_sequence();
void test_tls13_rejected_early_data_ccm_authentication();
void test_tls13_hrr_rejected_early_data_discard_bounds();

void testcase_gpt_early_data_buffer() {
    // Start with basic input fragmentation and bounded pending-ciphertext storage.
    test_tls13_pending_early_data_buffer_limits();
    // Then verify acceptance delivery, HRR carry-over, and rejected-data handling.
    test_tls13_server_defers_inflight_early_data_until_encrypted_extensions();
    test_tls13_client_hello_resets_rejected_early_data_counters();
    test_tls13_hrr_drains_buffered_early_data();
    test_tls13_server_discards_rejected_early_data_records();
    // Trial-decryption continuation and discard-budget boundaries.
    test_tls13_rejected_early_data_trial_decrypt_success();
    test_tls13_rejected_early_data_trial_decryption_sequence();
    test_tls13_rejected_early_data_ccm_authentication();
    test_tls13_hrr_rejected_early_data_discard_bounds();
}
