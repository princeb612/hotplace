/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_hrr_suite.cpp
 * @author GPT
 * @desc   Ordered dispatcher for TLS 1.3 HRR cipher-suite and PSK-hash continuity scenarios.
 */

#include <algorithm>
#include <chrono>
#include <utility>

#include "testcase_gpt_common.hpp"

void test_tls13_hrr_rejects_psk_with_incompatible_hash();
void test_tls13_hrr_filters_mixed_ticket_cache_by_selected_hash();
void test_tls13_hrr_preserves_selected_cipher_suite_with_same_hash_ticket();
void test_tls13_hrr_final_server_hello_reuses_selected_cipher_suite();

void testcase_gpt_psk_hrr_suite() {
    // Basic selected-hash compatibility and mixed-cache filtering.
    test_tls13_hrr_rejects_psk_with_incompatible_hash();
    test_tls13_hrr_filters_mixed_ticket_cache_by_selected_hash();
    // Preserve the selected suite through the final ServerHello.
    test_tls13_hrr_preserves_selected_cipher_suite_with_same_hash_ticket();
    test_tls13_hrr_final_server_hello_reuses_selected_cipher_suite();
}
