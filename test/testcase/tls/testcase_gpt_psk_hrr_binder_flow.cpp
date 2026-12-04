/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_hrr_binder_flow.cpp
 * @author GPT
 * @desc   Ordered dispatcher for TLS 1.3 HRR/PSK binder flow scenarios.
 */

#include <algorithm>
#include <chrono>
#include <utility>

#include "testcase_gpt_common.hpp"

void test_tls13_hrr_transcript_hash_switch();
void test_tls13_post_hrr_zero_psk_fallback_handshake();
void test_tls13_clienthello2_psk_binder_hrr_roundtrip();

void testcase_gpt_psk_hrr_binder_flow() {
    // Start with the isolated transcript-hash transformation.
    test_tls13_hrr_transcript_hash_switch();
    // Verify the independent zero-PSK fallback handshake after HRR.
    test_tls13_post_hrr_zero_psk_fallback_handshake();
    // Finish with the complete ClientHello1-HRR-ClientHello2 PSK integration.
    test_tls13_clienthello2_psk_binder_hrr_roundtrip();
}
