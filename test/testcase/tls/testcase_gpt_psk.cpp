/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk.cpp
 * @author GPT
 * @desc   Dispatcher for TLS 1.3 PSK feature test groups.
 */

#include "testcase_gpt_common.hpp"

void testcase_gpt_psk_extensions();
void testcase_gpt_psk_selection_initial();
void testcase_gpt_psk_handshake();
void testcase_gpt_psk_ticket();
void testcase_gpt_psk_selection_fallback();

void testcase_gpt_psk() {
    // Start with extension framing and initial PSK selection invariants.
    testcase_gpt_psk_extensions();
    testcase_gpt_psk_selection_initial();
    testcase_gpt_psk_handshake();
    // Exercise ticket-backed PSK setup before the final unusable-offer fallback cases.
    testcase_gpt_psk_ticket();
    testcase_gpt_psk_selection_fallback();
}
