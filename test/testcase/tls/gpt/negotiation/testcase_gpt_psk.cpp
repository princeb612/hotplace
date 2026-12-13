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
void testcase_gpt_psk_store();
void testcase_gpt_psk_external();
void testcase_gpt_psk_type33();

void testcase_gpt_psk() {
    // Start with extension framing and initial PSK selection invariants.
    testcase_gpt_psk_extensions();
    testcase_gpt_psk_selection_initial();

    // Store APIs and ticket-backed resumption are foundational before application PSKs.
    testcase_gpt_psk_store();
    testcase_gpt_psk_ticket();

    // Progress from ordinary external PSK to the RFC 9973 certificate-authentication profile.
    testcase_gpt_psk_external();
    testcase_gpt_psk_type33();

    // Finish with the composed PSK handshake and the no-usable-identity fallback.
    testcase_gpt_psk_handshake();
    testcase_gpt_psk_selection_fallback();
}
