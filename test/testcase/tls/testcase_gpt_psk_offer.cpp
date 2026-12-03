/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_offer.cpp
 * @author GPT
 * @desc   TLS 1.3 PSK offer testcase dispatcher.
 */

#include "testcase_gpt_common.hpp"

void testcase_gpt_psk_offer_session_and_early_data();
void testcase_gpt_psk_offer_ticket_selection();
void testcase_gpt_psk_offer_modes_and_fallback();

void testcase_gpt_psk_offer() {
    // Start with fresh-session state and early-data eligibility.
    testcase_gpt_psk_offer_session_and_early_data();
    testcase_gpt_psk_offer_ticket_selection();
    // Finish with key-exchange-mode validation and fallback behavior.
    testcase_gpt_psk_offer_modes_and_fallback();
}
