/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_negotiation.cpp
 * @author GPT
 * @desc   Ordered dispatcher for TLS negotiation testcase feature groups.
 */

#include "testcase_gpt_common.hpp"

void testcase_gpt_negotiation_vectors();
void testcase_gpt_negotiation_versions_before_selection();
void testcase_gpt_negotiation_selection();
void testcase_gpt_negotiation_key_share();
void testcase_gpt_negotiation_pqc();
void testcase_gpt_negotiation_versions_after_selection();
void testcase_gpt_negotiation_status();

void testcase_gpt_negotiation() {
    // Validate the standalone ClientHello vectors and supported_versions offer.
    testcase_gpt_negotiation_vectors();
    testcase_gpt_negotiation_versions_before_selection();
    // Exercise the selected values and their post-selection constraints.
    testcase_gpt_negotiation_selection();
    // Validate key-share generation/import before exercising PQC preference and fallback.
    testcase_gpt_negotiation_key_share();
    // Verify PQC-preferred negotiation falls back when PQC is unavailable.
    testcase_gpt_negotiation_pqc();
    testcase_gpt_negotiation_versions_after_selection();
    // Finish with handshake callback and status-wait integration.
    testcase_gpt_negotiation_status();
}
