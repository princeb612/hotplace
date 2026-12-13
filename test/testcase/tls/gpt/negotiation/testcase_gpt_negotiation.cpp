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
void testcase_gpt_negotiation_handshake_order();
void testcase_gpt_negotiation_status();

void testcase_gpt_negotiation() {
    // Validate standalone ClientHello vectors and supported_versions before selection.
    testcase_gpt_negotiation_vectors();
    testcase_gpt_negotiation_versions_before_selection();

    // Exercise selected values, key-share generation/import, and PQC preference/fallback.
    testcase_gpt_negotiation_selection();
    testcase_gpt_negotiation_key_share();
    testcase_gpt_negotiation_pqc();
    testcase_gpt_negotiation_versions_after_selection();

    // Finish with protocol-specific server-flight ordering and status-wait integration.
    testcase_gpt_negotiation_handshake_order();
    testcase_gpt_negotiation_status();
}
