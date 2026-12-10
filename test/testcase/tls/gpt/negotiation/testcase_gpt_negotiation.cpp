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
    _test_case.begin("gpt.negotiation.vectors");
    {
        timescope elapsed(_test_case, "dispatch");
        testcase_gpt_negotiation_vectors();
    }
    _test_case.begin("gpt.negotiation.versions_pre");
    {
        timescope elapsed(_test_case, "dispatch");
        testcase_gpt_negotiation_versions_before_selection();
    }
    // Exercise the selected values and their post-selection constraints.
    _test_case.begin("gpt.negotiation.selection");
    {
        timescope elapsed(_test_case, "dispatch");
        testcase_gpt_negotiation_selection();
    }
    // Validate key-share generation/import before exercising PQC preference and fallback.
    _test_case.begin("gpt.negotiation.key_share");
    {
        timescope elapsed(_test_case, "dispatch");
        testcase_gpt_negotiation_key_share();
    }
    // Verify PQC-preferred negotiation falls back when PQC is unavailable.
    _test_case.begin("gpt.negotiation.pqc");
    {
        timescope elapsed(_test_case, "dispatch");
        testcase_gpt_negotiation_pqc();
    }
    _test_case.begin("gpt.negotiation.versions_post");
    {
        timescope elapsed(_test_case, "dispatch");
        testcase_gpt_negotiation_versions_after_selection();
    }
    // Finish with handshake callback and status-wait integration.
    _test_case.begin("gpt.negotiation.status");
    {
        timescope elapsed(_test_case, "dispatch");
        testcase_gpt_negotiation_status();
    }
}
