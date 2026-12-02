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
void testcase_gpt_negotiation_versions_after_selection();
void testcase_gpt_negotiation_status();

void testcase_gpt_negotiation() {
    testcase_gpt_negotiation_vectors();
    testcase_gpt_negotiation_versions_before_selection();
    testcase_gpt_negotiation_selection();
    testcase_gpt_negotiation_versions_after_selection();
    testcase_gpt_negotiation_status();
}
