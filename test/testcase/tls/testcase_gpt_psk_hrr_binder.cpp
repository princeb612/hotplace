/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_hrr_binder.cpp
 * @author GPT
 * @desc   Dispatcher for TLS 1.3 HRR and PSK binder feature tests.
 */

#include "testcase_gpt_common.hpp"

void testcase_gpt_psk_hrr_binder_transcript();
void testcase_gpt_psk_hrr_binder_selection();
void testcase_gpt_psk_hrr_binder_flow();

void testcase_gpt_psk_hrr_binder() {
    testcase_gpt_psk_hrr_binder_transcript();
    testcase_gpt_psk_hrr_binder_selection();
    testcase_gpt_psk_hrr_binder_flow();
}
