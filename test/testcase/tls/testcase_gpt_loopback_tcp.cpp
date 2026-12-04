/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp.cpp
 * @author GPT
 * @desc   Ordered dispatcher for TLS 1.3 loopback TCP integration groups.
 */

#include "testcase_gpt_common.hpp"

void testcase_gpt_loopback_tcp_pha();
void testcase_gpt_loopback_tcp_pha_failure();
void testcase_gpt_loopback_tcp_finished();

void testcase_gpt_loopback_tcp() {
    // Complete the successful PHA/ticket exchange before testing peer failures.
    testcase_gpt_loopback_tcp_pha();
    testcase_gpt_loopback_tcp_pha_failure();
    // Finish with Finished-verification failures and network-session retirement.
    testcase_gpt_loopback_tcp_finished();
}
