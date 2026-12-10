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
void testcase_gpt_loopback_tcp_alert();

void testcase_gpt_loopback_tcp() {
    // Complete successful ticket, external-PSK, and PHA exchanges before testing peer failures.
    _test_case.begin("gpt.loopback_tcp.pha");
    {
        timescope elapsed(_test_case, "dispatch");
        testcase_gpt_loopback_tcp_pha();
    }
    _test_case.begin("gpt.loopback_tcp.pha_failure");
    {
        timescope elapsed(_test_case, "dispatch");
        testcase_gpt_loopback_tcp_pha_failure();
    }
    // Finish with Finished-verification failures and network-session retirement.
    _test_case.begin("gpt.loopback_tcp.finished");
    {
        timescope elapsed(_test_case, "dispatch");
        testcase_gpt_loopback_tcp_finished();
    }
    // Verify the composer sends a TLS 1.3 fatal Alert as protected application_data.
    _test_case.begin("gpt.loopback_tcp.alert");
    {
        timescope elapsed(_test_case, "dispatch");
        testcase_gpt_loopback_tcp_alert();
    }
}
