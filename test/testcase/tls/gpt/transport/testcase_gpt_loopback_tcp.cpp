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
void testcase_gpt_loopback_tcp_lightweight();
void testcase_gpt_loopback_tcp_network_server();

void testcase_gpt_loopback_tcp() {
    // Begin with successful lightweight-session application-data behavior.
    testcase_gpt_loopback_tcp_lightweight();
    // Exercise the Network server through TLS adapters in the TLS-owned integration group.
    testcase_gpt_loopback_tcp_network_server();
    // Complete successful ticket, external-PSK, and PHA exchanges before testing peer failures.
    testcase_gpt_loopback_tcp_pha();
    testcase_gpt_loopback_tcp_pha_failure();
    // Finish with Finished-verification failures, network-session retirement, and protected fatal-alert delivery.
    testcase_gpt_loopback_tcp_finished();
    testcase_gpt_loopback_tcp_alert();
}
