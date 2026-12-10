/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp_tls12.cpp
 * @author GPT
 * @desc   Ordered dispatcher for TLS 1.2 loopback TCP integration groups.
 */

#include "testcase_gpt_loopback_tcp_common.hpp"

void testcase_gpt_loopback_tcp_tls12_renegotiation();
void testcase_gpt_loopback_tcp_tls12_concurrent_send();
void testcase_gpt_loopback_tcp_tls12_retirement();

void testcase_gpt_loopback_tcp_tls12() {
    // Exercise the TLS 1.2 renegotiation handshake paths first.
    _test_case.begin("gpt.loopback_tcp_tls12.renegotiation");
    {
        timescope elapsed(_test_case, "dispatch");
        testcase_gpt_loopback_tcp_tls12_renegotiation();
    }
    // Verify independent concurrent application sends over the established record state.
    _test_case.begin("gpt.loopback_tcp_tls12.concurrent_send");
    {
        timescope elapsed(_test_case, "dispatch");
        testcase_gpt_loopback_tcp_tls12_concurrent_send();
    }
    // Finish with peer, timeout, parser, callback, and transport-send retirement paths.
    _test_case.begin("gpt.loopback_tcp_tls12.retirement");
    {
        timescope elapsed(_test_case, "dispatch");
        testcase_gpt_loopback_tcp_tls12_retirement();
    }
}
