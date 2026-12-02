/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp_tls12.cpp
 * @author GPT
 * @desc   Ordered dispatcher for TLS 1.2 loopback TCP integration groups.
 */

#include "testcase_gpt_loopback_tcp_common.hpp"

void testcase_gpt_loopback_tcp_tls12_renegotiation();
void testcase_gpt_loopback_tcp_tls12_retirement();

void testcase_gpt_loopback_tcp_tls12() {
    testcase_gpt_loopback_tcp_tls12_renegotiation();
    testcase_gpt_loopback_tcp_tls12_retirement();
}
