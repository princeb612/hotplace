/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_session_ticket_tls13.cpp
 * @author GPT
 * @desc   TLS 1.3 NewSessionTicket lifecycle tests.
 */

#include <algorithm>
#include <chrono>
#include <memory>
#include <vector>

#include "testcase_gpt_common.hpp"

void testcase_gpt_session_ticket_tls13_validation();
void testcase_gpt_session_ticket_tls13_early_data();
void testcase_gpt_session_ticket_tls13_cache();

void testcase_gpt_session_ticket_tls13() {
    // Validate NewSessionTicket wire fields and metadata first.
    testcase_gpt_session_ticket_tls13_validation();
    // Verify independent ticket caching and nonce uniqueness.
    testcase_gpt_session_ticket_tls13_cache();
    // Finish with ticket-backed 0-RTT allowance and resumption integration.
    testcase_gpt_session_ticket_tls13_early_data();
}
