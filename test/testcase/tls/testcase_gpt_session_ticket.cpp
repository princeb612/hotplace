/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_session_ticket.cpp
 * @author GPT
 * @desc   TLS 1.2 SessionTicket testcase dispatcher.
 */

#include "testcase_gpt_common.hpp"

void testcase_gpt_session_ticket_negotiation();
void testcase_gpt_session_ticket_resumption();

void testcase_gpt_session_ticket() {
    // Validate ticket issuance, extension acknowledgement, and eligibility first.
    testcase_gpt_session_ticket_negotiation();
    // Then exercise abbreviated resumption, renewal, and failed-Finished rollback.
    testcase_gpt_session_ticket_resumption();
}
