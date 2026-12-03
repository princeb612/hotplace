/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_renegotiation.cpp
 * @author GPT
 * @desc   Dispatcher for TLS renegotiation testcase scenarios.
 */

#include "testcase_gpt_common.hpp"

void test_tls12_renegotiation_option_and_client_initiation();
void test_tls12_renegotiation_ccs_transition();
void test_tls12_initial_secure_renegotiation_scsv();
void test_tls12_hello_request_secure_renegotiation();
void test_tls12_renegotiation_policy_and_binding();
void test_tls12_composer_reports_renegotiation_refusal();
void test_tls12_socket_send_triggers_renegotiation();
void test_tls12_server_initiated_renegotiation();
void test_tls12_server_composer_renegotiation();
void test_tls12_server_send_joins_peer_initiated_renegotiation();
void test_tls12_server_outbound_reserve_requires_secure_renegotiation();
void test_tls12_directional_cipher_suite_switch_at_ccs();
void test_tls13_renegotiation_option_is_ignored();

void testcase_gpt_renegotiation() {
    // Begin with option handling, CCS transitions, and RFC 5746 signaling.
    test_tls12_renegotiation_option_and_client_initiation();
    test_tls12_renegotiation_ccs_transition();
    test_tls12_initial_secure_renegotiation_scsv();
    test_tls12_hello_request_secure_renegotiation();
    test_tls12_renegotiation_policy_and_binding();
    // Move from policy checks to composer/socket integration and server-initiated flows.
    test_tls12_composer_reports_renegotiation_refusal();
    test_tls12_socket_send_triggers_renegotiation();
    test_tls12_server_initiated_renegotiation();
    test_tls12_server_composer_renegotiation();
    test_tls12_server_send_joins_peer_initiated_renegotiation();
    test_tls12_server_outbound_reserve_requires_secure_renegotiation();
    test_tls12_directional_cipher_suite_switch_at_ccs();
    // Confirm the TLS 1.3 renegotiation option remains ignored.
    test_tls13_renegotiation_option_is_ignored();
}
