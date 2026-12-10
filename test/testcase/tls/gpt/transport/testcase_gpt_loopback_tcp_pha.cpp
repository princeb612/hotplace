/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp_pha.cpp
 * @author GPT
 * @desc   Ordered dispatcher for TLS 1.3 ticket, external-PSK, and PHA loopback scenarios.
 */

#include "testcase_gpt_common.hpp"

void test_tls13_post_handshake_auth_clienthello_version_gate();
void test_tls13_full_handshake_new_session_ticket_over_loopback_tcp();
void test_tls13_external_psk_loopback_tcp();
void test_tls13_pha_request_composer_psk_provenance_gate();
void test_tls13_pha_server_request_over_socket_loopback_tcp();
void test_tls13_authenticated_pha_client_response_over_socket_loopback_tcp();
void test_tls13_client_flushes_unoffered_pha_alert_over_loopback_tcp();
void test_tls13_declined_pha_client_response_over_socket_loopback_tcp();

void testcase_gpt_loopback_tcp_pha() {
    // Establish version, ticket, and external-PSK prerequisites first.
    _test_case.begin("gpt.loopback_tcp.pha.version_gate");
    {
        timescope elapsed(_test_case, "dispatch");
        test_tls13_post_handshake_auth_clienthello_version_gate();
    }
    _test_case.begin("gpt.loopback_tcp.pha.ticket");
    {
        timescope elapsed(_test_case, "dispatch");
        test_tls13_full_handshake_new_session_ticket_over_loopback_tcp();
    }
    _test_case.begin("gpt.loopback_tcp.pha.external_psk");
    {
        timescope elapsed(_test_case, "dispatch");
        test_tls13_external_psk_loopback_tcp();
    }
    _test_case.begin("gpt.loopback_tcp.pha.psk_gate");
    {
        timescope elapsed(_test_case, "dispatch");
        test_tls13_pha_request_composer_psk_provenance_gate();
    }
    _test_case.begin("gpt.loopback_tcp.pha.server_request");
    {
        timescope elapsed(_test_case, "dispatch");
        test_tls13_pha_server_request_over_socket_loopback_tcp();
    }
    // Exercise authenticated response, alert flush, and explicit decline over live sockets.
    _test_case.begin("gpt.loopback_tcp.pha.authenticated_response");
    {
        timescope elapsed(_test_case, "dispatch");
        test_tls13_authenticated_pha_client_response_over_socket_loopback_tcp();
    }
    _test_case.begin("gpt.loopback_tcp.pha.unoffered_alert");
    {
        timescope elapsed(_test_case, "dispatch");
        test_tls13_client_flushes_unoffered_pha_alert_over_loopback_tcp();
    }
    _test_case.begin("gpt.loopback_tcp.pha.declined_response");
    {
        timescope elapsed(_test_case, "dispatch");
        test_tls13_declined_pha_client_response_over_socket_loopback_tcp();
    }
}
