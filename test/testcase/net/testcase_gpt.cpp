
/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt.cpp
 * @author GPT
 * @desc   Test group dispatcher.
 */

#include "gpt/http1/testcase_gpt_http_bearer_syntax.hpp"
#include "gpt/http1/testcase_gpt_http_oauth_lifecycle.hpp"
#include "gpt/http1/testcase_gpt_http_oauth_revocation.hpp"
#include "sample.hpp"

void testcase_server_socket_adapter();

// network session lifetime
void testcase_network_session_lifetime();
void testcase_network_session_protocol();
void testcase_network_session_send();
void testcase_network_server_lifecycle();
void testcase_network_multiplexer_lifecycle();
void testcase_network_server_worker_lifecycle();
void testcase_network_server_close_retry();
void testcase_network_session_iocp_lifetime();
void testcase_network_epoll_fd_reuse();

// HTTP
void testcase_http1_message_framing();
void testcase_gpt_http_header_folding();
void testcase_http1_message_semantics();
void testcase_gpt_http_header_fields();
void testcase_gpt_http_authentication();
void testcase_http1_client_server_loopback();
void testcase_http_digest_uri_binding();
void testcase_gpt_http_digest_directives();
void testcase_gpt_http_digest_replay();
void testcase_gpt_http_oauth_authorization_code();
void testcase_gpt_http_oauth_token_response();
void testcase_gpt_http_oauth_client_authentication();
void testcase_gpt_http_oauth_refresh_token();
void testcase_gpt_http_oauth_parameter_multiplicity();
void testcase_http2_frame();
void testcase_gpt_hpack();
void testcase_gpt_http2_hpack_state();
void testcase_gpt_http2_flow_control();
void testcase_gpt_http2_closed_stream();
void testcase_http2_request_message();

void testcase_gpt() {
    testcase_server_socket_adapter();
    testcase_network_session_lifetime();
    testcase_network_session_protocol();
    testcase_network_session_send();
    testcase_network_server_lifecycle();
    testcase_network_multiplexer_lifecycle();
    testcase_network_server_worker_lifecycle();
    testcase_network_server_close_retry();
#if defined _WIN32 || defined _WIN64
    testcase_network_session_iocp_lifetime();
#endif
#if defined __linux__
    testcase_network_epoll_fd_reuse();
#endif

    testcase_http1_message_framing();
    testcase_gpt_http_header_folding();
    testcase_http1_message_semantics();
    testcase_gpt_http_header_fields();
    testcase_gpt_http_authentication();
    testcase_gpt_http_bearer_syntax();
    testcase_http1_client_server_loopback();
    testcase_http_digest_uri_binding();
    testcase_gpt_http_digest_directives();
    testcase_gpt_http_digest_replay();
    testcase_gpt_http_oauth_authorization_code();
    testcase_gpt_http_oauth_token_response();
    testcase_gpt_http_oauth_client_authentication();
    testcase_gpt_http_oauth_refresh_token();
    testcase_gpt_http_oauth_lifecycle();
    testcase_gpt_http_oauth_revocation();
    testcase_gpt_http_oauth_parameter_multiplicity();
    testcase_gpt_hpack();
    testcase_http2_frame();
    testcase_gpt_http2_hpack_state();
    testcase_gpt_http2_flow_control();
    testcase_gpt_http2_closed_stream();
    testcase_http2_request_message();
}
