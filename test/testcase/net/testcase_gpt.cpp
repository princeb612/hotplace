/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt.cpp
 * @author GPT
 * @desc   HTTP GPT regression test dispatcher.
 */
#include <hotplace/test/testcase/net/sample.hpp>

#include "gpt/connection/testcase_gpt_http_connection.hpp"
#include "gpt/framing/testcase_gpt_http_framing.hpp"
#include "gpt/framing/testcase_gpt_http_header_folding.hpp"
#include "gpt/framing/testcase_gpt_http_response.hpp"
#include "gpt/testcase_gpt_http2_message.hpp"
#include "gpt/testcase_gpt_http_authentication.hpp"
#include "gpt/testcase_gpt_http_bearer_syntax.hpp"
#include "gpt/testcase_gpt_http_client.hpp"
#include "gpt/testcase_gpt_http_digest_directives.hpp"
#include "gpt/testcase_gpt_http_digest_uri.hpp"
#include "gpt/testcase_gpt_http_oauth_authorization_code.hpp"
#include "gpt/testcase_gpt_http_oauth_token_response.hpp"
#include "gpt/testcase_gpt_net_transport.hpp"

void testcase_gpt() {
    // Study order: HTTP/1.x framing/fields/authentication and OAuth code/token lifecycle, then response semantics, HTTP/2, live server, client, and Net lifecycle.
    testcase_gpt_http_framing();
    testcase_gpt_http_header_folding();
    testcase_gpt_http_authentication();
    testcase_gpt_http_bearer_syntax();
    testcase_gpt_http_digest_uri();
    testcase_gpt_http_digest_directives();
    testcase_gpt_http_oauth_authorization_code();
    testcase_gpt_http_oauth_token_response();
    testcase_gpt_http_response();
    testcase_gpt_http2_message();
    testcase_gpt_http_connection();
    testcase_gpt_http_client();
    testcase_gpt_net_transport();
}
