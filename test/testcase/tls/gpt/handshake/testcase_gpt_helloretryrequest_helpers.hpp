/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_helloretryrequest_helpers.hpp
 * @author GPT
 * @desc   Shared wire-construction helpers for TLS HelloRetryRequest testcase groups.
 */

#ifndef __HOTPLACE_TEST_TESTCASE_TLS_TESTCASEGPTHELLORETRYREQUESTHELPERS__
#define __HOTPLACE_TEST_TESTCASE_TLS_TESTCASEGPTHELLORETRYREQUESTHELPERS__

#include "testcase_gpt_common.hpp"

return_t do_test_construct_client_hello(tls_session* session, tls_direction_t dir, const char* group, binary_t& bin, const char* omit_supported_group = nullptr,
                                        bool include_key_share = true, bool include_psk = false);
return_t do_test_construct_server_hello(tls_session* session, tls_session* client_session, tls_direction_t dir, binary_t& bin, const binary_t* hrr_cookie = nullptr,
                                        bool include_key_share = true);
return_t do_test_send_record(tls_session* session, tls_direction_t dir, const binary_t& bin);

#endif
