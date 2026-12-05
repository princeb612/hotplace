/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_hrr_binder_flow_helpers.hpp
 * @author GPT
 * @desc   Shared binder-validation helper interface for HRR/PSK flow test groups.
 */

#ifndef __HOTPLACE_TEST_TESTCASE_TLS_TESTCASEGPTPSKHRRBINDERFLOWHELPERS__
#define __HOTPLACE_TEST_TESTCASE_TLS_TESTCASEGPTPSKHRRBINDERFLOWHELPERS__

#include "testcase_gpt_common.hpp"

void test_tls13_hrr_validates_clienthello2_binder(const char* function_name, tls_session& server, tls_session& client, const binary_t& client_hello1_wire,
                                                  const binary_t& client_hello2_wire, const binary_t& hrr_wire, const binary_t& in_flight_early_data_record,
                                                  binary_t& selected_server_hello_wire);

#endif
