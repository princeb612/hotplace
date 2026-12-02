/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_handshake.cpp
 * @author GPT
 * @desc   TLS 1.3 PSK handshake selection, key schedule, and HRR CertificateRequest gate.
 */

#include <algorithm>
#include <chrono>
#include <utility>

#include "testcase_gpt_common.hpp"
void testcase_gpt_psk_handshake_hrr();
void testcase_gpt_psk_handshake_flight();
void testcase_gpt_psk_handshake_key_schedule();

void testcase_gpt_psk_handshake() {
    testcase_gpt_psk_handshake_hrr();
    testcase_gpt_psk_handshake_flight();
    testcase_gpt_psk_handshake_key_schedule();
}
