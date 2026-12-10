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
    // Start with the isolated PSK key-schedule derivation and prerequisites.
    testcase_gpt_psk_handshake_key_schedule();
    // Exercise the composed PSK server flight.
    testcase_gpt_psk_handshake_flight();
    // Finish with the HRR retry and CertificateRequest integration.
    testcase_gpt_psk_handshake_hrr();
}
