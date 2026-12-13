/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp_tls12_retirement.cpp
 * @author GPT
 * @desc   TLS 1.2 live loopback TCP server-session retirement and transport-failure integration tests.
 */

#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <utility>

#include "testcase_gpt_loopback_tcp_common.hpp"

void testcase_gpt_loopback_tcp_tls12_retirement_peer();
void testcase_gpt_loopback_tcp_tls12_retirement_server_flight();
void testcase_gpt_loopback_tcp_tls12_retirement_event_loop();

void testcase_gpt_loopback_tcp_tls12_retirement() {
    // Preserve the original progression from peer-triggered to server and event-loop retirement.
    testcase_gpt_loopback_tcp_tls12_retirement_peer();
    testcase_gpt_loopback_tcp_tls12_retirement_server_flight();
    testcase_gpt_loopback_tcp_tls12_retirement_event_loop();
}
