/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_negotiation_status.cpp
 * @author GPT
 * @desc   TLS composer failure propagation and asynchronous session-status tests.
 */

#include <atomic>
#include <chrono>
#include <thread>

#include "testcase_gpt_common.hpp"

static void test_tls_composer_handshake_send_failure() {
    // Scenario under test: TLS client handshake propagates a ClientHello send-callback failure.
    // Action: fail the transport callback when the composer sends ClientHello.
    // Expected: stop the handshake immediately and return the callback's original error.
    _test_case.begin("TLS composer propagates ClientHello send failure");
    tls_session session(session_type_t::tls);
    tls_composer composer(&session);
    composer.set_minver(tls1_3);
    composer.set_maxver(tls1_3);
    size_t send_calls = 0;
    return_t ret = composer.handshake(from_client, 1, [&](tls_session*, binary_t&) -> return_t {
        ++send_calls;
        return errorcode_t::internal_error;
    });
    _test_case.assert((errorcode_t::internal_error == ret) && (1 == send_calls), __FUNCTION__,
                      "TLS client handshake stops at ClientHello send failure and propagates its status");
}

static void test_tls_composer_handshake_wait_timeout() {
    // Scenario under test: TLS client handshake propagates the ServerHello wait timeout.
    // Action: allow ClientHello transmission but provide no ServerHello response.
    // Expected: return timeout after exactly one transport send.
    _test_case.begin("TLS composer propagates ServerHello wait timeout");
    tls_session session(session_type_t::tls);
    tls_composer composer(&session);
    composer.set_minver(tls1_3);
    composer.set_maxver(tls1_3);
    size_t send_calls = 0;
    return_t ret = composer.handshake(from_client, 1, [&](tls_session*, binary_t&) -> return_t {
        ++send_calls;
        return errorcode_t::success;
    });
    _test_case.assert((errorcode_t::timeout == ret) && (1 == send_calls), __FUNCTION__, "TLS client handshake propagates the ServerHello wait timeout");
}

static void test_tls_session_status_wait_requires_complete_mask() {
    // Scenario under test: TLS session-status wait requires the complete requested status mask.
    // Action: set only ServerHello status and wait for ServerHello plus ServerCert.
    // Expected: time out rather than treating a partial status mask as complete.
    _test_case.begin("TLS session-status wait requires complete mask");
    tls_session session(session_type_t::tls);
    session.update_session_status(session_status_server_hello);
    return_t ret = session.wait_change_session_status(session_status_server_hello | session_status_server_cert, 1);
    _test_case.assert(errorcode_t::timeout == ret, __FUNCTION__, "session status wait does not accept a partial status mask");
}

static void test_tls13_fatal_reset_wakes_status_waiter() {
    // Scenario under test: TLS 1.3 fatal reset wakes handshake status waiters.
    // Action: block a waiter on a handshake-status transition, then trigger fatal reset.
    // Expected: consume the prior status notification before waiting.
    _test_case.begin("TLS 1.3 fatal reset wakes handshake status waiters");

    tls_session session;
    session.update_session_status(session_status_server_hello);
    return_t ret = session.wait_change_session_status(session_status_server_finished, 1);
    _test_case.assert(errorcode_t::timeout == ret, __FUNCTION__, "consume the prior status notification before waiting");

    std::atomic<bool> wait_started(false);
    return_t wait_result = errorcode_t::success;
    std::thread waiter([&]() {
        wait_started.store(true);
        wait_result = session.wait_change_session_status(session_status_server_finished, 1000);
    });
    while (false == wait_started.load()) {
        std::this_thread::yield();
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(20));

    session.reset_session_status();
    waiter.join();

    _test_case.assert(errorcode_t::mismatch == wait_result, __FUNCTION__, "wake a blocked status waiter and report that its requested status was cleared");
}

static void test_tls_session_status_hook_propagates_error() {
    // Scenario under test: a synchronous session-status observer fails while composing a server flight.
    // Action: return send_failure from the installed status hook.
    // Expected: preserve the status update and return the observer's transport error to the caller.
    _test_case.begin("TLS session status hook propagates transport failure");

    tls_session session;
    session.set_hook_change_session_status([](tls_session*, uint32) -> return_t { return errorcode_t::send_failure; });

    return_t ret = session.update_session_status(session_status_client_hello);
    _test_case.assert(errorcode_t::send_failure == ret, __FUNCTION__, "return the status-hook transport failure");
    _test_case.assert(0 != (session.get_session_status() & session_status_client_hello), __FUNCTION__, "retain the status update before notifying the hook");
}

void testcase_gpt_negotiation_status() {
    test_tls_composer_handshake_send_failure();
    test_tls_composer_handshake_wait_timeout();
    test_tls_session_status_wait_requires_complete_mask();
    test_tls13_fatal_reset_wakes_status_waiter();
    test_tls_session_status_hook_propagates_error();
}
