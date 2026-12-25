/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp_tls13_client.hpp
 * @author GPT
 * @desc   Shared TLS 1.3 loopback client fixture for ticket, PHA, and fatal-alert observations.
 */

#ifndef __HOTPLACE_TEST_TESTCASE_TLS_TESTCASEGPTLOOPBACKTCPTLS13CLIENT__
#define __HOTPLACE_TEST_TESTCASE_TLS_TESTCASEGPTLOOPBACKTCPTLS13CLIENT__

#include "testcase_gpt_common.hpp"

class test_tls13_ticket_client_socket : public trial_tls_client_socket {
   public:
    test_tls13_ticket_client_socket() : trial_tls_client_socket(tls1_3) {}
    explicit test_tls13_ticket_client_socket(const tls_session& resumption_source) : trial_tls_client_socket(resumption_source, tls1_3) {}

    return_t wait_for_ticket(unsigned wto = 3000) { return _ticket_received.wait(wto); }
    return_t wait_for_pha_request(unsigned wto = 3000) { return _pha_request_received.wait(wto); }
    return_t wait_for_fatal_alert(unsigned wto = 3000) { return _fatal_alert_received.wait(wto); }

   protected:
    virtual return_t do_secure() override {
        return_t ret = secure_client_socket::do_secure();
        if (errorcode_t::success == ret) {
            if (false == get_session()->get_resumption_tickets().empty()) {
                _ticket_received.signal();
            }
            if (false == get_session()->get_pending_certificate_request_contexts().empty()) {
                _pha_request_received.signal();
            }
        }
        if (get_session()->has_alert(from_server, tls_alertlevel_t::fatal)) {
            _fatal_alert_received.signal();
        }
        return ret;
    }

   private:
    semaphore _ticket_received;
    semaphore _pha_request_received;
    semaphore _fatal_alert_received;
};

#endif
