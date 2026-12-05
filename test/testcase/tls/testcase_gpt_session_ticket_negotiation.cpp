/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_session_ticket_negotiation.cpp
 * @author GPT
 * @desc   Ordered dispatcher preserving the original TLS 1.2 SessionTicket negotiation scenario order.
 */

#include "testcase_gpt_common.hpp"

void test_tls12_new_session_ticket_wire_format();
void test_tls12_new_session_ticket_requires_client_finished();
void test_tls_transcript_hash_requires_negotiated_cipher_suite();
void test_tls12_server_ticket_confirmation_store();
void test_tls12_session_ticket_extension_wire_behavior();
void test_tls12_session_ticket_handshake_negotiation();
void test_tls12_client_does_not_offer_non_ems_ticket();
void test_tls12_client_suppresses_ticket_identity_in_mixed_version_offer();
void test_tls12_ticket_context_binding();
void test_tls12_server_enforces_ticket_ems_transitions();
void test_tls12_client_rejects_server_ems_mismatch();
void test_tls12_session_id_length_bounds();

void testcase_gpt_session_ticket_negotiation() {
    // Start with NewSessionTicket wire shape, Finished prerequisites, and ticket-store confirmation.
    test_tls12_new_session_ticket_wire_format();
    test_tls12_new_session_ticket_requires_client_finished();
    test_tls_transcript_hash_requires_negotiated_cipher_suite();
    test_tls12_server_ticket_confirmation_store();
    // Exercise the SessionTicket extension acknowledgement and complete handshake negotiation.
    test_tls12_session_ticket_extension_wire_behavior();
    test_tls12_session_ticket_handshake_negotiation();
    // Finish with cached-ticket eligibility, context/EMS policy, and Session ID boundaries.
    test_tls12_client_does_not_offer_non_ems_ticket();
    test_tls12_client_suppresses_ticket_identity_in_mixed_version_offer();
    test_tls12_ticket_context_binding();
    test_tls12_server_enforces_ticket_ems_transitions();
    test_tls12_client_rejects_server_ems_mismatch();
    test_tls12_session_id_length_bounds();
}
