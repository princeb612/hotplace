/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_key_update.cpp
 * @author GPT
 * @desc   Ordered dispatcher for TLS 1.3 KeyUpdate testcase scenarios.
 */

#include "testcase_gpt_common.hpp"

void test_tls13_key_update_payload_codec();
void test_tls13_key_update_finished_prerequisite();
void test_tls13_key_update_record_boundary();
void test_tls13_key_update_protected_record_receive_boundary();
void test_tls13_key_update_traffic_material_derivation();
void test_tls13_key_update_traffic_material_activation();
void test_tls13_key_update_protected_record_activation();
void test_tls13_key_update_generation_limit();
void test_tls13_key_update_invalid_protected_record_does_not_rotate();
void test_tls13_key_update_receive_activation_failure_does_not_commit();
void test_tls13_key_update_sender_request_acknowledgment();
void test_tls13_key_update_requested_response_ordering();
void test_tls13_key_update_preserves_pha_transcript();

void testcase_gpt_key_update() {
    // Payload and sender-state validation.
    test_tls13_key_update_payload_codec();
    test_tls13_key_update_finished_prerequisite();
    // Plaintext and protected-record framing.
    test_tls13_key_update_record_boundary();
    test_tls13_key_update_protected_record_receive_boundary();
    // Directional traffic material and protected activation.
    test_tls13_key_update_traffic_material_derivation();
    test_tls13_key_update_traffic_material_activation();
    test_tls13_key_update_protected_record_activation();
    test_tls13_key_update_generation_limit();
    // Failure handling and request/response coordination.
    test_tls13_key_update_invalid_protected_record_does_not_rotate();
    test_tls13_key_update_receive_activation_failure_does_not_commit();
    test_tls13_key_update_sender_request_acknowledgment();
    test_tls13_key_update_requested_response_ordering();
    // Post-handshake integration.
    test_tls13_key_update_preserves_pha_transcript();
}
