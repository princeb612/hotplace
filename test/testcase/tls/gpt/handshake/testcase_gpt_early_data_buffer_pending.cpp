/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_early_data_buffer_pending.cpp
 * @author GPT
 * @desc   TLS 1.3 pending/in-flight early-data buffering, fragmentation, and acceptance delivery.
 */

#include <algorithm>
#include <atomic>
#include <chrono>
#include <thread>
#include <utility>

#include "testcase_gpt_common.hpp"

template <typename TPrepareServer>
static void test_tls13_server_discards_rejected_inflight_early_data(const binary_t& early_record_wire, size_t first_fragment_size, const size_t* early_record_split_sizes,
                                                                    size_t split_count, TPrepareServer prepare_server) {
    // Scenario under test: defer rejected in-flight early data until EncryptedExtensions.
    // Action: complete buffered records before and after the rejection decision.
    // Expected: discard each rejected record exactly once without delivering plaintext.
    {
        tls_session rejected_server;
        prepare_server(rejected_server, false);
        // PSK rejection may select one_rtt during ClientHello processing, but
        // in-flight early data must remain pending until EncryptedExtensions.
        rejected_server.get_tls_protection().set_flow(tls_flow_t::one_rtt);
        auto rejected_prosumer = rejected_server.get_secure_prosumer();
        return_t ret = rejected_prosumer->produce(&rejected_server, from_client, early_record_wire.data(), early_record_wire.size());
        _test_case.test(ret, __FUNCTION__, "buffer in-flight early data after PSK rejection has selected one_rtt but before EncryptedExtensions");
        if (errorcode_t::success != ret) {
            return;
        }
        char rejected_output[8] = {};
        size_t rejected_read = 0;
        rejected_prosumer->consume(0, 0, rejected_output, sizeof(rejected_output), &rejected_read);
        _test_case.assert(0 == rejected_read, __FUNCTION__, "do not deliver data before a rejection decision");

        tls_handshake_encrypted_extensions rejected_ee(&rejected_server);
        binary_t rejected_ee_wire;
        ret = rejected_ee.write(from_server, rejected_ee_wire);
        _test_case.test(ret, __FUNCTION__, "omit early_data and discard the buffered rejected ciphertext under handshake keys");
        if (errorcode_t::success != ret) {
            return;
        }
        _test_case.assert(0 == rejected_server.get_session_info(from_server).get_keyvalue().get(session_early_data_accepted), __FUNCTION__,
                          "retain rejection state when EncryptedExtensions omits early_data");
        _test_case.assert(tls_flow_t::one_rtt == rejected_server.get_tls_protection().get_flow(), __FUNCTION__,
                          "retain handshake-key flow while resuming rejected records");
        _test_case.assert(early_record_wire.size() - 5 == rejected_server.get_session_info(from_server).get_keyvalue().get(session_early_data_discarded), __FUNCTION__,
                          "discard the buffered ciphertext within the configured skip bound");
        size_t rejected_after_ee = 0;
        ret = rejected_prosumer->consume(0, 0, rejected_output, sizeof(rejected_output), &rejected_after_ee);
        _test_case.assert(0 == rejected_after_ee, __FUNCTION__, "never deliver rejected early-data plaintext");

        // A record may be split across the EncryptedExtensions decision. Keep its
        // prefix buffered, then finish it after rejection so the completed record
        // still follows the rejected-0-RTT trial-decryption path.
        tls_session rejected_split_server;
        prepare_server(rejected_split_server, false);
        rejected_split_server.get_tls_protection().set_flow(tls_flow_t::one_rtt);
        auto rejected_split_prosumer = rejected_split_server.get_secure_prosumer();
        ret = rejected_split_prosumer->produce(&rejected_split_server, from_client, early_record_wire.data(), first_fragment_size);
        _test_case.test(ret, __FUNCTION__, "buffer a partial rejected early-data record before EncryptedExtensions");
        if (errorcode_t::success != ret) {
            return;
        }
        tls_handshake_encrypted_extensions rejected_split_ee(&rejected_split_server);
        binary_t rejected_split_ee_wire;
        ret = rejected_split_ee.write(from_server, rejected_split_ee_wire);
        _test_case.test(ret, __FUNCTION__, "commit early-data rejection while retaining the incomplete record");
        if (errorcode_t::success != ret) {
            return;
        }
        ret = rejected_split_prosumer->produce(&rejected_split_server, from_client, early_record_wire.data() + first_fragment_size,
                                               early_record_wire.size() - first_fragment_size);
        _test_case.test(ret, __FUNCTION__, "trial-decrypt and discard the record completed after EncryptedExtensions rejection");
        if (errorcode_t::success != ret) {
            return;
        }
        const auto& rejected_split_state = rejected_split_server.get_session_info(from_server).get_keyvalue();
        _test_case.assert(early_record_wire.size() - 5 == rejected_split_state.get(session_early_data_discarded), __FUNCTION__,
                          "account the rejected ciphertext completed after EncryptedExtensions exactly once");
        _test_case.assert(1 == rejected_split_state.get(session_early_data_discarded_records), __FUNCTION__, "count the post-decision rejected record exactly once");
        size_t rejected_split_read = 0;
        rejected_split_prosumer->consume(0, 0, rejected_output, sizeof(rejected_output), &rejected_split_read);
        _test_case.assert(0 == rejected_split_read, __FUNCTION__, "never deliver a record completed after early-data rejection");

        for (size_t i = 0; i < split_count; ++i) {
            const size_t split_size = early_record_split_sizes[i];
            tls_session partitioned_rejected_server;
            prepare_server(partitioned_rejected_server, false);
            partitioned_rejected_server.get_tls_protection().set_flow(tls_flow_t::one_rtt);
            auto partitioned_rejected_prosumer = partitioned_rejected_server.get_secure_prosumer();
            ret = partitioned_rejected_prosumer->produce(&partitioned_rejected_server, from_client, early_record_wire.data(), split_size);
            _test_case.test(ret, __FUNCTION__, "buffer the first fragment of rejected in-flight early data");
            if (errorcode_t::success != ret) {
                return;
            }
            ret = partitioned_rejected_prosumer->produce(&partitioned_rejected_server, from_client, early_record_wire.data() + split_size,
                                                         early_record_wire.size() - split_size);
            _test_case.test(ret, __FUNCTION__, "retain the complete rejected early-data record before EncryptedExtensions");
            if (errorcode_t::success != ret) {
                return;
            }

            tls_handshake_encrypted_extensions partitioned_rejected_ee(&partitioned_rejected_server);
            binary_t partitioned_rejected_ee_wire;
            ret = partitioned_rejected_ee.write(from_server, partitioned_rejected_ee_wire);
            _test_case.test(ret, __FUNCTION__, "resume and discard fragmented early data after EncryptedExtensions rejection");
            if (errorcode_t::success != ret) {
                return;
            }
            const auto& partitioned_rejected_state = partitioned_rejected_server.get_session_info(from_server).get_keyvalue();
            _test_case.assert(early_record_wire.size() - 5 == partitioned_rejected_state.get(session_early_data_discarded), __FUNCTION__,
                              "account the fragmented rejected ciphertext exactly once");
            _test_case.assert(1 == partitioned_rejected_state.get(session_early_data_discarded_records), __FUNCTION__, "count one fragmented rejected early-data record");
            size_t partitioned_rejected_read = 0;
            partitioned_rejected_prosumer->consume(0, 0, rejected_output, sizeof(rejected_output), &partitioned_rejected_read);
            _test_case.assert(0 == partitioned_rejected_read, __FUNCTION__, "never deliver fragmented rejected early-data plaintext");
        }
    }
}

template <typename TPrepareServer>
static void test_tls13_server_delivers_coalesced_early_data(const binary_t& early_record_wire, const binary_t& second_early_record_wire,
                                                            const binary_t& third_early_record_wire, size_t third_record_prefix_size, TPrepareServer prepare_server) {
    // Scenario under test: TLS 1.3 server buffers coalesced early-data records until EncryptedExtensions.
    // Action: deliver two complete records and one fragmented record, including every two-chunk stream partition.
    // Expected: preserve record order and deliver each accepted plaintext byte exactly once.
    _test_case.begin("TLS 1.3 server delivers coalesced early data across every stream partition");

    return_t ret = errorcode_t::success;
    tls_session coalesced_early_server;
    prepare_server(coalesced_early_server, true);
    auto coalesced_early_ticket = coalesced_early_server.get_early_data_ticket();
    coalesced_early_ticket.max_early_data_size = 12;
    coalesced_early_server.set_early_data_ticket(coalesced_early_ticket);
    auto& coalesced_early_state = coalesced_early_server.get_session_info(from_server).get_keyvalue();
    coalesced_early_state.set(session_early_data_limit, 12);
    auto coalesced_early_prosumer = coalesced_early_server.get_secure_prosumer();
    coalesced_early_prosumer->set_pending_early_data_buffer_limit(3 * early_record_wire.size());

    binary_stream coalesced_early_input_builder(early_record_wire);
    coalesced_early_input_builder.append(second_early_record_wire).append(third_early_record_wire.data(), third_record_prefix_size);
    binary_t coalesced_early_input = coalesced_early_input_builder.get();
    ret = coalesced_early_prosumer->produce(&coalesced_early_server, from_client, coalesced_early_input.data(), coalesced_early_input.size());
    _test_case.test(ret, __FUNCTION__, "buffer two complete coalesced 0-RTT records and an incomplete trailing record before EncryptedExtensions");
    if (errorcode_t::success != ret) {
        return;
    }

    char coalesced_early_output[16] = {};
    size_t coalesced_early_read = 0;
    coalesced_early_prosumer->consume(0, 0, coalesced_early_output, sizeof(coalesced_early_output), &coalesced_early_read);
    _test_case.assert(0 == coalesced_early_read, __FUNCTION__, "do not deliver coalesced early data before the EncryptedExtensions decision");

    tls_handshake_encrypted_extensions coalesced_early_ee(&coalesced_early_server);
    coalesced_early_ee.get_extensions().add(new tls_extension_early_data(&coalesced_early_ee));
    binary_t coalesced_early_ee_wire;
    ret = coalesced_early_ee.write(from_server, coalesced_early_ee_wire);
    _test_case.test(ret, __FUNCTION__, "resume coalesced complete early-data records after EncryptedExtensions acceptance");
    if (errorcode_t::success != ret) {
        return;
    }
    ret = coalesced_early_prosumer->consume(0, 0, coalesced_early_output, sizeof(coalesced_early_output), &coalesced_early_read);
    _test_case.assert((errorcode_t::success == ret) || (errorcode_t::more_data == ret), __FUNCTION__,
                      "deliver the first complete record retained before EncryptedExtensions");
    if ((errorcode_t::success != ret) && (errorcode_t::more_data != ret)) {
        return;
    }
    size_t second_coalesced_early_read = 0;
    ret = coalesced_early_prosumer->consume(0, 0, coalesced_early_output + coalesced_early_read, sizeof(coalesced_early_output) - coalesced_early_read,
                                            &second_coalesced_early_read);
    _test_case.assert((errorcode_t::success == ret) || (errorcode_t::more_data == ret), __FUNCTION__,
                      "deliver the second complete record retained before EncryptedExtensions");
    coalesced_early_read += second_coalesced_early_read;
    _test_case.assert(6 == coalesced_early_read, __FUNCTION__, "deliver both complete coalesced records exactly once while retaining the incomplete tail");
    _test_case.assert(binary_t({0x31, 0x32, 0x33, 0x41, 0x42, 0x43}) == binary_t(coalesced_early_output, coalesced_early_output + coalesced_early_read), __FUNCTION__,
                      "preserve the ordered plaintext from both coalesced records");
    _test_case.assert(6 == coalesced_early_state.get(session_early_data_received), __FUNCTION__,
                      "account only the two complete coalesced records before the trailing fragment is completed");

    ret = coalesced_early_prosumer->produce(&coalesced_early_server, from_client, third_early_record_wire.data() + third_record_prefix_size,
                                            third_early_record_wire.size() - third_record_prefix_size);
    _test_case.test(ret, __FUNCTION__, "complete the retained trailing 0-RTT record after EncryptedExtensions");
    if (errorcode_t::success != ret) {
        return;
    }
    size_t trailing_early_read = 0;
    ret = coalesced_early_prosumer->consume(0, 0, coalesced_early_output, sizeof(coalesced_early_output), &trailing_early_read);
    _test_case.test(ret, __FUNCTION__, "deliver the trailing record after its final fragment arrives");
    _test_case.assert(3 == trailing_early_read, __FUNCTION__, "deliver the trailing record exactly once");
    _test_case.assert(binary_t({0x51, 0x52, 0x53}) == binary_t(coalesced_early_output, coalesced_early_output + trailing_early_read), __FUNCTION__,
                      "preserve plaintext from the completed trailing record");
    _test_case.assert(9 == coalesced_early_state.get(session_early_data_received), __FUNCTION__, "account all coalesced and trailing early-data records exactly once");

    // Exercise every two-chunk partition of the coalesced stream. This pins
    // chunking invariance across record headers, record bodies, record
    // boundaries, and the incomplete trailing record.
    for (size_t split_size = 1; split_size < coalesced_early_input.size(); ++split_size) {
        tls_session partitioned_coalesced_server;
        prepare_server(partitioned_coalesced_server, true);
        auto partitioned_coalesced_ticket = partitioned_coalesced_server.get_early_data_ticket();
        partitioned_coalesced_ticket.max_early_data_size = 12;
        partitioned_coalesced_server.set_early_data_ticket(partitioned_coalesced_ticket);
        auto& partitioned_coalesced_state = partitioned_coalesced_server.get_session_info(from_server).get_keyvalue();
        partitioned_coalesced_state.set(session_early_data_limit, 12);

        auto partitioned_coalesced_prosumer = partitioned_coalesced_server.get_secure_prosumer();
        partitioned_coalesced_prosumer->set_pending_early_data_buffer_limit(3 * early_record_wire.size());
        ret = partitioned_coalesced_prosumer->produce(&partitioned_coalesced_server, from_client, coalesced_early_input.data(), split_size);
        _test_case.test(ret, __FUNCTION__, "retain the first partition of coalesced early-data records");
        if (errorcode_t::success != ret) {
            return;
        }
        ret = partitioned_coalesced_prosumer->produce(&partitioned_coalesced_server, from_client, coalesced_early_input.data() + split_size,
                                                      coalesced_early_input.size() - split_size);
        _test_case.test(ret, __FUNCTION__, "process the second partition of coalesced early-data records");
        if (errorcode_t::success != ret) {
            return;
        }
        _test_case.assert(0 == partitioned_coalesced_state.get(session_early_data_received), __FUNCTION__,
                          "defer all coalesced plaintext until the EncryptedExtensions decision");

        tls_handshake_encrypted_extensions partitioned_coalesced_ee(&partitioned_coalesced_server);
        partitioned_coalesced_ee.get_extensions().add(new tls_extension_early_data(&partitioned_coalesced_ee));
        binary_t partitioned_coalesced_ee_wire;
        ret = partitioned_coalesced_ee.write(from_server, partitioned_coalesced_ee_wire);
        _test_case.test(ret, __FUNCTION__, "resume every complete record after the partitioned EncryptedExtensions acceptance");
        if (errorcode_t::success != ret) {
            return;
        }

        char partitioned_coalesced_output[16] = {};
        size_t partitioned_first_read = 0;
        ret = partitioned_coalesced_prosumer->consume(0, 0, partitioned_coalesced_output, sizeof(partitioned_coalesced_output), &partitioned_first_read);
        _test_case.assert((errorcode_t::success == ret) || (errorcode_t::more_data == ret), __FUNCTION__, "consume the first partitioned coalesced early-data record");
        if ((errorcode_t::success != ret) && (errorcode_t::more_data != ret)) {
            return;
        }
        size_t partitioned_second_read = 0;
        ret = partitioned_coalesced_prosumer->consume(0, 0, partitioned_coalesced_output + partitioned_first_read,
                                                      sizeof(partitioned_coalesced_output) - partitioned_first_read, &partitioned_second_read);
        _test_case.assert((errorcode_t::success == ret) || (errorcode_t::more_data == ret), __FUNCTION__, "consume the second partitioned coalesced early-data record");
        const size_t partitioned_total_read = partitioned_first_read + partitioned_second_read;
        _test_case.assert(6 == partitioned_total_read, __FUNCTION__, "deliver both complete records for every stream split exactly once");
        _test_case.assert(binary_t({0x31, 0x32, 0x33, 0x41, 0x42, 0x43}) == binary_t(partitioned_coalesced_output, partitioned_coalesced_output + partitioned_total_read),
                          __FUNCTION__, "preserve coalesced plaintext ordering for every stream split");
        _test_case.assert(6 == partitioned_coalesced_state.get(session_early_data_received), __FUNCTION__,
                          "account complete coalesced records once for every stream split");

        ret = partitioned_coalesced_prosumer->produce(&partitioned_coalesced_server, from_client, third_early_record_wire.data() + third_record_prefix_size,
                                                      third_early_record_wire.size() - third_record_prefix_size);
        _test_case.test(ret, __FUNCTION__, "complete the trailing record after every coalesced stream split");
        if (errorcode_t::success != ret) {
            return;
        }
        size_t partitioned_trailing_read = 0;
        ret = partitioned_coalesced_prosumer->consume(0, 0, partitioned_coalesced_output, sizeof(partitioned_coalesced_output), &partitioned_trailing_read);
        _test_case.test(ret, __FUNCTION__, "consume the trailing record after every coalesced stream split");
        _test_case.assert(3 == partitioned_trailing_read, __FUNCTION__, "deliver the completed trailing record exactly once for every stream split");
        _test_case.assert(binary_t({0x51, 0x52, 0x53}) == binary_t(partitioned_coalesced_output, partitioned_coalesced_output + partitioned_trailing_read), __FUNCTION__,
                          "preserve trailing plaintext for every coalesced stream split");
        _test_case.assert(9 == partitioned_coalesced_state.get(session_early_data_received), __FUNCTION__,
                          "account all coalesced and trailing records exactly once for every stream split");
    }
}

template <typename TPrepareServer>
static void test_tls13_server_resumes_fragmented_accepted_early_data(const binary_t& early_record_wire, const size_t* split_sizes, size_t split_count,
                                                                     TPrepareServer prepare_server) {
    // Scenario under test: TLS 1.3 server resumes fragmented accepted early data after EncryptedExtensions.
    // Action: retain each record split before the acceptance decision, then complete it.
    // Expected: deliver the accepted plaintext exactly once for every tested split.
    _test_case.begin("TLS 1.3 server resumes fragmented accepted early data after EncryptedExtensions");

    return_t ret = errorcode_t::success;
    // Fragment the same pending 0-RTT record at multiple offsets, but deliver
    // every fragment before EncryptedExtensions. The EE write must resume and
    // process the complete retained record exactly once.
    for (size_t i = 0; i < split_count; ++i) {
        const size_t split_size = split_sizes[i];
        if (0 == split_size || split_size >= early_record_wire.size()) {
            _test_case.assert(false, __FUNCTION__, "early-data split point is inside the TLS record");
            return;
        }

        tls_session partitioned_accepted_server;
        prepare_server(partitioned_accepted_server, true);
        auto partitioned_accepted_prosumer = partitioned_accepted_server.get_secure_prosumer();
        partitioned_accepted_prosumer->set_pending_early_data_buffer_limit(early_record_wire.size());
        ret = partitioned_accepted_prosumer->produce(&partitioned_accepted_server, from_client, early_record_wire.data(), split_size);
        _test_case.test(ret, __FUNCTION__, "buffer the first fragment of an in-flight early-data record");
        if (errorcode_t::success != ret) {
            return;
        }
        ret = partitioned_accepted_prosumer->produce(&partitioned_accepted_server, from_client, early_record_wire.data() + split_size,
                                                     early_record_wire.size() - split_size);
        _test_case.test(ret, __FUNCTION__, "retain the complete fragmented early-data record before EncryptedExtensions");
        if (errorcode_t::success != ret) {
            return;
        }

        char partitioned_output[8] = {};
        size_t partitioned_read = 0;
        partitioned_accepted_prosumer->consume(0, 0, partitioned_output, sizeof(partitioned_output), &partitioned_read);
        _test_case.assert(0 == partitioned_read, __FUNCTION__, "do not deliver fragmented early data before the EncryptedExtensions decision");

        tls_handshake_encrypted_extensions partitioned_accepted_ee(&partitioned_accepted_server);
        partitioned_accepted_ee.get_extensions().add(new tls_extension_early_data(&partitioned_accepted_ee));
        binary_t partitioned_accepted_ee_wire;
        ret = partitioned_accepted_ee.write(from_server, partitioned_accepted_ee_wire);
        _test_case.test(ret, __FUNCTION__, "resume the complete fragmented early-data record after EncryptedExtensions acceptance");
        if (errorcode_t::success != ret) {
            return;
        }
        ret = partitioned_accepted_prosumer->consume(0, 0, partitioned_output, sizeof(partitioned_output), &partitioned_read);
        _test_case.test(ret, __FUNCTION__, "deliver accepted early data retained across multiple input chunks");
        _test_case.assert(3 == partitioned_read, __FUNCTION__, "deliver exactly one accepted early-data payload after fragmented buffering");
        _test_case.assert(binary_t({0x31, 0x32, 0x33}) == binary_t(partitioned_output, partitioned_output + partitioned_read), __FUNCTION__,
                          "preserve plaintext for fragmented pending early data");
        _test_case.assert(3 == partitioned_accepted_server.get_session_info(from_server).get_keyvalue().get(session_early_data_received), __FUNCTION__,
                          "account fragmented accepted early data exactly once");
    }
}

template <typename TPrepareServer>
static void test_tls13_server_resumes_accepted_early_data_after_encrypted_extensions(const binary_t& early_record_wire, size_t first_fragment_size,
                                                                                     TPrepareServer prepare_server) {
    // Scenario under test: accepted TLS 1.3 early data resumes after EncryptedExtensions.
    // Action: retain fragmented 0-RTT ciphertext until the server accepts early data.
    // Expected: resume the pending record and deliver the accepted plaintext once.
    return_t ret = errorcode_t::success;
    tls_session accepted_server;
    prepare_server(accepted_server, true);
    auto accepted_prosumer = accepted_server.get_secure_prosumer();
    _test_case.assert((1024 * 1024) == accepted_prosumer->get_pending_early_data_buffer_limit(), __FUNCTION__,
                      "apply a bounded 1 MiB pending ciphertext buffer by default");
    accepted_prosumer->set_pending_early_data_buffer_limit(early_record_wire.size());
    _test_case.assert(early_record_wire.size() == accepted_prosumer->get_pending_early_data_buffer_limit(), __FUNCTION__,
                      "allow the server to configure the pending ciphertext buffer limit");
    ret = accepted_prosumer->produce(&accepted_server, from_client, early_record_wire.data(), first_fragment_size);
    _test_case.test(ret, __FUNCTION__, "buffer a partial in-flight 0-RTT record until the server's EncryptedExtensions decision");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(0 == accepted_server.get_session_info(from_server).get_keyvalue().get(session_early_data_received), __FUNCTION__,
                      "do not decrypt or account early data before the server decides");
    char accepted_output[8] = {};
    size_t accepted_read = 0;
    accepted_prosumer->consume(0, 0, accepted_output, sizeof(accepted_output), &accepted_read);
    _test_case.assert(0 == accepted_read, __FUNCTION__, "do not deliver early data before EncryptedExtensions");

    tls_handshake_encrypted_extensions accepted_ee(&accepted_server);
    accepted_ee.get_extensions().add(new tls_extension_early_data(&accepted_ee));
    binary_t accepted_ee_wire;
    ret = accepted_ee.write(from_server, accepted_ee_wire);
    _test_case.test(ret, __FUNCTION__, "serialize the acceptance signal and resume buffered early data");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == accepted_server.get_session_info(from_server).get_keyvalue().get(session_early_data_accepted), __FUNCTION__,
                      "record server acceptance before resuming in-flight early data");
    ret = accepted_prosumer->produce(&accepted_server, from_client, early_record_wire.data() + first_fragment_size, early_record_wire.size() - first_fragment_size);
    _test_case.test(ret, __FUNCTION__, "complete the buffered TLS record after EncryptedExtensions has committed acceptance");
    size_t accepted_after_ee = 0;
    ret = accepted_prosumer->consume(0, 0, accepted_output, sizeof(accepted_output), &accepted_after_ee);
    _test_case.test(ret, __FUNCTION__, "deliver buffered early data after EncryptedExtensions acceptance");
    _test_case.assert(3 == accepted_after_ee, __FUNCTION__, "deliver the complete buffered early-data payload");
    _test_case.assert(3 == accepted_server.get_session_info(from_server).get_keyvalue().get(session_early_data_received), __FUNCTION__,
                      "account the accepted early-data payload only after it is processed");
    _test_case.assert(binary_t({0x31, 0x32, 0x33}) == binary_t(accepted_output, accepted_output + accepted_after_ee), __FUNCTION__,
                      "preserve the buffered early-data plaintext");
}

void test_tls13_server_defers_inflight_early_data_until_encrypted_extensions() {
    // Scenario under test: TLS 1.3 server defers in-flight early data until EncryptedExtensions decides acceptance.
    // Action: prepare a valid protected 0-RTT record for the server.
    // Expected: retain pending ciphertext without delivery until EncryptedExtensions decides acceptance.
    _test_case.begin("TLS 1.3 server defers in-flight early data until EncryptedExtensions decides acceptance");

    tls_session client;
    client.set_type(session_type_t::tls);
    auto& client_protection = client.get_tls_protection();
    client_protection.set_tls_version(tls1_3);
    client_protection.set_cipher_suite(0x1301);
    client_protection.set_flow(tls_flow_t::zero_rtt);
    client_protection.get_secrets().assign(tls_secret_t::c_e_traffic_key, binary_t(16, 0x11));
    client_protection.get_secrets().assign(tls_secret_t::c_e_traffic_iv, binary_t(12, 0x22));
    client.update_session_status(session_status_client_hello);
    client.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    client.get_session_info(from_client).begin_protection();
    auto& client_early_state = client.get_session_info(from_server).get_keyvalue();
    client_early_state.set(session_early_data_offered, 1);
    client_early_state.set(session_early_data_limit, 4);
    client_early_state.set(session_early_data_sent, 0);

    tls_record_application_data client_early_record(&client);
    client_early_record.set_binary(binary_t{0x31, 0x32, 0x33});
    binary_t early_record_wire;
    return_t ret = client_early_record.write(from_client, early_record_wire);
    _test_case.test(ret, __FUNCTION__, "prepare a valid protected 0-RTT record for the server");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session coalesced_client;
    coalesced_client.set_type(session_type_t::tls);
    auto& coalesced_client_protection = coalesced_client.get_tls_protection();
    coalesced_client_protection.set_tls_version(tls1_3);
    coalesced_client_protection.set_cipher_suite(0x1301);
    // Generate an ordinary valid ClientHello, then add early_data to its
    // serialized extension vector below. The fixture has no PSK ticket, so
    // its composer flow must remain one_rtt.
    coalesced_client_protection.set_flow(tls_flow_t::one_rtt);
    binary_t coalesced_client_hello_wire;
    ret = test_client_supportedversion_clienthello(&coalesced_client, tls1_3, tls1_3, coalesced_client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "serialize a baseline TLS 1.3 ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    auto prepare_server = [&](tls_session& session, bool eligible) -> void {
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        protection.set_flow(tls_flow_t::zero_rtt);
        protection.get_secrets().assign(tls_secret_t::c_e_traffic_key, binary_t(16, 0x11));
        protection.get_secrets().assign(tls_secret_t::c_e_traffic_iv, binary_t(12, 0x22));
        protection.reset_transcript_hash(&session);
        session.update_session_status(session_status_client_hello);
        session.update_session_status(session_status_server_hello);
        session.get_session_info(from_client).set_status(tls_handshake_type_t::server_hello);
        session.get_session_info(from_server).set_status(tls_handshake_type_t::server_hello);
        session.get_session_info(from_client).begin_protection();
        session.get_keyvalue().set(session_server_psk_selected_identity, 0);
        session.get_keyvalue().set(session_server_psk_ticket_cipher_suite, 0x1301);

        tls13_resumption_ticket ticket;
        ticket.identity = binary_t{0x01};
        ticket.version = static_cast<uint16>(tls1_3);
        ticket.cipher_suite = 0x1301;
        ticket.max_early_data_size = 4;
        session.set_early_data_ticket(ticket);

        auto& early_state = session.get_session_info(from_server).get_keyvalue();
        early_state.set(session_early_data_offered, 1);
        early_state.set(session_early_data_accepted, 0);
        early_state.set(session_early_data_limit, eligible ? 4 : 0);
        early_state.set(session_early_data_received, 0);
        early_state.set(session_early_data_discard_limit, 4096);
        early_state.set(session_early_data_discarded, 0);
    };

    const size_t first_fragment_size = 7;
    test_tls13_server_resumes_accepted_early_data_after_encrypted_extensions(early_record_wire, first_fragment_size, prepare_server);

    const size_t early_record_split_sizes[] = {1, 4, 5, 6, early_record_wire.size() / 2};
    test_tls13_server_resumes_fragmented_accepted_early_data(early_record_wire, early_record_split_sizes, RTL_NUMBER_OF(early_record_split_sizes), prepare_server);

    // Coalesce multiple complete 0-RTT records with an incomplete trailing
    // record. Resuming after EncryptedExtensions must process each complete
    // record once, retain the tail, and finish it when the final bytes arrive.
    client_early_state.set(session_early_data_limit, 12);
    tls_record_application_data second_early_record(&client);
    second_early_record.set_binary(binary_t{0x41, 0x42, 0x43});
    binary_t second_early_record_wire;
    ret = second_early_record.write(from_client, second_early_record_wire);
    _test_case.test(ret, __FUNCTION__, "prepare a second sequential protected 0-RTT record");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_application_data third_early_record(&client);
    third_early_record.set_binary(binary_t{0x51, 0x52, 0x53});
    binary_t third_early_record_wire;
    ret = third_early_record.write(from_client, third_early_record_wire);
    _test_case.test(ret, __FUNCTION__, "prepare a third sequential protected 0-RTT record");
    if (errorcode_t::success != ret) {
        return;
    }

    const size_t third_record_prefix_size = 7;
    test_tls13_server_delivers_coalesced_early_data(early_record_wire, second_early_record_wire, third_early_record_wire, third_record_prefix_size, prepare_server);

    test_tls13_server_discards_rejected_inflight_early_data(early_record_wire, first_fragment_size, early_record_split_sizes, RTL_NUMBER_OF(early_record_split_sizes),
                                                            prepare_server);
}