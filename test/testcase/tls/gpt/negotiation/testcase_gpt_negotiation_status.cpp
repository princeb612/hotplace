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

class tls_extension_release_probe : public tls_extension_unknown {
   public:
    tls_extension_release_probe(tls_extension_type_t type, tls_handshake* handshake) : tls_extension_unknown(type, handshake) {}
    virtual ~tls_extension_release_probe() { ++destroyed; }
    static size_t destroyed;
};
size_t tls_extension_release_probe::destroyed = 0;

class tls_handshake_release_probe : public tls_handshake_unknown {
   public:
    explicit tls_handshake_release_probe(tls_session* session) : tls_handshake_unknown(tls_handshake_type_t::hello_request, session) {}
    virtual ~tls_handshake_release_probe() { ++destroyed; }
    static size_t destroyed;
};
size_t tls_handshake_release_probe::destroyed = 0;

class tls_record_release_probe : public tls_record_unknown {
   public:
    explicit tls_record_release_probe(tls_session* session) : tls_record_unknown(tls_content_type_t::heartbeat, session) {}
    virtual ~tls_record_release_probe() { ++destroyed; }
    static size_t destroyed;
};
size_t tls_record_release_probe::destroyed = 0;

static void test_tls_collections_release_rejected_objects() {
    // Scenario under test: a failed TLS collection must consume rejected owned references.
    // Action: add new objects after a callback failure, including a borrowed upref reference.
    // Expected: rejected transferred references are released; borrowed references remain with the caller.
    _test_case.begin("TLS collections release objects rejected by sticky errors");

    tls_session session(session_type_t::tls);
    tls_handshake_client_hello handshake(&session);

    tls_extensions extensions;
    extensions.add(tls_extension_type_t::ec_point_formats, from_client, &handshake, [](tls_extension*) -> return_t { return errorcode_t::invalid_parameter; });
    size_t extension_initializer_calls = 0;
    extensions.add(tls_extension_type_t::extended_master_secret, from_client, &handshake, [&](tls_extension*) -> return_t {
        ++extension_initializer_calls;
        return errorcode_t::success;
    });
    _test_case.assert((0 == extension_initializer_calls) && (errorcode_t::invalid_parameter == extensions.get_returncode()), __FUNCTION__,
                      "skip extension construction callbacks after a stored collection failure");
    size_t extension_iteration_calls = 0;
    return_t iteration_ret = extensions.for_each([&](tls_extension*) -> return_t {
        ++extension_iteration_calls;
        return errorcode_t::success;
    });
    _test_case.assert((errorcode_t::invalid_parameter == iteration_ret) && (0 == extension_iteration_calls), __FUNCTION__,
                      "do not iterate a partially built collection after a stored failure");
    size_t extension_destroyed = tls_extension_release_probe::destroyed;
    auto extension = new tls_extension_release_probe(tls_extension_type_t::encrypt_then_mac, &handshake);
    return_t ret = extensions.add(extension);
    _test_case.assert((errorcode_t::invalid_parameter == ret) && (extension_destroyed + 1 == tls_extension_release_probe::destroyed) && extensions.empty(), __FUNCTION__,
                      "release a transferred extension rejected by a failed collection");

    extension_destroyed = tls_extension_release_probe::destroyed;
    extension = new tls_extension_release_probe(tls_extension_type_t::extended_master_secret, &handshake);
    ret = extensions.add(extension, true);
    _test_case.assert((errorcode_t::invalid_parameter == ret) && (extension_destroyed == tls_extension_release_probe::destroyed), __FUNCTION__,
                      "preserve the caller's reference when a borrowed extension is rejected");
    extension->release();
    _test_case.assert((extension_destroyed + 1 == tls_extension_release_probe::destroyed), __FUNCTION__, "release the caller-owned extension reference");

    tls_handshakes handshakes;
    handshakes.add(tls_handshake_type_t::client_hello, &session, [](tls_handshake*) -> return_t { return errorcode_t::invalid_parameter; });
    size_t handshake_initializer_calls = 0;
    handshakes.add(tls_handshake_type_t::finished, &session, [&](tls_handshake*) -> return_t {
        ++handshake_initializer_calls;
        return errorcode_t::success;
    });
    _test_case.assert((0 == handshake_initializer_calls) && (errorcode_t::invalid_parameter == handshakes.get_returncode()), __FUNCTION__,
                      "skip handshake construction callbacks after a stored collection failure");
    size_t handshake_destroyed = tls_handshake_release_probe::destroyed;
    auto handshake_item = new tls_handshake_release_probe(&session);
    ret = handshakes.add(handshake_item);
    _test_case.assert((errorcode_t::invalid_parameter == ret) && (handshake_destroyed + 1 == tls_handshake_release_probe::destroyed) && handshakes.empty(), __FUNCTION__,
                      "release a transferred handshake rejected by a failed collection");

    tls_records records;
    records.add(tls_content_type_t::handshake, &session, [](tls_record*) -> return_t { return errorcode_t::invalid_parameter; });
    size_t record_initializer_calls = 0;
    records.add(tls_content_type_t::alert, &session, [&](tls_record*) -> return_t {
        ++record_initializer_calls;
        return errorcode_t::success;
    });
    _test_case.assert((0 == record_initializer_calls) && (errorcode_t::invalid_parameter == records.get_returncode()), __FUNCTION__,
                      "skip record construction callbacks after a stored collection failure");
    size_t record_destroyed = tls_record_release_probe::destroyed;
    auto record = new tls_record_release_probe(&session);
    ret = records.add(record);
    _test_case.assert((errorcode_t::invalid_parameter == ret) && (record_destroyed + 1 == tls_record_release_probe::destroyed) && records.empty(), __FUNCTION__,
                      "release a transferred record rejected by a failed collection");

    records.clear();
    _test_case.assert(errorcode_t::success == records.get_returncode(), __FUNCTION__, "clear the record collection's sticky error");
    record_destroyed = tls_record_release_probe::destroyed;
    record = new tls_record_release_probe(&session);
    ret = records.add(record);
    _test_case.assert((errorcode_t::success == ret) && (record_destroyed == tls_record_release_probe::destroyed) && (1 == records.size()), __FUNCTION__,
                      "accept a new record after clearing the failed collection");
    records.clear();
    _test_case.assert(record_destroyed + 1 == tls_record_release_probe::destroyed, __FUNCTION__, "release the accepted record when clearing the collection");

    tls_extensions duplicates;
    auto first = new tls_extension_release_probe(tls_extension_type_t::encrypt_then_mac, &handshake);
    _test_case.assert(errorcode_t::success == duplicates.add(first), __FUNCTION__, "insert the first distinct extension");
    extension_destroyed = tls_extension_release_probe::destroyed;
    auto duplicate = new tls_extension_release_probe(tls_extension_type_t::encrypt_then_mac, &handshake);
    ret = duplicates.add(duplicate);
    _test_case.assert((errorcode_t::not_available == ret) && (extension_destroyed + 1 == tls_extension_release_probe::destroyed) &&
                          (errorcode_t::not_available == duplicates.get_returncode()),
                      __FUNCTION__, "store the duplicate-type failure and release the rejected extension");
    extension_destroyed = tls_extension_release_probe::destroyed;
    auto after_error = new tls_extension_release_probe(tls_extension_type_t::extended_master_secret, &handshake);
    ret = duplicates.add(after_error);
    _test_case.assert((errorcode_t::not_available == ret) && (extension_destroyed + 1 == tls_extension_release_probe::destroyed), __FUNCTION__,
                      "release later extensions rejected by the stored duplicate error");
    duplicates.clear();
    _test_case.assert(errorcode_t::success == duplicates.get_returncode(), __FUNCTION__, "clear the distinct extension error state");
}

static void test_tls_extensions_merge_preserves_builder_errors() {
    // Scenario under test: merging extension collections must preserve either collection's sticky builder error.
    // Action: merge a source whose extension callback failed, then merge an empty source into a failed destination.
    // Expected: neither merge converts the existing failure into success.
    _test_case.begin("TLS extension collection merge preserves builder errors");

    tls_session session(session_type_t::tls);
    tls_handshake_client_hello handshake(&session);
    auto fail_extension = [](tls_extension*) -> return_t { return errorcode_t::invalid_parameter; };

    tls_extensions failed_source;
    failed_source.add(tls_extension_type_t::ec_point_formats, from_client, &handshake, fail_extension);
    tls_extensions destination;
    destination << &failed_source;
    _test_case.assert(errorcode_t::invalid_parameter == destination.get_returncode(), __FUNCTION__,
                      "propagate a source collection's callback failure even when it contains no extension");

    tls_extensions failed_destination;
    failed_destination.add(tls_extension_type_t::ec_point_formats, from_client, &handshake, fail_extension);
    tls_extensions empty_source;
    failed_destination << &empty_source;
    _test_case.assert(errorcode_t::invalid_parameter == failed_destination.get_returncode(), __FUNCTION__,
                      "do not overwrite a destination's existing failure when merging an empty collection");
}

static void test_tls_builder_sticky_errors_block_direct_build() {
    // Scenario under test: direct build() must honor a callback failure already stored by either builder.
    // Action: fail the callback overload, then invoke the no-argument build() overload.
    // Expected: the sticky error remains authoritative and no object is returned.
    _test_case.begin("TLS builders reject direct build after a stored callback failure");

    tls_session session(session_type_t::tls);

    tls_handshake_builder handshake_builder;
    auto handshake = handshake_builder.build(tls_handshake_type_t::client_hello, &session, [](tls_handshake*) -> return_t { return errorcode_t::invalid_parameter; });
    _test_case.assert((nullptr == handshake) && (errorcode_t::invalid_parameter == handshake_builder.get_returncode()), __FUNCTION__,
                      "store the handshake callback failure");
    handshake = handshake_builder.build();
    _test_case.assert((nullptr == handshake) && (errorcode_t::invalid_parameter == handshake_builder.get_returncode()), __FUNCTION__,
                      "do not bypass the handshake builder's sticky error through build()");
    handshake_builder.clear_returncode();
    handshake = handshake_builder.build();
    _test_case.assert(nullptr != handshake, __FUNCTION__, "allow a new handshake build after explicitly clearing the builder error");
    if (handshake) {
        handshake->release();
    }

    tls_records records;
    tls_record_builder record_builder;
    record_builder.add(&records, tls_content_type_t::handshake, &session, [](tls_record*) -> return_t { return errorcode_t::invalid_parameter; });
    _test_case.assert((errorcode_t::invalid_parameter == record_builder.get_returncode()) && (errorcode_t::invalid_parameter == records.get_returncode()), __FUNCTION__,
                      "store the record callback failure in both builder and destination collection");
    auto record = record_builder.build();
    _test_case.assert((nullptr == record) && (errorcode_t::invalid_parameter == record_builder.get_returncode()), __FUNCTION__,
                      "do not bypass the record builder's sticky error through build()");
    record_builder.clear_returncode();
    record = record_builder.build();
    _test_case.assert(nullptr != record, __FUNCTION__, "allow a new record build after explicitly clearing the builder error");
    if (record) {
        record->release();
    }

    tls_records failed_records;
    failed_records.add(tls_content_type_t::handshake, &session, [](tls_record*) -> return_t { return errorcode_t::send_failure; });
    size_t initializer_calls = 0;
    tls_record_builder collection_builder;
    collection_builder.add(&failed_records, tls_content_type_t::handshake, &session, [&](tls_record*) -> return_t {
        ++initializer_calls;
        return errorcode_t::success;
    });
    _test_case.assert((0 == initializer_calls) && (errorcode_t::send_failure == collection_builder.get_returncode()), __FUNCTION__,
                      "do not construct or initialize a record for a failed destination collection");
}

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
        timescope elapsed(_test_case, "waitcall");
        wait_result = session.wait_change_session_status(session_status_server_finished, 1000);
    });
    while (false == wait_started.load()) {
        std::this_thread::yield();
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(20));

    {
        timescope elapsed(_test_case, "reset");
        session.reset_session_status();
    }
    {
        timescope elapsed(_test_case, "join");
        waiter.join();
    }

    _test_case.assert(errorcode_t::mismatch == wait_result, __FUNCTION__, "wake a blocked status waiter and report that its requested status was cleared");
}

static void test_tls_session_status_update_apis() {
    // Scenario under test: the single-status and combined-mask APIs preserve their distinct contracts.
    // Action: update one status through the enum API, then two statuses through the bitmask API.
    // Expected: only the requested bits are set and each hook receives the exact update mask.
    _test_case.begin("TLS session status single and combined update APIs");

    tls_session session;
    uint32 notified_status = 0;
    size_t notification_count = 0;
    session.set_hook_change_session_status([&](tls_session*, uint32 statuses) -> return_t {
        notified_status = statuses;
        ++notification_count;
        return errorcode_t::success;
    });

    return_t ret = session.update_session_status(session_status_server_hello);
    _test_case.test(ret, __FUNCTION__, "set one status through the enum API");
    _test_case.assert(session_status_server_hello == session.get_session_status(), __FUNCTION__, "set only the requested single status bit");
    _test_case.assert(session_status_server_hello == notified_status, __FUNCTION__, "notify the hook with the single status bit");

    constexpr uint32 combined_status = session_status_server_finished | session_status_client_finished;
    ret = session.update_session_statuses(combined_status);
    _test_case.test(ret, __FUNCTION__, "set multiple statuses through the bitmask API");
    _test_case.assert((session_status_server_hello | combined_status) == session.get_session_status(), __FUNCTION__,
                      "retain the single bit and set both combined status bits");
    _test_case.assert(combined_status == notified_status, __FUNCTION__, "notify the hook with the exact combined status mask");
    _test_case.assert(2 == notification_count, __FUNCTION__, "notify the status hook once for each API call");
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
    test_tls_collections_release_rejected_objects();
    test_tls_builder_sticky_errors_block_direct_build();
    test_tls_extensions_merge_preserves_builder_errors();
    test_tls_composer_handshake_send_failure();
    test_tls_composer_handshake_wait_timeout();
    test_tls_session_status_wait_requires_complete_mask();
    test_tls13_fatal_reset_wakes_status_waiter();
    test_tls_session_status_update_apis();
    test_tls_session_status_hook_propagates_error();
}
