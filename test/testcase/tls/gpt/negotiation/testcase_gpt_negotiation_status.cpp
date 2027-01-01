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

static void test_tls_composer_stops_when_fatal_arrives_with_stale_server_flight_status() {
    // Scenario under test: a fatal Alert arrives while the previous handshake status still matches.
    // Action: publish the complete ServerHello flight status, mark the session terminal, then wake the waiter.
    // Expected: stop after ClientHello instead of treating stale status bits as a successful handshake transition.
    _test_case.begin("TLS composer stops when fatal state accompanies stale ServerHello flight status");

    tls_session session(session_type_t::tls);
    tls_composer composer(&session);
    composer.set_minver(tls1_3);
    composer.set_maxver(tls1_3);

    size_t send_calls = 0;
    return_t ret = composer.handshake(from_client, 1000, [&](tls_session* current, binary_t&) -> return_t {
        ++send_calls;
        if (1 == send_calls) {
            const uint32 stale_server_flight_status = session_status_server_hello | session_status_encrypted_extensions | session_status_server_cert |
                                                      session_status_server_cert_verified | session_status_server_finished;
            current->update_session_statuses(stale_server_flight_status);
            current->mark_terminal();
        }
        return errorcode_t::success;
    });

    _test_case.assert(errorcode_t::disconnect == ret, __FUNCTION__, "propagate the peer fatal state instead of accepting stale handshake status");
    _test_case.assert(1 == send_calls, __FUNCTION__, "do not compose or send the client handshake flight after the fatal Alert");
}

static void test_tls_clienthello_ocsp_request_requires_validator_opt_in() {
    // Scenario: OCSP status_request is emitted only when the client can validate
    // the peer's stapled response.
    // Action: serialize a preconfigured request without a validator, then a fresh
    // ClientHello with a registered validator.
    // Expected: omit the first request and automatically add the second.
    _test_case.begin("ClientHello OCSP status_request requires validator opt-in");

    tls_session unvalidated_client;
    unvalidated_client.set_type(session_type_t::tls);
    unvalidated_client.get_tls_protection().set_tls_version(tls1_2);
    auto unvalidated_hello = new tls_handshake_client_hello(&unvalidated_client);
    unvalidated_hello->add_ciphersuite(0xc02f);
    unvalidated_hello->get_extensions().add(tls_extension_type_t::status_request, from_client, unvalidated_hello, nullptr);
    tls_record_handshake unvalidated_record(&unvalidated_client);
    unvalidated_record << unvalidated_hello;
    binary_t unvalidated_wire;
    return_t ret = unvalidated_record.write(from_client, unvalidated_wire);
    _test_case.test(ret, __FUNCTION__, "serialize ClientHello with a preconfigured status_request but no validator");
    if (errorcode_t::success != ret) {
        return;
    }
    const auto status_request_type = static_cast<uint16>(tls_extension_type_t::status_request);
    _test_case.assert(false == unvalidated_client.get_tls_protection().get_protection_context().is_client_hello_extension_type_offered(status_request_type), __FUNCTION__,
                      "omit a preconfigured OCSP request when no peer-response validator is registered");

    tls_session validated_client;
    validated_client.set_type(session_type_t::tls);
    validated_client.get_tls_protection().set_tls_version(tls1_2);
    validated_client.set_peer_ocsp_response_validator([](tls_session*, const binary_t&) -> return_t { return errorcode_t::success; });
    _test_case.assert(validated_client.has_peer_ocsp_response_validator(), __FUNCTION__, "retain the application's validator opt-in");
    auto validated_hello = new tls_handshake_client_hello(&validated_client);
    validated_hello->add_ciphersuite(0xc02f);
    tls_record_handshake validated_record(&validated_client);
    validated_record << validated_hello;
    binary_t validated_wire;
    ret = validated_record.write(from_client, validated_wire);
    _test_case.test(ret, __FUNCTION__, "automatically serialize status_request when the validator is registered");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(validated_client.get_tls_protection().get_protection_context().is_client_hello_extension_type_offered(status_request_type), __FUNCTION__,
                      "include the OCSP status_request extension in the emitted ClientHello");

    tls_session request_writer_session;
    request_writer_session.set_peer_ocsp_response_validator([](tls_session*, const binary_t&) -> return_t { return errorcode_t::success; });
    tls_handshake_client_hello request_writer_hello(&request_writer_session);
    tls_extensions request_writer_extensions;
    request_writer_extensions.add(new tls_extension_status_request(&request_writer_hello));
    binary_t request_wire;
    ret = request_writer_extensions.write(from_client, request_wire);
    _test_case.test(ret, __FUNCTION__, "serialize a valid status_request body for strict parser coverage");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session request_reader_session;
    tls_handshake_client_hello request_reader_hello(&request_reader_session);
    tls_extensions request_reader_extensions;
    ret = request_reader_extensions.read(&request_reader_hello, from_client, request_wire);
    _test_case.test(ret, __FUNCTION__, "accept the exact status_request extension encoding");

    binary_t trailing_request_wire = request_wire;
    if (trailing_request_wire.size() >= 4) {
        uint16 extension_length = static_cast<uint16>((static_cast<uint16>(trailing_request_wire[2]) << 8) | trailing_request_wire[3]);
        ++extension_length;
        trailing_request_wire[2] = static_cast<byte_t>(extension_length >> 8);
        trailing_request_wire[3] = static_cast<byte_t>(extension_length);
        trailing_request_wire.push_back(0x00);
    }
    tls_session trailing_request_session;
    tls_handshake_client_hello trailing_request_hello(&trailing_request_session);
    tls_extensions trailing_request_extensions;
    ret = trailing_request_extensions.read(&trailing_request_hello, from_client, trailing_request_wire);
    _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject trailing bytes after the status_request responder and request-extension vectors");
}

static void test_tls12_serverhello_ocsp_acknowledges_only_offered_request() {
    // Scenario: TLS 1.2 ServerHello may acknowledge OCSP only for a ClientHello
    // request, and only when the server has a response available to staple.
    // Action: negotiate once with validator opt-in and once without an OCSP offer.
    // Expected: emit an empty status_request acknowledgement only in the first case.
    _test_case.begin("TLS 1.2 ServerHello OCSP acknowledgement follows client offer");

    tls_session client;
    tls_session server;
    client.set_peer_ocsp_response_validator([](tls_session*, const binary_t&) -> return_t { return errorcode_t::success; });
    server.set_local_ocsp_response(binary_t{0x30, 0x00});
    binary_t wire;
    return_t ret = test_build_tls12_serverhello(client, server, tls1_2, tls1_2, wire);
    _test_case.test(ret, __FUNCTION__, "serialize TLS 1.2 ServerHello when the client requested OCSP");
    if (errorcode_t::success != ret) {
        return;
    }

    size_t extensions_offset = 0;
    bool extensions_present = false;
    bool offset_valid = test_get_hello_extensions_offset(wire, static_cast<uint8>(tls_handshake_type_t::server_hello), extensions_offset, extensions_present);
    test_tls_extension_view status_view{};
    bool status_present = offset_valid && extensions_present &&
                          test_find_tls_extension(wire, extensions_offset, wire.size(), static_cast<uint16>(tls_extension_type_t::status_request), status_view);
    _test_case.assert(status_present, __FUNCTION__, "acknowledge the offered OCSP request in TLS 1.2 ServerHello");
    if (status_present) {
        _test_case.assert(0 == status_view.extension_length, __FUNCTION__, "encode an empty ServerHello status_request acknowledgement");
    }

    tls_records client_records;
    ret = client_records.read(&client, from_server, wire);
    _test_case.test(ret, __FUNCTION__, "accept the TLS 1.2 status_request acknowledgement on the client");

    tls_session no_response_client;
    tls_session no_response_server;
    no_response_client.set_peer_ocsp_response_validator([](tls_session*, const binary_t&) -> return_t { return errorcode_t::success; });
    binary_t no_response_wire;
    ret = test_build_tls12_serverhello(no_response_client, no_response_server, tls1_2, tls1_2, no_response_wire);
    _test_case.test(ret, __FUNCTION__, "serialize TLS 1.2 ServerHello when no local OCSP response is configured");
    if (errorcode_t::success != ret) {
        return;
    }
    size_t no_response_extensions_offset = 0;
    bool no_response_extensions_present = false;
    bool no_response_offset_valid = test_get_hello_extensions_offset(no_response_wire, static_cast<uint8>(tls_handshake_type_t::server_hello),
                                                                     no_response_extensions_offset, no_response_extensions_present);
    test_tls_extension_view no_response_status_view{};
    bool no_response_status_present = no_response_offset_valid && no_response_extensions_present &&
                                      test_find_tls_extension(no_response_wire, no_response_extensions_offset, no_response_wire.size(),
                                                              static_cast<uint16>(tls_extension_type_t::status_request), no_response_status_view);
    _test_case.assert(false == no_response_status_present, __FUNCTION__, "do not acknowledge OCSP when the server has no response to staple");

    tls_session no_offer_client;
    tls_session no_offer_server;
    no_offer_server.set_local_ocsp_response(binary_t{0x30, 0x00});
    binary_t no_offer_wire;
    ret = test_build_tls12_serverhello(no_offer_client, no_offer_server, tls1_2, tls1_2, no_offer_wire);
    _test_case.test(ret, __FUNCTION__, "serialize TLS 1.2 ServerHello without a client OCSP request");
    if (errorcode_t::success != ret) {
        return;
    }
    size_t no_offer_extensions_offset = 0;
    bool no_offer_extensions_present = false;
    bool no_offer_offset_valid =
        test_get_hello_extensions_offset(no_offer_wire, static_cast<uint8>(tls_handshake_type_t::server_hello), no_offer_extensions_offset, no_offer_extensions_present);
    test_tls_extension_view no_offer_status_view{};
    bool unsolicited_status_present = no_offer_offset_valid && no_offer_extensions_present &&
                                      test_find_tls_extension(no_offer_wire, no_offer_extensions_offset, no_offer_wire.size(),
                                                              static_cast<uint16>(tls_extension_type_t::status_request), no_offer_status_view);
    _test_case.assert(false == unsolicited_status_present, __FUNCTION__, "do not acknowledge OCSP when the client did not offer status_request");
}

static void test_tls13_certificate_entry_status_request_codec_and_validator() {
    // Scenario: TLS 1.3 carries the OCSP response in the leaf CertificateEntry extension.
    // Action: encode and parse the response, then exercise invalid context and validator paths.
    // Expected: the application validator accepts the opaque response; malformed or unsolicited
    // responses are rejected with the appropriate fatal alert.
    _test_case.begin("TLS 1.3 CertificateEntry status_request uses the application OCSP validator");

    const binary_t response{0x30, 0x00};
    tls_session server(session_type_t::tls);
    server.get_tls_protection().set_tls_version(tls1_3);
    auto& server_offer = server.get_tls_protection().get_protection_context();
    server_offer.begin_client_hello_extension_offer();
    server_offer.add_client_hello_extension_type(static_cast<uint16>(tls_extension_type_t::status_request));
    server.set_local_ocsp_response(response);

    tls_handshake_certificate server_certificate(&server);
    server_certificate.set_certificate_entry_index(0);
    tls_extensions outgoing;
    outgoing.add(new tls_extension_status_request(&server_certificate));
    binary_t wire;
    return_t ret = outgoing.write(from_server, wire);
    _test_case.test(ret, __FUNCTION__, "serialize the OCSP response in a TLS 1.3 leaf CertificateEntry");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert((wire.size() == 10) && (1 == wire[4]) && (0 == wire[5]) && (0 == wire[6]) && (2 == wire[7]) && (response[0] == wire[8]) && (response[1] == wire[9]),
                      __FUNCTION__, "encode CertificateStatus as status_type, uint24 response length, and OCSPResponse");

    server.set_local_ocsp_response(binary_t(0xfffc, 0x01));
    tls_extensions oversized_outgoing;
    oversized_outgoing.add(new tls_extension_status_request(&server_certificate));
    binary_t oversized_wire;
    ret = oversized_outgoing.write(from_server, oversized_wire);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "reject a TLS 1.3 OCSP response that exceeds the uint16 CertificateEntry extension limit");
    server.set_local_ocsp_response(response);

    tls_session client(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_3);
    auto& client_offer = client.get_tls_protection().get_protection_context();
    client_offer.begin_client_hello_extension_offer();
    client_offer.add_client_hello_extension_type(static_cast<uint16>(tls_extension_type_t::status_request));
    size_t validator_calls = 0;
    client.set_peer_ocsp_response_validator([&](tls_session*, const binary_t& received) -> return_t {
        ++validator_calls;
        return received == response ? errorcode_t::success : errorcode_t::bad_format;
    });
    tls_handshake_certificate client_certificate(&client);
    client_certificate.set_certificate_entry_index(0);
    tls_extensions incoming;
    ret = incoming.read(&client_certificate, from_server, wire);
    _test_case.test(ret, __FUNCTION__, "parse and validate the TLS 1.3 leaf CertificateEntry response");
    _test_case.assert((errorcode_t::success == ret) && (1 == validator_calls) && (response == client.get_peer_ocsp_response()), __FUNCTION__,
                      "retain the response and invoke the application validator exactly once");

    tls_session non_leaf_client(session_type_t::tls);
    non_leaf_client.get_tls_protection().set_tls_version(tls1_3);
    auto& non_leaf_offer = non_leaf_client.get_tls_protection().get_protection_context();
    non_leaf_offer.begin_client_hello_extension_offer();
    non_leaf_offer.add_client_hello_extension_type(static_cast<uint16>(tls_extension_type_t::status_request));
    non_leaf_client.set_peer_ocsp_response_validator([](tls_session*, const binary_t&) -> return_t { return errorcode_t::success; });
    tls_handshake_certificate non_leaf_certificate(&non_leaf_client);
    non_leaf_certificate.set_certificate_entry_index(1);
    tls_extensions non_leaf_extensions;
    ret = non_leaf_extensions.read(&non_leaf_certificate, from_server, wire);
    _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject status_request on a non-leaf CertificateEntry");

    tls_session no_offer_client(session_type_t::tls);
    no_offer_client.get_tls_protection().set_tls_version(tls1_3);
    no_offer_client.set_peer_ocsp_response_validator([](tls_session*, const binary_t&) -> return_t { return errorcode_t::success; });
    tls_handshake_certificate no_offer_certificate(&no_offer_client);
    tls_extensions no_offer_extensions;
    ret = no_offer_extensions.read(&no_offer_certificate, from_server, wire);
    _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject an unsolicited TLS 1.3 OCSP response");

    tls_session no_validator_client(session_type_t::tls);
    no_validator_client.get_tls_protection().set_tls_version(tls1_3);
    auto& no_validator_offer = no_validator_client.get_tls_protection().get_protection_context();
    no_validator_offer.begin_client_hello_extension_offer();
    no_validator_offer.add_client_hello_extension_type(static_cast<uint16>(tls_extension_type_t::status_request));
    tls_handshake_certificate no_validator_certificate(&no_validator_client);
    tls_extensions no_validator_extensions;
    ret = no_validator_extensions.read(&no_validator_certificate, from_server, wire);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a response when no application validator is registered");
    bool found_status_alert = false;
    no_validator_client.get_alert(
        from_server,
        [&](tls_alertlevel_t level, tls_alertdesc_t desc) {
            found_status_alert = (tls_alertlevel_t::fatal == level) && (tls_alertdesc_t::bad_certificate_status_response == desc);
        },
        session_alert_peek);
    _test_case.assert(found_status_alert, __FUNCTION__, "send fatal bad_certificate_status_response without a validator");

    binary_t wrong_status_type = wire;
    wrong_status_type[4] = 2;
    tls_session wrong_status_client(session_type_t::tls);
    wrong_status_client.get_tls_protection().set_tls_version(tls1_3);
    auto& wrong_status_offer = wrong_status_client.get_tls_protection().get_protection_context();
    wrong_status_offer.begin_client_hello_extension_offer();
    wrong_status_offer.add_client_hello_extension_type(static_cast<uint16>(tls_extension_type_t::status_request));
    wrong_status_client.set_peer_ocsp_response_validator([](tls_session*, const binary_t&) -> return_t { return errorcode_t::success; });
    tls_handshake_certificate wrong_status_certificate(&wrong_status_client);
    tls_extensions wrong_status_extensions;
    ret = wrong_status_extensions.read(&wrong_status_certificate, from_server, wrong_status_type);
    _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject a CertificateStatus structure with an unsupported status_type");

    binary_t malformed = wire;
    if (malformed.size() >= 8) {
        malformed[7] = 3;  // Declare one more response byte than the extension contains.
    }
    tls_session malformed_client(session_type_t::tls);
    malformed_client.get_tls_protection().set_tls_version(tls1_3);
    auto& malformed_offer = malformed_client.get_tls_protection().get_protection_context();
    malformed_offer.begin_client_hello_extension_offer();
    malformed_offer.add_client_hello_extension_type(static_cast<uint16>(tls_extension_type_t::status_request));
    malformed_client.set_peer_ocsp_response_validator([](tls_session*, const binary_t&) -> return_t { return errorcode_t::success; });
    tls_handshake_certificate malformed_certificate(&malformed_client);
    tls_extensions malformed_extensions;
    ret = malformed_extensions.read(&malformed_certificate, from_server, malformed);
    _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject a truncated TLS 1.3 OCSP response length");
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

#if defined DEBUG
static void test_tls_session_status_wait_notifies_after_elapsed_threshold() {
    // Scenario: a requested handshake status remains unavailable beyond the configured threshold.
    // Action: wait with an elapsed-time hook configured.
    // Expected: notify once at the threshold and continue waiting until the original timeout.
    _test_case.begin("TLS session-status wait notifies once after elapsed threshold");

    tls_session session;
    std::atomic<unsigned> hook_calls(0);
    std::atomic<unsigned> hook_elapsed_msec(0);
    std::atomic<uint32> hook_status(0);
    session.set_hook_wait_change_session_status(50, [&](tls_session*, uint32 status, unsigned elapsed_msec) {
        hook_status.store(status);
        hook_elapsed_msec.store(elapsed_msec);
        hook_calls.fetch_add(1);
    });

    const auto started = std::chrono::steady_clock::now();
    return_t ret = session.wait_change_session_status(session_status_server_finished, 180);
    const auto elapsed_msec = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();

    _test_case.assert(errorcode_t::timeout == ret, __FUNCTION__, "continue waiting after the elapsed-time notification");
    _test_case.assert(1 == hook_calls.load(), __FUNCTION__, "invoke the wait hook exactly once");
    _test_case.assert(session_status_server_finished == hook_status.load(), __FUNCTION__, "pass the requested status mask to the hook");
    _test_case.assert(hook_elapsed_msec.load() >= 50, __FUNCTION__, "report the actual accumulated wait duration");
    _test_case.assert((elapsed_msec >= 150) && (elapsed_msec < 500), __FUNCTION__, "preserve the original wait timeout after notifying (elapsed=%lldms)",
                      static_cast<long long>(elapsed_msec));

    tls_session short_wait_session;
    std::atomic<unsigned> short_wait_hook_calls(0);
    short_wait_session.set_hook_wait_change_session_status(150, [&](tls_session*, uint32, unsigned) { short_wait_hook_calls.fetch_add(1); });
    ret = short_wait_session.wait_change_session_status(session_status_server_finished, 50);
    _test_case.assert(errorcode_t::timeout == ret, __FUNCTION__, "return the original timeout when it precedes the notification threshold");
    _test_case.assert(0 == short_wait_hook_calls.load(), __FUNCTION__, "do not notify when the threshold is not reached");
}
#endif

static void test_tls_session_status_wait_uses_one_deadline() {
    // Scenario under test: unrelated status notifications must not extend one status wait.
    // Action: notify the session repeatedly while waiting for a different status bit.
    // Expected: return timeout against the original deadline rather than restarting the full timeout.
    _test_case.begin("TLS session-status wait keeps one deadline across notifications");

    tls_session session;
    session.update_session_status(session_status_server_hello);

    std::atomic<bool> wait_started(false);
    return_t wait_result = errorcode_t::success;
    std::chrono::steady_clock::duration wait_duration{};
    std::thread waiter([&]() {
        wait_started.store(true);
        const auto started = std::chrono::steady_clock::now();
        wait_result = session.wait_change_session_status(session_status_server_finished, 100);
        wait_duration = std::chrono::steady_clock::now() - started;
    });
    while (false == wait_started.load()) {
        std::this_thread::yield();
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(20));

    std::thread notifier([&]() {
        for (size_t i = 0; i < 5; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
            session.update_session_status(session_status_server_hello);
        }
    });

    notifier.join();
    waiter.join();

    const auto elapsed_msec = std::chrono::duration_cast<std::chrono::milliseconds>(wait_duration).count();
    _test_case.assert(errorcode_t::timeout == wait_result, __FUNCTION__, "return timeout when notifications never satisfy the requested status");
    _test_case.assert(elapsed_msec < 220, __FUNCTION__, "keep the original 100ms deadline despite repeated notifications (elapsed=%lldms)",
                      static_cast<long long>(elapsed_msec));
}

static void test_tls13_fatal_terminal_precedes_matching_handshake_status() {
    // Scenario under test: a fatal Alert arrives while an earlier handshake status is still published.
    // Action: mark the session terminal, then wait for that already-published status.
    // Expected: terminal state takes precedence over a matching status and returns disconnect immediately.
    _test_case.begin("TLS fatal terminal state takes precedence over a matching handshake status");

    tls_session session;
    session.update_session_status(session_status_server_hello);
    session.mark_terminal();

    const auto started = std::chrono::steady_clock::now();
    return_t ret = session.wait_change_session_status(session_status_server_hello, 1000);
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();

    _test_case.assert(errorcode_t::disconnect == ret, __FUNCTION__, "return disconnect even while the previous ServerHello status remains published");
    _test_case.assert(elapsed < 500, __FUNCTION__, "do not wait for the status timeout after the session becomes terminal (elapsed=%lldms)",
                      static_cast<long long>(elapsed));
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

static void test_tls12_certificate_status_codec_and_validator() {
    // Scenario: TLS 1.2 CertificateStatus carries the server's opaque response
    // and the client delegates its validation to the registered application callback.
    _test_case.begin("TLS 1.2 CertificateStatus uses the application OCSP validator");

    const binary_t response{0x30, 0x00};
    tls_session server;
    tls_session client;
    client.set_peer_ocsp_response_validator(
        [&](tls_session*, const binary_t& received) -> return_t { return received == response ? errorcode_t::success : errorcode_t::bad_format; });
    return_t ret = server.set_local_ocsp_response(response);
    _test_case.test(ret, __FUNCTION__, "configure the server's opaque OCSP response");
    if (errorcode_t::success != ret) {
        return;
    }

    binary_t server_hello;
    ret = test_build_tls12_serverhello(client, server, tls1_2, tls1_2, server_hello);
    _test_case.test(ret, __FUNCTION__, "negotiate TLS 1.2 status_request before CertificateStatus");
    if (errorcode_t::success != ret) {
        return;
    }
    tls_records client_records;
    ret = client_records.read(&client, from_server, server_hello);
    _test_case.test(ret, __FUNCTION__, "initialize the client handshake transcript from ServerHello");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session missing_status_client;
    tls_session missing_status_server;
    missing_status_client.set_peer_ocsp_response_validator([](tls_session*, const binary_t&) -> return_t { return errorcode_t::success; });
    missing_status_server.set_local_ocsp_response(response);
    binary_t missing_status_server_hello;
    ret = test_build_tls12_serverhello(missing_status_client, missing_status_server, tls1_2, tls1_2, missing_status_server_hello);
    _test_case.test(ret, __FUNCTION__, "negotiate TLS 1.2 OCSP before checking the next handshake message");
    if (errorcode_t::success != ret) {
        return;
    }
    tls_records missing_status_records;
    ret = missing_status_records.read(&missing_status_client, from_server, missing_status_server_hello);
    _test_case.test(ret, __FUNCTION__, "initialize the missing-status client transcript");
    if (errorcode_t::success != ret) {
        return;
    }
    missing_status_client.update_session_status(session_status_server_cert);
    missing_status_client.get_keyvalue().set(session_tls12_status_response_pending, 1);
    binary_t certificate_request{static_cast<byte_t>(tls_handshake_type_t::certificate_request), 0, 0, 0};
    size_t missing_status_pos = 0;
    auto missing_status = tls_handshake::read(&missing_status_client, from_server, certificate_request.data(), certificate_request.size(), missing_status_pos);
    _test_case.assert(nullptr != missing_status, __FUNCTION__, "accept the next handshake message when the server omits the optional CertificateStatus");
    if (nullptr != missing_status) {
        missing_status->release();
    }

    server.update_session_status(session_status_server_cert);
    server.get_keyvalue().set(session_tls12_status_response_pending, 1);
    tls_handshake_certificate_status outgoing(&server);
    binary_t wire;
    ret = outgoing.write(from_server, wire);
    _test_case.test(ret, __FUNCTION__, "serialize TLS 1.2 CertificateStatus after Certificate");
    if (errorcode_t::success != ret) {
        return;
    }

    size_t late_status_pos = 0;
    auto late_status = tls_handshake::read(&missing_status_client, from_server, wire.data(), wire.size(), late_status_pos);
    _test_case.assert(nullptr == late_status, __FUNCTION__, "reject CertificateStatus when it is sent after another handshake message");
    bool found_late_status_alert = false;
    missing_status_client.get_alert(
        from_server,
        [&](tls_alertlevel_t level, tls_alertdesc_t desc) {
            found_late_status_alert = (tls_alertlevel_t::fatal == level) && (tls_alertdesc_t::unexpected_message == desc);
        },
        session_alert_peek);
    _test_case.assert(found_late_status_alert, __FUNCTION__, "send fatal unexpected_message for a late CertificateStatus");

    client.update_session_status(session_status_server_cert);
    client.get_keyvalue().set(session_tls12_status_response_pending, 1);
    size_t validator_calls = 0;
    client.set_peer_ocsp_response_validator([&](tls_session*, const binary_t& received) -> return_t {
        ++validator_calls;
        return received == response ? errorcode_t::success : errorcode_t::bad_format;
    });
    size_t pos = 0;
    auto accepted = tls_handshake::read(&client, from_server, wire.data(), wire.size(), pos);
    _test_case.assert((nullptr != accepted) && (1 == validator_calls) && (response == client.get_peer_ocsp_response()), __FUNCTION__,
                      "retain the response and invoke the application validator exactly once");
    if (accepted) {
        accepted->release();
    }
    pos = 0;
    auto duplicate = tls_handshake::read(&client, from_server, wire.data(), wire.size(), pos);
    _test_case.assert(nullptr == duplicate, __FUNCTION__, "reject a duplicate TLS 1.2 CertificateStatus message");
    bool found_duplicate_alert = false;
    client.get_alert(
        from_server,
        [&](tls_alertlevel_t level, tls_alertdesc_t desc) {
            found_duplicate_alert = (tls_alertlevel_t::fatal == level) && (tls_alertdesc_t::unexpected_message == desc);
        },
        session_alert_peek);
    _test_case.assert(found_duplicate_alert, __FUNCTION__, "send fatal unexpected_message for a duplicate CertificateStatus");

    tls_session rejected_server;
    tls_session rejected_client;
    rejected_client.set_peer_ocsp_response_validator([](tls_session*, const binary_t&) -> return_t { return errorcode_t::success; });
    rejected_server.set_local_ocsp_response(response);
    binary_t rejected_server_hello;
    ret = test_build_tls12_serverhello(rejected_client, rejected_server, tls1_2, tls1_2, rejected_server_hello);
    _test_case.test(ret, __FUNCTION__, "negotiate a second TLS 1.2 OCSP exchange for rejection coverage");
    if (errorcode_t::success != ret) {
        return;
    }
    tls_records rejected_records;
    ret = rejected_records.read(&rejected_client, from_server, rejected_server_hello);
    _test_case.test(ret, __FUNCTION__, "initialize the rejection-path client transcript");
    if (errorcode_t::success != ret) {
        return;
    }
    rejected_server.update_session_status(session_status_server_cert);
    rejected_server.get_keyvalue().set(session_tls12_status_response_pending, 1);
    tls_handshake_certificate_status rejected_outgoing(&rejected_server);
    binary_t rejected_wire;
    ret = rejected_outgoing.write(from_server, rejected_wire);
    _test_case.test(ret, __FUNCTION__, "serialize CertificateStatus for rejection coverage");
    if (errorcode_t::success != ret) {
        return;
    }
    rejected_client.update_session_status(session_status_server_cert);
    rejected_client.get_keyvalue().set(session_tls12_status_response_pending, 1);
    rejected_client.set_peer_ocsp_response_validator([](tls_session*, const binary_t&) -> return_t { return errorcode_t::bad_format; });
    pos = 0;
    auto rejected = tls_handshake::read(&rejected_client, from_server, rejected_wire.data(), rejected_wire.size(), pos);
    _test_case.assert(nullptr == rejected, __FUNCTION__, "reject a response when the application validator fails");
    bool found_status_alert = false;
    rejected_client.get_alert(
        from_server,
        [&](tls_alertlevel_t level, tls_alertdesc_t desc) {
            found_status_alert = (tls_alertlevel_t::fatal == level) && (tls_alertdesc_t::bad_certificate_status_response == desc);
        },
        session_alert_peek);
    _test_case.assert(found_status_alert, __FUNCTION__, "send fatal bad_certificate_status_response when validation fails");
}

void testcase_gpt_negotiation_status() {
    test_tls_collections_release_rejected_objects();
    test_tls_builder_sticky_errors_block_direct_build();
    test_tls_extensions_merge_preserves_builder_errors();
    test_tls_composer_handshake_send_failure();
    test_tls_composer_handshake_wait_timeout();
    test_tls_composer_stops_when_fatal_arrives_with_stale_server_flight_status();
    test_tls_clienthello_ocsp_request_requires_validator_opt_in();
    test_tls12_serverhello_ocsp_acknowledges_only_offered_request();
    test_tls12_certificate_status_codec_and_validator();
    test_tls13_certificate_entry_status_request_codec_and_validator();
    test_tls_session_status_wait_requires_complete_mask();
#if defined DEBUG
    test_tls_session_status_wait_notifies_after_elapsed_threshold();
#endif
    test_tls_session_status_wait_uses_one_deadline();
    test_tls13_fatal_terminal_precedes_matching_handshake_status();
    test_tls13_fatal_reset_wakes_status_waiter();
    test_tls_session_status_update_apis();
    test_tls_session_status_hook_propagates_error();
}
