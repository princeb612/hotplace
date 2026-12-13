/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_offer_modes.cpp
 * @author GPT
 * @desc   TLS 1.3 PSK offer fallback, key-exchange modes, and SNI binding.
 */

#include <algorithm>
#include <chrono>

#include "testcase_gpt_common.hpp"

static void test_tls13_client_falls_back_when_server_declines_psk() {
    // Scenario under test: TLS 1.3 client discards the offered PSK when the server declines resumption.
    // Action: prepare the ClientHello binder transcript hash.
    // Expected: decline PSK resumption when the ticket identity is unknown.
    _test_case.begin("TLS 1.3 client discards the offered PSK when the server declines resumption");

    uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    tls13_resumption_ticket ticket;
    ticket.identity = {0xb1, 0x01};
    ticket.nonce = {0x00, 0x01};
    ticket.psk = binary_t(32, 0x31);
    ticket.lifetime = 3600;
    ticket.age_add = 0x10203040;
    ticket.timestamp = now_ms - 10;
    ticket.cipher_suite = 0x1301;

    auto configure = [](tls_session& session) {
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        session.get_keyvalue().set(session_tls_version, tls1_3);
        session.get_keyvalue().set(session_handshake_finished, 1);
        session.update_session_status(session_status_server_finished);
        session.update_session_status(session_status_client_finished);
        session.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
        session.get_session_info(from_server).set_status(tls_handshake_type_t::finished);

        openssl_digest digest;
        binary_t empty;
        binary_t empty_hash;
        return_t ret = digest.digest("sha256", empty, empty_hash);
        _test_case.test(ret, __FUNCTION__, "prepare the ClientHello binder transcript hash");
        protection.get_secrets().assign(tls_secret_t::empty_hash, empty_hash);
    };

    tls_session client;
    configure(client);
    client.get_tls_protection().set_cipher_suite(0);
    client.store_resumption_ticket(ticket);

    tls_handshake* client_hello = nullptr;
    return_t ret = tls_composer::construct_client_hello(&client_hello, &client, [](tls_handshake* handshake, tls_direction_t) -> return_t {
        handshake->get_extensions().add(tls_extension_type_t::pre_shared_key, from_client, handshake, nullptr);
        return errorcode_t::success;
    });
    _test_case.test(ret, __FUNCTION__, "construct a ClientHello offering the cached ticket");
    if ((errorcode_t::success != ret) || (nullptr == client_hello)) {
        return;
    }

    tls_record_handshake client_record(&client);
    client_record << client_hello;
    binary_t client_hello_wire;
    ret = client_record.write(from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "serialize the ClientHello with its PSK binder");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session server;
    configure(server);
    // This server has no matching ticket and must continue with a full handshake.
    tls_records client_hello_records;
    ret = client_hello_records.read(&server, from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "ignore the unknown ticket identity and continue ClientHello processing");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(tls_flow_t::one_rtt == server.get_tls_protection().get_flow(), __FUNCTION__, "decline PSK resumption when the ticket identity is unknown");

    tls_handshake* server_hello = nullptr;
    ret = tls_composer::construct_server_hello(&server_hello, &server, nullptr);
    _test_case.test(ret, __FUNCTION__, "construct a full-handshake ServerHello without a PSK selection");
    if ((errorcode_t::success != ret) || (nullptr == server_hello)) {
        if (nullptr != server_hello) {
            server_hello->release();
        }
        return;
    }
    _test_case.assert(nullptr == server_hello->get_extensions().get(tls_extension_type_t::pre_shared_key), __FUNCTION__,
                      "omit ServerHello pre_shared_key when the server declines the ticket");

    binary_t server_hello_wire;
    ret = server_hello->write(from_server, server_hello_wire);
    _test_case.test(ret, __FUNCTION__, "serialize the full-handshake ServerHello");
    // Match the record-layer post-write boundary for this direct handshake write.
    server.run_scheduled(from_server);
    server_hello->release();
    if (errorcode_t::success != ret) {
        return;
    }

    client.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    tls_handshake_server_hello server_hello_reader(&client);
    size_t server_hello_pos = 0;
    ret = server_hello_reader.read(from_server, server_hello_wire.data(), server_hello_wire.size(), server_hello_pos);
    _test_case.test(ret, __FUNCTION__, "accept the ServerHello that declines PSK resumption");
    auto& client_protection = client.get_tls_protection();
    auto& server_protection = server.get_tls_protection();
    auto& client_secrets = client_protection.get_secrets();
    auto& server_secrets = server_protection.get_secrets();
    _test_case.assert(tls_flow_t::one_rtt == client_protection.get_flow(), __FUNCTION__, "switch the client to the full-handshake key schedule");
    _test_case.assert(client_secrets.get(tls_secret_t::resumption_early).empty(), __FUNCTION__,
                      "discard the cached PSK early secret before deriving handshake traffic keys");
    _test_case.assert(server_secrets.get(tls_secret_t::resumption_early).empty(), __FUNCTION__, "keep the server's key schedule free of an unselected PSK");
    _test_case.assert(
        !client_secrets.get(tls_secret_t::early_secret).empty() && client_secrets.get(tls_secret_t::early_secret) == server_secrets.get(tls_secret_t::early_secret),
        __FUNCTION__, "derive the same zero-PSK early secret at both endpoints");
    _test_case.assert(!client_secrets.get(tls_secret_t::handshake).empty() && client_secrets.get(tls_secret_t::handshake) == server_secrets.get(tls_secret_t::handshake),
                      __FUNCTION__, "derive matching full-handshake secrets from the negotiated (EC)DHE input");
    _test_case.assert(server_hello_wire.size() == server_hello_pos, __FUNCTION__, "consume the complete ServerHello");
}

static void test_tls13_psk_ke_serverhello_roundtrip() {
    // Scenario under test: TLS 1.3 psk_ke ServerHello, key schedule, and 0-RTT acceptance.
    // Action: prepare a client with one SHA-256 resumption ticket.
    // Expected: record the serialized ClientHello early_data offer.
    _test_case.begin("TLS 1.3 psk_ke ServerHello, key schedule, and 0-RTT acceptance");

    uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    tls13_resumption_ticket ticket;
    ticket.identity = {0xc1, 0x01};
    ticket.nonce = {0x00, 0x01};
    ticket.psk = binary_t(32, 0x41);
    ticket.lifetime = 3600;
    ticket.age_add = 0x10203040;
    ticket.timestamp = now_ms - 20;
    ticket.cipher_suite = 0x1301;
    ticket.version = static_cast<uint16>(tls1_3);
    ticket.max_early_data_size = 4096;

    auto configure = [&](tls_session& session) -> return_t {
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        session.get_keyvalue().set(session_tls_version, tls1_3);
        session.get_keyvalue().set(session_handshake_finished, 1);
        session.update_session_status(session_status_server_finished);
        session.update_session_status(session_status_client_finished);
        session.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
        session.get_session_info(from_server).set_status(tls_handshake_type_t::finished);
        session.store_resumption_ticket(ticket);

        openssl_digest digest;
        binary_t empty;
        binary_t empty_hash;
        return_t digest_ret = digest.digest("sha256", empty, empty_hash);
        if (errorcode_t::success == digest_ret) {
            protection.get_secrets().assign(tls_secret_t::empty_hash, empty_hash);
        }
        return digest_ret;
    };

    tls_session client;
    return_t ret = configure(client);
    _test_case.test(ret, __FUNCTION__, "prepare a client with one SHA-256 resumption ticket");
    if (errorcode_t::success != ret) {
        return;
    }

    auto client_hello = new tls_handshake_client_hello(&client);
    client_hello->add_ciphersuite(0x1301);
    auto versions = new tls_extension_client_supported_versions(client_hello);
    versions->add(tls1_3);
    client_hello->get_extensions().add(versions);
    auto modes = new tls_extension_psk_key_exchange_modes(client_hello);
    modes->add(0);  // psk_ke only
    client_hello->get_extensions().add(modes);
    client_hello->get_extensions().add(new tls_extension_early_data(client_hello));
    client_hello->get_extensions().add(tls_extension_type_t::pre_shared_key, from_client, client_hello, nullptr);

    tls_record_handshake client_record(&client);
    client_record << client_hello;
    binary_t client_hello_wire;
    ret = client_record.write(from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "serialize a ClientHello offering psk_ke and early_data");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == client.get_session_info(from_server).get_keyvalue().get(session_early_data_offered), __FUNCTION__,
                      "record the serialized ClientHello early_data offer");
    _test_case.assert(4096 == client.get_session_info(from_server).get_keyvalue().get(session_early_data_limit), __FUNCTION__,
                      "bind the client 0-RTT limit to the first PSK ticket");
    tls_session server;
    ret = configure(server);
    _test_case.test(ret, __FUNCTION__, "prepare a server with the matching resumption ticket");
    if (errorcode_t::success != ret) {
        return;
    }
    // The rejected-ciphertext budget is server policy, independent of the
    // ticket's plaintext max_early_data_size.
    server.set_early_data_discard_limit(8192);

    tls_records records;
    ret = records.read(&server, from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "parse ClientHello, record the early_data offer, and verify its PSK binder");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == server.get_session_info(from_server).get_keyvalue().get(session_early_data_offered), __FUNCTION__,
                      "record the peer's early_data offer before EncryptedExtensions");
    _test_case.assert(4096 == server.get_session_info(from_server).get_keyvalue().get(session_early_data_limit), __FUNCTION__,
                      "derive the server 0-RTT limit from the selected identity-zero ticket");
    _test_case.assert(8192 == server.get_session_info(from_server).get_keyvalue().get(session_early_data_discard_limit), __FUNCTION__,
                      "retain the independently configured ciphertext discard bound");
    tls_handshake* server_hello = nullptr;
    ret = tls_composer::construct_server_hello(&server_hello, &server, nullptr);
    _test_case.test(ret, __FUNCTION__, "compose ServerHello for a psk_ke-only offer");
    if ((errorcode_t::success != ret) || (nullptr == server_hello)) {
        if (nullptr != server_hello) {
            server_hello->release();
        }
        return;
    }

    _test_case.assert(nullptr == server_hello->get_extensions().get(tls_extension_type_t::key_share), __FUNCTION__, "omit ServerHello key_share when psk_ke is selected");
    _test_case.assert(nullptr != server_hello->get_extensions().get(tls_extension_type_t::pre_shared_key), __FUNCTION__,
                      "acknowledge the selected PSK identity in ServerHello");
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_key_exchange_mode), __FUNCTION__, "retain the selected psk_ke mode for the server key schedule");

    binary_t server_hello_wire;
    ret = server_hello->write(from_server, server_hello_wire);
    _test_case.test(ret, __FUNCTION__, "serialize the psk_ke ServerHello and derive handshake traffic secrets");
    // Match the record-layer post-write boundary for this direct handshake write.
    server.run_scheduled(from_server);
    server_hello->release();
    if (errorcode_t::success != ret) {
        return;
    }

    const binary_t& server_shared_secret = server.get_tls_protection().get_secrets().get(tls_secret_t::shared_secret);
    _test_case.assert(binary_t(32, 0) == server_shared_secret, __FUNCTION__, "use Hash.length zero bytes as the absent (EC)DHE input");

    client.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    tls_handshake_server_hello server_hello_reader(&client);
    size_t server_hello_pos = 0;
    ret = server_hello_reader.read(from_server, server_hello_wire.data(), server_hello_wire.size(), server_hello_pos);
    _test_case.test(ret, __FUNCTION__, "accept the psk_ke ServerHello without key_share");
    _test_case.assert(server_hello_wire.size() == server_hello_pos, __FUNCTION__, "consume the complete psk_ke ServerHello");
    _test_case.assert(0 == client.get_keyvalue().get(session_server_psk_key_exchange_mode), __FUNCTION__, "record the selected psk_ke mode on the client");

    const auto& client_shared_secret = client.get_tls_protection().get_secrets().get(tls_secret_t::shared_secret);
    _test_case.assert(server_shared_secret == client_shared_secret, __FUNCTION__, "derive the same zero (EC)DHE input on both peers");
    _test_case.assert(
        server.get_tls_protection().get_secrets().get(tls_secret_t::c_hs_traffic) == client.get_tls_protection().get_secrets().get(tls_secret_t::c_hs_traffic),
        __FUNCTION__, "derive matching client handshake traffic secrets");
    _test_case.assert(
        server.get_tls_protection().get_secrets().get(tls_secret_t::s_hs_traffic) == client.get_tls_protection().get_secrets().get(tls_secret_t::s_hs_traffic),
        __FUNCTION__, "derive matching server handshake traffic secrets");
    _test_case.assert(tls_flow_t::zero_rtt == server.get_tls_protection().get_flow(), __FUNCTION__,
                      "retain the early traffic flow while the server decides whether to accept 0-RTT");
    _test_case.assert(tls_flow_t::zero_rtt == client.get_tls_protection().get_flow(), __FUNCTION__, "retain the client early traffic flow until EncryptedExtensions");
    _test_case.assert(server.get_session_info(from_client).apply_protection(), __FUNCTION__, "activate server-side early traffic decryption after ServerHello");
    _test_case.assert(client.get_session_info(from_client).apply_protection(), __FUNCTION__, "activate client-side early traffic protection after ServerHello");

    tls_handshake_encrypted_extensions server_ee(&server);
    server_ee.get_extensions().add(new tls_extension_early_data(&server_ee));
    binary_t server_ee_wire;
    ret = server_ee.write(from_server, server_ee_wire);
    _test_case.test(ret, __FUNCTION__, "accept early data in EncryptedExtensions when the selected ticket matches");
    _test_case.assert(1 == server.get_session_info(from_server).get_keyvalue().get(session_early_data_accepted), __FUNCTION__,
                      "record server acceptance only after serializing the early_data extension");
    _test_case.assert(tls_flow_t::zero_rtt == server.get_tls_protection().get_flow(), __FUNCTION__, "keep early traffic keys active after server acceptance");

    tls_handshake_encrypted_extensions client_ee(&client);
    size_t client_ee_pos = 0;
    ret = client_ee.read(from_server, server_ee_wire.data(), server_ee_wire.size(), client_ee_pos);
    _test_case.test(ret, __FUNCTION__, "validate server early-data acceptance against the selected PSK ticket");
    _test_case.assert(server_ee_wire.size() == client_ee_pos, __FUNCTION__, "consume the complete EncryptedExtensions message");
    _test_case.assert(1 == client.get_session_info(from_server).get_keyvalue().get(session_early_data_accepted), __FUNCTION__,
                      "record validated client acceptance of 0-RTT");
    _test_case.assert(tls_flow_t::zero_rtt == client.get_tls_protection().get_flow(), __FUNCTION__, "keep client early traffic keys active after valid acceptance");
}

static void test_tls13_psk_offer_requires_key_exchange_modes() {
    // Scenario under test: a TLS 1.3 PSK offer requires psk_key_exchange_modes and a final pre_shared_key extension.
    // Action: remove the modes extension and then place it after pre_shared_key in separate ClientHello fixtures.
    // Expected: reject the missing modes extension with missing_extension and the invalid extension order with illegal_parameter.
    _test_case.begin("TLS 1.3 PSK offer requires psk_key_exchange_modes");

    tls_session client;
    client.set_type(session_type_t::tls);
    binary_t wire;
    return_t ret = test_client_supportedversion_clienthello(&client, tls1_2, tls1_3, wire);
    _test_case.test(ret, __FUNCTION__, "construct a TLS 1.3-capable ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    // Remove the composer-generated psk_key_exchange_modes extension, then
    // append a structurally valid PSK extension as the final ClientHello
    // extension. The server has no matching ticket, so binder verification
    // is not the subject of this test.
    size_t pos = 9 + 2 + 32;
    if (pos >= wire.size()) {
        _test_case.assert(false, __FUNCTION__, "locate ClientHello session ID");
        return;
    }
    uint8 session_id_len = wire[pos++];
    pos += session_id_len;
    if (pos + 2 > wire.size()) {
        _test_case.assert(false, __FUNCTION__, "locate ClientHello cipher suites");
        return;
    }
    uint16 cipher_suites_len = test_read_u16(wire, pos);
    pos += 2 + cipher_suites_len;
    if (pos >= wire.size()) {
        _test_case.assert(false, __FUNCTION__, "locate ClientHello compression methods");
        return;
    }
    uint8 compression_methods_len = wire[pos++];
    pos += compression_methods_len;
    if (pos + 2 > wire.size()) {
        _test_case.assert(false, __FUNCTION__, "locate ClientHello extensions length");
        return;
    }

    size_t extensions_length_pos = pos;
    uint16 extensions_length = test_read_u16(wire, pos);
    pos += 2;
    size_t extension_pos = pos;
    size_t extensions_end = extension_pos + extensions_length;
    if (extensions_end != wire.size()) {
        _test_case.assert(false, __FUNCTION__, "validate ClientHello extension boundary");
        return;
    }

    bool removed_modes = false;
    while (extension_pos + 4 <= extensions_end) {
        uint16 extension_type = test_read_u16(wire, extension_pos);
        uint16 extension_size = test_read_u16(wire, extension_pos + 2);
        size_t extension_end = extension_pos + 4 + extension_size;
        if (extension_end > extensions_end) {
            _test_case.assert(false, __FUNCTION__, "validate extension length while locating PSK modes");
            return;
        }
        if (static_cast<uint16>(tls_extension_type_t::psk_key_exchange_modes) == extension_type) {
            size_t removed_size = 4 + extension_size;
            binary_stream rewritten;
            rewritten.set_endian(true)
                .append(wire.data(), 3)
                .append(static_cast<uint16>(test_read_u16(wire, 3) - removed_size))
                .append(wire.data() + 5, 1)
                .append24(test_read_u24(wire, 6) - static_cast<uint32>(removed_size))
                .append(wire.data() + 9, extensions_length_pos - 9)
                .append(static_cast<uint16>(extensions_length - removed_size))
                .append(wire.data() + extensions_length_pos + 2, extension_pos - (extensions_length_pos + 2))
                .append(wire.data() + extension_end, wire.size() - extension_end);
            wire = rewritten.get();
            removed_modes = true;
            break;
        }
        extension_pos = extension_end;
    }
    _test_case.assert(removed_modes, __FUNCTION__, "remove psk_key_exchange_modes from ClientHello");
    if (!removed_modes) {
        return;
    }

    binary_stream psk_extension_builder;
    psk_extension_builder
        .append(binary_t{
            0x00, 0x29, 0x00, 0x2c,  // pre_shared_key extension header
            0x00, 0x07,              // identities vector length
            0x00, 0x01, 0xaa,        // one-byte identity
            0x00, 0x00, 0x00, 0x00,  // obfuscated_ticket_age
            0x00, 0x21,              // binders vector length
            0x20                     // binder length
        })
        .append_n(32, 0x00);
    const binary_t& psk_extension = psk_extension_builder.get();
    binary_stream with_psk;
    with_psk.set_endian(true)
        .append(wire.data(), 3)
        .append(static_cast<uint16>(test_read_u16(wire, 3) + psk_extension.size()))
        .append(wire.data() + 5, 1)
        .append24(test_read_u24(wire, 6) + static_cast<uint32>(psk_extension.size()))
        .append(wire.data() + 9, extensions_length_pos - 9)
        .append(static_cast<uint16>(test_read_u16(wire, extensions_length_pos) + psk_extension.size()))
        .append(wire.data() + extensions_length_pos + 2, wire.size() - (extensions_length_pos + 2))
        .append(psk_extension);
    wire = with_psk.get();

    tls_session server;
    server.set_type(session_type_t::tls);
    tls_records records;
    ret = records.read(&server, from_client, wire);
    _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject a PSK offer without psk_key_exchange_modes");

    size_t missing_extension_alerts = test_count_fatal_alert(server, from_client, tls_alertdesc_t::missing_extension);
    _test_case.assert(1 == missing_extension_alerts, __FUNCTION__, "send fatal missing_extension for the omitted PSK modes extension");

    // RFC 8446 4.2.11 also requires pre_shared_key to be the final
    // ClientHello extension. Put psk_key_exchange_modes after it and verify
    // that the server rejects the ordering before processing the PSK binder.
    binary_t reordered_wire = wire;
    const binary_t trailing_modes = {0x00, 0x2d, 0x00, 0x02, 0x01, 0x01};
    binary_stream reordered_builder;
    reordered_builder.set_endian(true)
        .append(reordered_wire.data(), 3)
        .append(static_cast<uint16>(test_read_u16(reordered_wire, 3) + trailing_modes.size()))
        .append(reordered_wire.data() + 5, 1)
        .append24(test_read_u24(reordered_wire, 6) + static_cast<uint32>(trailing_modes.size()))
        .append(reordered_wire.data() + 9, extensions_length_pos - 9)
        .append(static_cast<uint16>(test_read_u16(reordered_wire, extensions_length_pos) + trailing_modes.size()))
        .append(reordered_wire.data() + extensions_length_pos + 2, reordered_wire.size() - (extensions_length_pos + 2))
        .append(trailing_modes);
    reordered_wire = reordered_builder.get();

    tls_session reordered_server;
    reordered_server.set_type(session_type_t::tls);
    tls_records reordered_records;
    ret = reordered_records.read(&reordered_server, from_client, reordered_wire);
    _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject pre_shared_key when another extension follows it");

    size_t illegal_parameter_alerts = test_count_fatal_alert(reordered_server, from_client, tls_alertdesc_t::illegal_parameter);
    _test_case.assert(1 == illegal_parameter_alerts, __FUNCTION__, "send fatal illegal_parameter when pre_shared_key is not the final extension");
}

static void test_tls13_psk_key_exchange_modes_vector() {
    // Scenario under test: TLS 1.3 PSK key exchange modes vector boundaries.
    // Action: read the psk_ke and psk_dhe_ke modes.
    // Expected: reject an empty, truncated, or trailing PSK modes vector.
    _test_case.begin("TLS 1.3 PSK key exchange modes vector boundaries");

    tls_session session;
    session.set_type(session_type_t::tls);
    tls_handshake_client_hello client_hello(&session);

    const std::array<binary_t, 4> malformed = {
        binary_t{0x00, 0x2d, 0x00, 0x00},                    // empty extension body
        binary_t{0x00, 0x2d, 0x00, 0x01, 0x00},              // empty modes vector
        binary_t{0x00, 0x2d, 0x00, 0x02, 0x02, 0x00},        // declared vector exceeds body
        binary_t{0x00, 0x2d, 0x00, 0x03, 0x01, 0x00, 0x01},  // trailing byte beyond vector
    };
    for (const auto& wire : malformed) {
        tls_extension_psk_key_exchange_modes extension(&client_hello);
        size_t pos = 0;
        return_t ret = extension.read(from_client, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject an empty, truncated, or trailing PSK modes vector");
    }

    {
        tls_extension_psk_key_exchange_modes extension(&client_hello);
        binary_t wire;
        return_t ret = extension.write(from_client, wire);
        _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "do not serialize an empty PSK modes vector");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no malformed PSK modes extension");
    }

    {
        const binary_t wire = {0x00, 0x2d, 0x00, 0x03, 0x02, 0x00, 0x01};
        tls_extension_psk_key_exchange_modes extension(&client_hello);
        size_t pos = 0;
        return_t ret = extension.read(from_client, wire.data(), wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "read the psk_ke and psk_dhe_ke modes");
        if (errorcode_t::success == ret) {
            _test_case.assert(wire.size() == pos, __FUNCTION__, "consume the complete PSK modes extension");
            _test_case.assert(0x03 == extension.get_modes(), __FUNCTION__, "retain both recognized PSK key exchange modes");
        }
    }

    {
        binary_stream wire_builder;
        wire_builder.append(binary_t{0x00, 0x2d, 0x01, 0x00, 0xff}).append_n(255, 0x01);
        const binary_t& wire = wire_builder.get();
        tls_extension_psk_key_exchange_modes extension(&client_hello);
        size_t pos = 0;
        return_t ret = extension.read(from_client, wire.data(), wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "accept the maximum 255-entry PSK modes vector");
        if (errorcode_t::success == ret) {
            _test_case.assert(wire.size() == pos, __FUNCTION__, "consume all 255 PSK mode entries");
        }
    }

    {
        tls_extension_psk_key_exchange_modes extension(&client_hello);
        for (uint16 i = 0; i < 256; ++i) {
            extension.add(1);
        }
        binary_t wire;
        return_t ret = extension.write(from_client, wire);
        _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject serialization of more than 255 PSK modes");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no oversized PSK modes extension");
    }
}

static void test_tls13_psk_key_exchange_modes_message_scope() {
    // Scenario under test: TLS 1.3 PSK key exchange modes are ClientHello-only.
    // Action: place psk_key_exchange_modes in EncryptedExtensions and parse it on the receiving endpoint.
    // Expected: reject psk_key_exchange_modes received in EncryptedExtensions.
    _test_case.begin("TLS 1.3 PSK key exchange modes are ClientHello-only");

    {
        tls_session receiver;
        receiver.set_type(session_type_t::tls);
        tls_handshake_encrypted_extensions encrypted_extensions(&receiver);
        tls_extension_psk_key_exchange_modes extension(&encrypted_extensions);
        const binary_t wire = {0x00, 0x2d, 0x00, 0x02, 0x01, 0x01};
        size_t pos = 0;
        return_t ret = extension.read(from_server, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject psk_key_exchange_modes received in EncryptedExtensions");
        size_t illegal_parameter_count = test_count_fatal_alert(receiver, from_server, tls_alertdesc_t::illegal_parameter);
        _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "report one fatal illegal_parameter for the misplaced extension");
    }

    {
        tls_session sender;
        sender.set_type(session_type_t::tls);
        tls_handshake_encrypted_extensions encrypted_extensions(&sender);
        tls_extension_psk_key_exchange_modes extension(&encrypted_extensions);
        extension.add(1);
        binary_t wire;
        return_t ret = extension.write(from_server, wire);
        _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "do not serialize psk_key_exchange_modes in server EncryptedExtensions");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no forbidden PSK modes extension");
    }

    {
        tls_session receiver;
        receiver.set_type(session_type_t::tls);
        auto& protection = receiver.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        receiver.update_session_status(session_status_client_hello);
        receiver.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);

        binary_stream body_stream;
        body_stream.set_endian(true)
            .append(static_cast<uint16>(0x0303))  // legacy_version
            .append(binary_t(32, 0x00))           // random
            .append(static_cast<uint8>(0x00))     // legacy_session_id_echo length
            .append(static_cast<uint16>(0x1301))  // cipher_suite
            .append(static_cast<uint8>(0x00))     // legacy_compression_method
            .append(static_cast<uint16>(0x000c))  // extensions length
            .append(static_cast<uint16>(0x002b))  // supported_versions
            .append(static_cast<uint16>(0x0002))
            .append(static_cast<uint16>(0x0304))  // TLS 1.3
            .append(static_cast<uint16>(0x002d))  // forbidden psk_key_exchange_modes
            .append(static_cast<uint16>(0x0002))
            .append(static_cast<uint8>(0x01))
            .append(static_cast<uint8>(0x01));
        binary_t body = body_stream.get();
        uint32 body_size = t_narrow_cast(body.size());

        binary_stream wire_stream;
        wire_stream.set_endian(true).append(static_cast<uint8>(tls_handshake_type_t::server_hello)).append24(body_size).append(body);
        binary_t wire = wire_stream.get();

        tls_handshake_server_hello server_hello(&receiver);
        size_t pos = 0;
        return_t ret = server_hello.read(from_server, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__,
                          "reject psk_key_exchange_modes received in a TLS 1.3 ServerHello through the generic extension-context guard");
        size_t illegal_parameter_count = test_count_fatal_alert(receiver, from_server, tls_alertdesc_t::illegal_parameter);
        _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "report exactly one fatal illegal_parameter for psk_key_exchange_modes in ServerHello");
        _test_case.assert(0 == receiver.get_session_status(), __FUNCTION__, "reset handshake status after the forbidden ServerHello extension");
    }
}

static void test_tls13_psk_ticket_sni_binding() {
    // Scenario under test: TLS 1.3 cached PSKs are bound to their original SNI.
    // Action: prepare the ClientHello binder transcript hash.
    // Expected: omit a ticket issued for a different server name.
    _test_case.begin("TLS 1.3 cached PSKs are bound to their original SNI");

    uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    tls13_resumption_ticket matching;
    matching.identity = {0xb1, 0x01};
    matching.server_name = {'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm'};
    matching.psk = binary_t(32, 0x41);
    matching.lifetime = 3600;
    matching.timestamp = now_ms - 10;
    matching.version = static_cast<uint16>(tls1_3);
    matching.cipher_suite = 0x1301;

    tls13_resumption_ticket different;
    different.identity = {0xb2, 0x02};
    different.server_name = {'o', 't', 'h', 'e', 'r', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e'};
    different.psk = binary_t(32, 0x42);
    different.lifetime = 3600;
    different.timestamp = now_ms - 10;
    different.version = static_cast<uint16>(tls1_3);
    different.cipher_suite = 0x1301;

    auto configure = [&](tls_session& session) {
        session.set_type(session_type_t::tls);
        session.get_tls_protection().set_tls_version(tls1_3);
        session.get_tls_protection().set_cipher_suite(0x1301);
        session.get_keyvalue().set(session_tls_version, tls1_3);
        session.set_client_server_name({'E', 'X', 'A', 'M', 'P', 'L', 'E', '.', 'C', 'O', 'M'});

        openssl_digest digest;
        binary_t empty;
        binary_t empty_hash;
        return_t digest_ret = digest.digest("sha256", empty, empty_hash);
        _test_case.test(digest_ret, __FUNCTION__, "prepare the ClientHello binder transcript hash");
        session.get_tls_protection().get_secrets().assign(tls_secret_t::empty_hash, empty_hash);
    };

    {
        tls_session client;
        configure(client);
        client.store_resumption_ticket(matching);
        client.store_resumption_ticket(different);

        tls_handshake_client_hello hello(&client);
        hello.add_ciphersuite(0x1301);
        tls_extension_client_psk psk(&hello);
        binary_t wire;
        return_t ret = psk.write(from_client, wire);
        _test_case.test(ret, __FUNCTION__, "serialize only tickets associated with the current SNI");
        if (errorcode_t::success == ret) {
            _test_case.assert(1 == psk.get_identity_count(), __FUNCTION__, "omit a ticket issued for a different server name");
            auto offered = client.get_offered_resumption_tickets();
            _test_case.assert((offered.size() == 1) && (offered.front().identity == matching.identity), __FUNCTION__,
                              "retain only the matching SNI ticket in ClientHello identity order");
        }
    }

    {
        tls_session client;
        configure(client);
        client.store_resumption_ticket(different);
        tls_handshake_client_hello hello(&client);
        hello.add_ciphersuite(0x1301);
        tls_extension_client_psk psk(&hello);
        binary_t wire;
        return_t ret = psk.write(from_client, wire);
        _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "decline resumption when no ticket matches the current SNI");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no PSK extension for a different server name");
    }
}

void testcase_gpt_psk_offer_modes_and_fallback() {
    test_tls13_client_falls_back_when_server_declines_psk();
    test_tls13_psk_ke_serverhello_roundtrip();
    test_tls13_psk_offer_requires_key_exchange_modes();
    test_tls13_psk_key_exchange_modes_vector();
    test_tls13_psk_key_exchange_modes_message_scope();
    test_tls13_psk_ticket_sni_binding();
}
