/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_common.cpp
 * @author GPT
 * @desc   Shared helper implementations for testcase_gpt groups.
 */

#include "testcase_gpt_common.hpp"

#include <utility>

bool test_get_hello_extensions_offset(const binary_t& message, uint8 handshake_type, size_t& extension_offset, bool& field_present) {
    field_present = false;
    if ((message.size() < 9) || (0x16 != message[0]) || (handshake_type != message[5]) || (test_read_u16(message, 3) != message.size() - 5) ||
        (test_read_u24(message, 6) != message.size() - 9)) {
        return false;
    }

    const size_t handshake_end = message.size();
    size_t pos = 9 + 2 + 32;
    if (pos >= handshake_end) {
        return false;
    }
    size_t session_id_length = message[pos++];
    if (session_id_length > handshake_end - pos) {
        return false;
    }
    pos += session_id_length;

    if (0x01 == handshake_type) {
        if (handshake_end - pos < sizeof(uint16)) {
            return false;
        }
        size_t cipher_suites_length = test_read_u16(message, pos);
        pos += sizeof(uint16);
        if (cipher_suites_length > handshake_end - pos) {
            return false;
        }
        pos += cipher_suites_length;
        if (pos >= handshake_end) {
            return false;
        }
        size_t compression_methods_length = message[pos++];
        if (compression_methods_length > handshake_end - pos) {
            return false;
        }
        pos += compression_methods_length;
    } else if (0x02 == handshake_type) {
        if (handshake_end - pos < 3) {
            return false;
        }
        pos += 3;  // cipher_suite and compression_method
    } else {
        return false;
    }

    extension_offset = pos;
    if (pos == handshake_end) {
        return true;  // optional field is absent
    }
    if (handshake_end - pos < sizeof(uint16)) {
        return false;
    }
    field_present = true;
    return true;
}

bool test_replace_wire_bytes(binary_t& wire, size_t offset, const binary_t& replacement) {
    if ((offset > wire.size()) || (replacement.size() > wire.size() - offset)) {
        return false;
    }

    binary_stream rebuilt;
    rebuilt.set_endian(true).append(wire.data(), offset).append(replacement).append(wire.data() + offset + replacement.size(), wire.size() - offset - replacement.size());
    wire = rebuilt.get();
    return true;
}

bool test_insert_wire_bytes(binary_t& wire, size_t offset, const binary_t& insertion) {
    if (offset > wire.size()) {
        return false;
    }

    binary_stream rebuilt;
    rebuilt.set_endian(true).append(wire.data(), offset).append(insertion).append(wire.data() + offset, wire.size() - offset);
    wire = rebuilt.get();
    return true;
}

test_tls_group_policy_guard::test_tls_group_policy_guard() : _unrestricted(false), _deny_all(false) {
    auto tlsadvisor = tls_advisor::get_instance();
    auto advisor = crypto_advisor::get_instance();
    bool has_group = false;
    bool all_groups_enabled = true;
    advisor->enum_tls_group([&](const hint_group_t* hint) {
        if ((nullptr != hint) && (nullptr != hint->name)) {
            has_group = true;
            const bool enabled = tlsadvisor->test_tls_group(hint->group);
            if (false == enabled) {
                all_groups_enabled = false;
            }
            if (enabled && (0 != (tls_flag_support & hint->flags))) {
                if (false == _groups.empty()) {
                    _groups += ":";
                }
                _groups += hint->name;
            }
        }
    });
    // Unrestricted policy permits every registered group, including groups this
    // build cannot implement. Preserve that policy instead of narrowing it to
    // the locally supported subset when the guard leaves scope.
    _unrestricted = has_group && all_groups_enabled;
    _deny_all = has_group && (false == all_groups_enabled) && _groups.empty();
}

test_tls_group_policy_guard::~test_tls_group_policy_guard() {
    auto tlsadvisor = tls_advisor::get_instance();
    return_t ignored = errorcode_t::success;
    if (_unrestricted) {
        ignored = tlsadvisor->set_default_tls_groups();
    } else if (_deny_all) {
        ignored = tlsadvisor->set_tls_group_policy(tls_group_policy_t::deny_all);
    } else if (_groups.empty()) {
        ignored = tlsadvisor->set_default_tls_groups();
    } else {
        ignored = tlsadvisor->set_tls_groups(_groups.c_str());
        if (errorcode_t::success == ignored) {
            ignored = tlsadvisor->set_tls_group_policy(tls_group_policy_t::restricted);
        }
    }
    (void)ignored;
}

return_t test_tls_group_policy_guard::reset() { return tls_advisor::get_instance()->set_default_tls_groups(); }

test_tls_cipher_suite_guard::test_tls_cipher_suite_guard() : _default(true) {
    auto tlsadvisor = tls_advisor::get_instance();
    bool has_suite = false;
    bool all_suites_enabled = true;
    tlsadvisor->enum_cipher_suites([&](const tls_cipher_suite_t* suite) {
        if (nullptr == suite) {
            return;
        }
        has_suite = true;
        const bool enabled = tlsadvisor->test_ciphersuite(suite->code);
        if (false == enabled) {
            all_suites_enabled = false;
        }
        if (enabled && (0 != (tls_flag_support & suite->flags))) {
            std::string name;
            if (nullptr != suite->name_iana) {
                name = suite->name_iana;
            } else {
                name = tlsadvisor->nameof_tls_cipher_suite(suite->code);
            }
            if (false == name.empty()) {
                if (false == _ciphersuites.empty()) {
                    _ciphersuites += ":";
                }
                _ciphersuites += name;
            }
        }
    });
    // A default empty allow-list permits every registered suite, including
    // entries this build does not implement. Do not turn a restricted
    // all-supported-suite list into the broader default policy on scope exit.
    _default = (false == has_suite) || all_suites_enabled;
}

test_tls_cipher_suite_guard::~test_tls_cipher_suite_guard() {
    auto tlsadvisor = tls_advisor::get_instance();
    const return_t ignored = _default ? tlsadvisor->set_default_ciphersuites() : tlsadvisor->set_ciphersuites(_ciphersuites.c_str());
    (void)ignored;
}

test_tls_certificate_key_scope::test_tls_certificate_key_scope(crypto_key& keys, const std::string& kid) : _keys(keys), _kid(kid) {
    _keys.for_each([&](const crypto_key_object* item, void*) -> void {
        if ((nullptr != item) && (item->get_desc().get_kid_str() == _kid)) {
            _saved.emplace_back(*item);
        }
    });
    _keys.erase(_kid);
}

test_tls_certificate_key_scope::~test_tls_certificate_key_scope() {
    _keys.erase(_kid);
    for (const auto& item : _saved) {
        const return_t ignored = _keys.add(item, true);
        (void)ignored;
    }
}

static bool test_install_tls13_identity(tls_session& session, const char* common_name, const char* private_kid, const char* public_kid) {
    EVP_PKEY_CTX_ptr keygen(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
    EVP_PKEY* generated_pkey = nullptr;
    const bool key_generated = (nullptr != keygen.get()) && (1 == EVP_PKEY_keygen_init(keygen.get())) && (1 == EVP_PKEY_CTX_set_rsa_keygen_bits(keygen.get(), 2048)) &&
                               (1 == EVP_PKEY_keygen(keygen.get(), &generated_pkey));
    EVP_PKEY_ptr pkey(generated_pkey);
    if (false == key_generated) {
        return false;
    }

    X509_ptr certificate(X509_new());
    bool certificate_created = (nullptr != certificate.get()) && (1 == X509_set_version(certificate.get(), 2)) &&
                               (1 == ASN1_INTEGER_set(X509_get_serialNumber(certificate.get()), 1)) &&
                               (nullptr != X509_gmtime_adj(X509_get_notBefore(certificate.get()), 0)) &&
                               (nullptr != X509_gmtime_adj(X509_get_notAfter(certificate.get()), 3600)) && (1 == X509_set_pubkey(certificate.get(), pkey.get()));
    X509_NAME* subject = certificate_created ? const_cast<X509_NAME*>(X509_get_subject_name(certificate.get())) : nullptr;
    certificate_created = certificate_created && (nullptr != subject) &&
                          (1 == X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(common_name), -1, -1, 0)) &&
                          (1 == X509_set_subject_name(certificate.get(), subject)) && (1 == X509_set_issuer_name(certificate.get(), subject)) &&
                          (1 < X509_sign(certificate.get(), pkey.get(), EVP_sha256()));
    if (false == certificate_created) {
        return false;
    }

    auto& keys = session.get_tls_protection().get_key();
    crypto_key_object private_key(pkey.get(), keydesc(private_kid));
    crypto_key_object public_certificate(pkey.get(), certificate.get(), keydesc(public_kid));
    pkey.reset();
    certificate.reset();

    return_t ret = keys.add(std::move(private_key), true);
    if (errorcode_t::success != ret) {
        return false;
    }

    ret = keys.add(std::move(public_certificate), true);
    return errorcode_t::success == ret;
}

bool test_install_tls13_client_identity(tls_session& session) {
    return test_install_tls13_identity(session, "PHA Client", KID_TLS_CLIENT_CERTIFICATE_PRIVATE, KID_TLS_CLIENT_CERTIFICATE_PUBLIC);
}

bool test_install_tls13_server_identity(tls_session& session) {
    return test_install_tls13_identity(session, "TLS Server", KID_TLS_SERVER_CERTIFICATE_PRIVATE, KID_TLS_SERVER_CERTIFICATE_PUBLIC);
}

testable_tls_handshake_certificate_verify::testable_tls_handshake_certificate_verify(tls_session* session) : tls_handshake_certificate_verify(session) {}

return_t testable_tls_handshake_certificate_verify::sign_for_test(const EVP_PKEY* pkey, tls_direction_t dir, tls_sigscheme_t& scheme, binary_t& signature) {
    return sign_certverify(pkey, dir, scheme, signature);
}

return_t testable_tls_handshake_certificate_verify::write_for_test(tls_direction_t dir, binary_t& body) { return do_write_body(dir, body); }

return_t testable_tls_handshake_certificate_verify::verify_for_test(const EVP_PKEY* pkey, tls_direction_t dir, tls_sigscheme_t scheme, const binary_t& signature) {
    return verify_certverify(pkey, dir, scheme, signature);
}

test_tls13_failing_client_hello::test_tls13_failing_client_hello(tls_session* session) : tls_handshake_client_hello(session), _preprocess_called(false) {}

bool test_tls13_failing_client_hello::preprocess_called() const { return _preprocess_called; }

return_t test_tls13_failing_client_hello::do_preprocess(tls_direction_t, tls_io_operation_t opdir) {
    _preprocess_called = true;
    return errorcode_t::unexpected;
}

test_tls13_server_hello_phase_probe::test_tls13_server_hello_phase_probe(tls_session* session) : tls_handshake_server_hello(session) {}

return_t test_tls13_server_hello_phase_probe::validate_phase(tls_direction_t dir) { return do_preprocess(dir, tls_io_operation_t::read); }

test_tls13_server_hello_postprocess_probe::test_tls13_server_hello_postprocess_probe(tls_session* session) : tls_handshake_server_hello(session) {}

return_t test_tls13_server_hello_postprocess_probe::postprocess_read() {
    // do_postprocess consumes the already-decoded ServerHello state. The
    // four-byte buffer is sufficient here because this probe deliberately
    // leaves the encoded ServerHello body empty.
    byte_t stream[4] = {0, 0, 0, 0};
    return do_postprocess(from_server, tls_io_operation_t::read, stream, sizeof(stream));
}

return_t test_tls13_server_hello_postprocess_probe::postprocess_write() {
    // The same minimal buffer is sufficient for the synthetic HRR postprocess probe.
    byte_t stream[4] = {0, 0, 0, 0};
    return do_postprocess(from_server, tls_io_operation_t::write, stream, sizeof(stream));
}

test_tls13_server_hello_writer_probe::test_tls13_server_hello_writer_probe(tls_session* session) : tls_handshake_server_hello(session), _postprocessed(false) {}

bool test_tls13_server_hello_writer_probe::postprocessed() const { return _postprocessed; }

bool test_tls13_server_hello_writer_probe::serialized_body_valid() const {
    // The captured stream includes the four-byte Handshake header.
    if ((_serialized.size() < 50) || (_serialized[0] != (byte_t)tls_handshake_type_t::server_hello)) {
        return false;
    }
    uint32 handshake_size = test_read_u24(_serialized, 1);
    if (handshake_size != _serialized.size() - 4) {
        return false;
    }

    size_t pos = 4;
    if ((_serialized[pos++] != 0x03) || (_serialized[pos++] != 0x03)) {
        return false;
    }
    pos += 32;
    if (pos >= _serialized.size()) {
        return false;
    }
    uint8 session_id_size = _serialized[pos++];
    if (session_id_size > 32 || (pos + session_id_size + 5 > _serialized.size())) {
        return false;
    }
    pos += session_id_size;

    uint16 cipher_suite = test_read_u16(_serialized, pos);
    pos += 2;
    if ((cipher_suite != 0x1301) || (_serialized[pos++] != 0)) {
        return false;
    }

    uint16 extensions_size = test_read_u16(_serialized, pos);
    pos += 2;
    if (pos + extensions_size != _serialized.size()) {
        return false;
    }

    bool supported_versions_found = false;
    size_t extensions_end = pos + extensions_size;
    while (pos < extensions_end) {
        if (extensions_end - pos < 4) {
            return false;
        }
        uint16 extension_type = test_read_u16(_serialized, pos);
        uint16 extension_size = test_read_u16(_serialized, pos + 2);
        pos += 4;
        if (extension_size > extensions_end - pos) {
            return false;
        }
        if (extension_type == 0x002b) {
            if ((extension_size != 2) || (_serialized[pos] != 0x03) || (_serialized[pos + 1] != 0x04)) {
                return false;
            }
            supported_versions_found = true;
        }
        pos += extension_size;
    }
    return supported_versions_found;
}

return_t test_tls13_server_hello_writer_probe::do_postprocess(tls_direction_t, tls_io_operation_t, const byte_t* stream, size_t size) {
    _postprocessed = true;
    if (stream && size) {
        _serialized.assign(stream, stream + size);
    }
    auto session = get_session();
    session->get_session_info(from_client).set_status(tls_handshake_type_t::server_hello);
    session->get_session_info(from_server).set_status(tls_handshake_type_t::server_hello);
    session->update_session_status(session_status_server_hello);
    return errorcode_t::success;
}

return_t test_tls13_inner_plaintext_writer::write_inner_plaintext(tls_direction_t dir, const binary_t& plaintext, binary_t& record) {
    return do_write_header(dir, record, plaintext);
}

return_t test_tls_record_size_probe::read_record_header(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return do_read_header(dir, stream, size, pos);
}

return_t test_tls_record_size_probe::write_record_fragment(tls_direction_t dir, binary_t& record, const binary_t& fragment) {
    return do_write_header_internal(dir, record, fragment);
}

return_t test_tls_record_size_probe::write_inner_plaintext(tls_direction_t dir, const binary_t& plaintext, binary_t& record) {
    return do_write_header(dir, record, plaintext);
}

return_t test_tls_record_size_probe::validate_plaintext_size(tls_direction_t dir, size_t size) { return validate_record_size_limit(dir, size); }

return_t test_client_supportedversion_clienthello(tls_session* session, tls_version_t minspec, tls_version_t maxspec, binary_t& bin) {
    tls_handshake* handshake = nullptr;
    return_t ret = tls_composer::construct_client_hello(&handshake, session, nullptr, minspec, maxspec);
    if (errorcode_t::success != ret) {
        if (handshake) {
            handshake->release();
        }
        return ret;
    }

    tls_record_handshake record(session);
    record << handshake;
    return record.write(from_client, bin);
}

return_t test_client_supportedversion_serverhello(tls_session* session, tls_version_t minspec, tls_version_t maxspec, tls_version_t& server_version) {
    return_t ret = errorcode_t::success;
    uint16 server_cs = 0;

    auto& protection = session->get_tls_protection();
    ret = protection.negotiate(session, minspec, maxspec, server_cs, server_version);
    return ret;
}

uint16 test_read_u16(const binary_t& bin, size_t pos) {
    if ((pos > bin.size()) || (bin.size() - pos < sizeof(uint16))) {
        return 0;
    }
    return (static_cast<uint16>(bin[pos]) << 8) | static_cast<uint16>(bin[pos + 1]);
}

uint32 test_read_u24(const binary_t& bin, size_t pos) {
    if ((pos > bin.size()) || (bin.size() - pos < 3)) {
        return 0;
    }
    return (static_cast<uint32>(bin[pos]) << 16) | (static_cast<uint32>(bin[pos + 1]) << 8) | static_cast<uint32>(bin[pos + 2]);
}

bool test_parse_client_hello_view(const binary_t& message, test_tls_client_hello_view& view) {
    if ((message.size() < 9) || (0x16 != message[0]) || (0x01 != message[5])) {
        return false;
    }

    view = {};
    view.record_length = test_read_u16(message, 3);
    if ((view.record_length < 4) || (view.record_length > message.size() - 5)) {
        return false;
    }
    view.record_end = 5 + view.record_length;

    view.handshake_length = test_read_u24(message, 6);
    if (view.handshake_length > view.record_end - 9) {
        return false;
    }
    view.handshake_end = 9 + view.handshake_length;

    size_t pos = 9;
    if (view.handshake_end - pos < 2 + 32 + 1) {
        return false;
    }
    pos += 2 + 32;

    size_t session_id_length = message[pos++];
    if (session_id_length > view.handshake_end - pos) {
        return false;
    }
    pos += session_id_length;

    if (view.handshake_end - pos < 2) {
        return false;
    }
    size_t cipher_suites_length = test_read_u16(message, pos);
    pos += 2;
    if (cipher_suites_length > view.handshake_end - pos) {
        return false;
    }
    pos += cipher_suites_length;

    if (pos >= view.handshake_end) {
        return false;
    }
    size_t compression_methods_length = message[pos++];
    if (compression_methods_length > view.handshake_end - pos) {
        return false;
    }
    pos += compression_methods_length;

    if (view.handshake_end - pos < sizeof(uint16)) {
        return false;
    }
    view.extensions_length_offset = pos;
    view.extensions_length = test_read_u16(message, pos);
    view.extensions_begin = pos + sizeof(uint16);
    if (view.extensions_length > view.handshake_end - view.extensions_begin) {
        return false;
    }
    view.extensions_end = view.extensions_begin + view.extensions_length;
    return true;
}

bool test_find_tls_extension(const binary_t& message, size_t extensions_length_offset, size_t message_end, uint16 extension_type, test_tls_extension_view& view) {
    if ((message_end > message.size()) || (extensions_length_offset > message_end) || (message_end - extensions_length_offset < sizeof(uint16))) {
        return false;
    }

    view = {};
    view.extensions_length_offset = extensions_length_offset;
    view.extensions_length = test_read_u16(message, extensions_length_offset);

    size_t pos = extensions_length_offset + sizeof(uint16);
    if (view.extensions_length > message_end - pos) {
        return false;
    }
    size_t extensions_end = pos + view.extensions_length;

    while ((pos <= extensions_end) && (extensions_end - pos >= 4)) {
        uint16 candidate_type = test_read_u16(message, pos);
        size_t candidate_length = test_read_u16(message, pos + 2);
        size_t body_offset = pos + 4;
        if (candidate_length > extensions_end - body_offset) {
            return false;
        }

        if (extension_type == candidate_type) {
            view.extension_length_offset = pos + 2;
            view.extension_length = candidate_length;
            view.body_offset = body_offset;
            view.end_offset = body_offset + candidate_length;
            return true;
        }
        pos = body_offset + candidate_length;
    }
    return false;
}

bool test_find_client_hello_extension(const binary_t& message, uint16 extension_type, size_t& body_pos, size_t& body_size) {
    test_tls_client_hello_view hello;
    size_t extensions_length_offset = 0;
    size_t handshake_end = 0;

    // tls_handshake::write() returns the encoded Handshake message, without
    // the five-byte TLS record header. Other callers may provide a complete
    // TLS Handshake record, so support both wire representations here.
    if ((false == message.empty()) && (0x01 == message[0])) {
        if ((message.size() < 4) || (test_read_u24(message, 1) != message.size() - 4)) {
            return false;
        }

        handshake_end = message.size();
        size_t pos = 4;
        if (handshake_end - pos < 2 + 32 + 1) {
            return false;
        }
        pos += 2 + 32;

        size_t session_id_length = message[pos++];
        if (session_id_length > handshake_end - pos) {
            return false;
        }
        pos += session_id_length;

        if (handshake_end - pos < sizeof(uint16)) {
            return false;
        }
        size_t cipher_suites_length = test_read_u16(message, pos);
        pos += sizeof(uint16);
        if (cipher_suites_length > handshake_end - pos) {
            return false;
        }
        pos += cipher_suites_length;

        if (pos >= handshake_end) {
            return false;
        }
        size_t compression_methods_length = message[pos++];
        if (compression_methods_length > handshake_end - pos) {
            return false;
        }
        pos += compression_methods_length;

        if (handshake_end - pos < sizeof(uint16)) {
            return false;
        }
        extensions_length_offset = pos;
        size_t extensions_length = test_read_u16(message, pos);
        if (extensions_length != handshake_end - (pos + sizeof(uint16))) {
            return false;
        }
    } else {
        if (false == test_parse_client_hello_view(message, hello) || (hello.record_end != message.size()) || (hello.handshake_end != hello.record_end) ||
            (hello.extensions_end != hello.handshake_end)) {
            return false;
        }
        extensions_length_offset = hello.extensions_length_offset;
        handshake_end = hello.handshake_end;
    }

    test_tls_extension_view extension;
    if (false == test_find_tls_extension(message, extensions_length_offset, handshake_end, extension_type, extension)) {
        return false;
    }

    body_pos = extension.body_offset;
    body_size = extension.extension_length;
    return true;
}

bool test_rewrite_client_hello_supported_versions(binary_t& bin, uint8 vector_len, const binary_t& versions) {
    test_tls_client_hello_view hello;
    if (false == test_parse_client_hello_view(bin, hello) || (hello.extensions_end != hello.handshake_end)) {
        return false;
    }

    test_tls_extension_view extension;
    if (false == test_find_tls_extension(bin, hello.extensions_length_offset, hello.handshake_end, 0x002b, extension)) {
        return false;
    }

    binary_stream replacement_builder;
    replacement_builder.append(vector_len).append(versions);
    const binary_t& replacement = replacement_builder.get();
    if (replacement.size() > 0xffff) {
        return false;
    }

    int delta = static_cast<int>(replacement.size()) - static_cast<int>(extension.extension_length);
    int new_extensions_length = static_cast<int>(hello.extensions_length) + delta;
    int new_handshake_length = static_cast<int>(hello.handshake_length) + delta;
    int new_record_length = static_cast<int>(hello.record_length) + delta;
    if ((new_extensions_length < 0) || (new_extensions_length > 0xffff) || (new_handshake_length < 0) || (new_handshake_length > 0xffffff) || (new_record_length < 0) ||
        (new_record_length > 0xffff)) {
        return false;
    }

    // Rebuild the complete wire image so every enclosing length is emitted
    // together with the changed extension body, rather than patching bytes in place.
    binary_stream rewritten;
    rewritten.set_endian(true);
    auto append_range = [&bin, &rewritten](size_t begin, size_t end) {
        if (begin < end) {
            rewritten.append(bin.data() + begin, end - begin);
        }
    };

    uint32 handshake_length = static_cast<uint32>(new_handshake_length);
    rewritten.set_endian(true).append(bin.data(), 3).append(static_cast<uint16>(new_record_length)).append(bin[5]).append24(handshake_length);
    append_range(9, hello.extensions_length_offset);
    rewritten.append(static_cast<uint16>(new_extensions_length));
    append_range(hello.extensions_begin, extension.extension_length_offset);
    rewritten.append(static_cast<uint16>(replacement.size())).append(replacement);
    append_range(extension.end_offset, hello.handshake_end);
    append_range(hello.handshake_end, bin.size());

    bin = rewritten.get();
    return true;
}

bool test_remove_client_hello_supported_versions(binary_t& bin) {
    test_tls_client_hello_view hello;
    if (false == test_parse_client_hello_view(bin, hello) || (hello.extensions_end != hello.handshake_end)) {
        return false;
    }

    test_tls_extension_view extension;
    if (false == test_find_tls_extension(bin, hello.extensions_length_offset, hello.handshake_end, 0x002b, extension)) {
        return false;
    }

    size_t removed = 4 + extension.extension_length;
    if ((removed > hello.extensions_length) || (removed > hello.handshake_length) || (removed > hello.record_length)) {
        return false;
    }

    size_t extension_begin = extension.extension_length_offset - 2;
    int new_extensions_length = static_cast<int>(hello.extensions_length - removed);
    int new_handshake_length = static_cast<int>(hello.handshake_length - removed);
    int new_record_length = static_cast<int>(hello.record_length - removed);

    // Omit the selected extension while rebuilding all enclosing length fields.
    binary_stream rewritten;
    rewritten.set_endian(true);
    auto append_range = [&bin, &rewritten](size_t begin, size_t end) {
        if (begin < end) {
            rewritten.append(bin.data() + begin, end - begin);
        }
    };

    uint32 handshake_length = static_cast<uint32>(new_handshake_length);
    rewritten.set_endian(true).append(bin.data(), 3).append(static_cast<uint16>(new_record_length)).append(bin[5]).append24(handshake_length);
    append_range(9, hello.extensions_length_offset);
    rewritten.append(static_cast<uint16>(new_extensions_length));
    append_range(hello.extensions_begin, extension_begin);
    append_range(extension.end_offset, hello.handshake_end);
    append_range(hello.handshake_end, bin.size());

    bin = rewritten.get();
    return true;
}

return_t test_build_tls12_serverhello(tls_session& client, tls_session& server, tls_version_t client_min, tls_version_t client_max, binary_t& wire,
                                      bool tls12_only_supported_versions) {
    return_t ret = errorcode_t::success;
    client.set_type(session_type_t::tls);
    binary_t client_hello;
    ret = test_client_supportedversion_clienthello(&client, client_min, client_max, client_hello);
    if (errorcode_t::success != ret) {
        return ret;
    }
    if (tls12_only_supported_versions) {
        bool rewritten = test_rewrite_client_hello_supported_versions(client_hello, 2, binary_t{0x03, 0x03});
        if (false == rewritten) {
            return errorcode_t::bad_format;
        }
    }

    server.set_type(session_type_t::tls);
    tls_records client_records;
    ret = client_records.read(&server, from_client, client_hello);
    if (errorcode_t::success != ret) {
        return ret;
    }

    size_t pos = 9 + 2 + 32;
    if (pos >= client_hello.size()) {
        return errorcode_t::bad_format;
    }
    uint8 session_id_size = client_hello[pos++];
    if (pos + session_id_size + 2 > client_hello.size()) {
        return errorcode_t::bad_format;
    }
    binary_t session_id(client_hello.begin() + pos, client_hello.begin() + pos + session_id_size);
    pos += session_id_size;

    uint16 cipher_suites_size = test_read_u16(client_hello, pos);
    pos += 2;
    if ((0 != (cipher_suites_size & 1)) || (pos + cipher_suites_size > client_hello.size())) {
        return errorcode_t::bad_format;
    }

    tls_advisor* tlsadvisor = tls_advisor::get_instance();
    uint16 cipher_suite = 0;
    for (size_t i = 0; i < cipher_suites_size; i += 2) {
        uint16 candidate = test_read_u16(client_hello, pos + i);
        auto hint = tlsadvisor->hintof_cipher_suite(candidate);
        if (hint && (tls1_2 == hint->spec) && (tls_flag_support & hint->flags)) {
            cipher_suite = candidate;
            break;
        }
    }
    if (0 == cipher_suite) {
        return errorcode_t::handshake_failure;
    }

    auto& protection = server.get_tls_protection();
    protection.set_tls_version(tls1_2);
    server.get_session_info(from_server).set_status(tls_handshake_type_t::client_hello);

    auto hello = new tls_handshake_server_hello(&server);
    hello->set_version(tls1_2);
    ret = hello->set_cipher_suite(cipher_suite);
    if (errorcode_t::success != ret) {
        hello->release();
        return ret;
    }
    hello->set_random(binary_t(32, 0x5a));
    hello->set_session_id(session_id);

    tls_record_handshake record(&server);
    record << hello;
    return record.write(from_server, wire);
}

bool test_set_tls_serverhello_random_suffix(binary_t& wire, const byte_t suffix[8]) {
    // TLS record header (5), Handshake header (4), legacy_version (2), Random (32).
    const size_t random_offset = 5 + 4 + 2;
    const size_t suffix_offset = random_offset + 24;
    if ((wire.size() < random_offset + 32) || (wire[0] != 0x16) || (wire[5] != (byte_t)tls_handshake_type_t::server_hello) || (suffix_offset + 8 > random_offset + 32)) {
        return false;
    }
    const binary_t replacement(suffix, suffix + 8);
    return test_replace_wire_bytes(wire, suffix_offset, replacement);
}

void test_configure_tls13_inner_plaintext_session(tls_session& session, bool server_finished, bool client_finished) {
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);  // TLS_AES_128_GCM_SHA256
    protection.set_flow(tls_flow_t::one_rtt);

    const binary_t key(16, 0x11);
    const binary_t iv(12, 0x22);
    protection.get_secrets().assign(tls_secret_t::application_client_key, key);
    protection.get_secrets().assign(tls_secret_t::application_client_iv, iv);
    protection.get_secrets().assign(tls_secret_t::application_server_key, key);
    protection.get_secrets().assign(tls_secret_t::application_server_iv, iv);

    session.update_session_status(session_status_server_hello);
    if (server_finished) {
        session.update_session_status(session_status_server_finished);
    }
    if (client_finished) {
        session.update_session_status(session_status_client_finished);
    }
    session.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
    session.get_session_info(from_client).begin_protection();
    session.get_session_info(from_server).set_status(tls_handshake_type_t::finished);
    session.get_session_info(from_server).begin_protection();
}

return_t test_read_tls13_inner_plaintext(const binary_t& plaintext, tls_direction_t dir, tls_session& reader, tls_records& records) {
    tls_session writer;
    test_configure_tls13_inner_plaintext_session(writer);
    test_configure_tls13_inner_plaintext_session(reader);

    test_tls13_inner_plaintext_writer record(&writer);
    binary_t wire;
    return_t ret = record.write_inner_plaintext(dir, plaintext, wire);
    if (errorcode_t::success == ret) {
        ret = records.read(&reader, dir, wire);
    }
    return ret;
}

return_t test_read_tls13_application_data_with_finished_status(tls_direction_t dir, bool server_finished, bool client_finished, tls_session& reader,
                                                               tls_records& records) {
    tls_session writer;
    test_configure_tls13_inner_plaintext_session(writer, true, true);
    test_configure_tls13_inner_plaintext_session(reader, server_finished, client_finished);

    const binary_t plaintext{'a', 'p', 'p', (byte_t)tls_content_type_t::application_data};
    test_tls13_inner_plaintext_writer record(&writer);
    binary_t wire;
    return_t ret = record.write_inner_plaintext(dir, plaintext, wire);
    if (errorcode_t::success == ret) {
        ret = records.read(&reader, dir, wire);
    }
    return ret;
}

void test_configure_tls_record_size_session(tls_session& session, tls_version_t version, bool protected_record) {
    session.get_tls_protection().set_tls_version(version);
    if (protected_record) {
        session.get_session_info(from_client).begin_protection();
        session.get_session_info(from_server).begin_protection();
    }
}

return_t test_read_tls_record_header_size(tls_version_t version, bool protected_record, uint16 length, tls_session& session) {
    test_configure_tls_record_size_session(session, version, protected_record);
    test_tls_record_size_probe record(&session);
    binary_t header{(byte_t)tls_content_type_t::application_data, 0x03, 0x03, (byte_t)(length >> 8), (byte_t)length};
    size_t pos = 0;
    return record.read_record_header(from_client, header.data(), header.size(), pos);
}

return_t test_read_tls_record_fragment_size(tls_version_t version, bool protected_record, uint16 length, tls_session& session, tls_records& records) {
    test_configure_tls_record_size_session(session, version, protected_record);
    session.update_session_status(session_status_server_hello);
    binary_t header{(byte_t)tls_content_type_t::application_data, 0x03, 0x03, (byte_t)(length >> 8), (byte_t)length};
    return records.read(&session, from_client, header);
}

return_t test_write_tls_record_fragment_size(tls_version_t version, bool protected_record, size_t length) {
    tls_session session;
    test_configure_tls_record_size_session(session, version, protected_record);
    test_tls_record_size_probe record(&session);
    binary_t fragment(length, 0x5a);
    binary_t wire;
    return record.write_record_fragment(from_client, wire, fragment);
}

return_t test_write_tls_record_header_path(tls_version_t version, size_t length) {
    tls_session session;
    test_configure_tls_record_size_session(session, version, false);
    test_tls_record_size_probe record(&session);
    binary_t fragment(length, 0x5a);
    binary_t wire;
    return record.write_inner_plaintext(from_client, fragment, wire);
}

void test_configure_dtls13_ccm8_session(tls_session& session) {
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls_version_t::dtls1_3);
    protection.set_cipher_suite(0x1305);  // TLS_AES_128_CCM_8_SHA256
    protection.set_flow(tls_flow_t::one_rtt);

    const binary_t key(16, 0x11);
    const binary_t iv(12, 0x22);
    const binary_t sn_key(16, 0x33);
    auto& secrets = protection.get_secrets();
    secrets.assign(tls_secret_t::application_client_key, key);
    secrets.assign(tls_secret_t::application_client_iv, iv);
    secrets.assign(tls_secret_t::application_client_sn_key, sn_key);
    secrets.assign(tls_secret_t::application_server_key, key);
    secrets.assign(tls_secret_t::application_server_iv, iv);
    secrets.assign(tls_secret_t::application_server_sn_key, sn_key);

    session.update_session_status(session_status_server_hello);
    session.update_session_status(session_status_server_finished);
    session.update_session_status(session_status_client_finished);
    session.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
    session.get_session_info(from_client).begin_protection();
    session.get_session_info(from_server).set_status(tls_handshake_type_t::finished);
    session.get_session_info(from_server).begin_protection();
}
