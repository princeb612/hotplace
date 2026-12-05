/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_record_builder.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *          RFC 8446 The Transport Layer Security (TLS) Protocol Version 1.3
 *          RFC 6066 Transport Layer Security (TLS) Extensions: Extension Definitions
 *          RFC 5246 The Transport Layer Security (TLS) Protocol Version 1.2
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/nostd/enumclass.hpp>
#include <hotplace/sdk/net/tls/tls/record/dtls13_ciphertext.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_ack.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_alert.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_application_data.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_builder.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_change_cipher_spec.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_handshake.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_unknown.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

tls_record_builder::tls_record_builder()
    : _session(nullptr), _type(tls_content_type_t{}), _dir(from_any), _construct(false), _protected(false), _returncode(errorcode_t::success) {}

tls_record_builder& tls_record_builder::set(tls_session* session) {
    _session = session;
    return *this;
}

tls_record_builder& tls_record_builder::set(tls_content_type_t type) {
    _type = type;
    return *this;
}

tls_record_builder& tls_record_builder::set(tls_direction_t dir) {
    _dir = dir;
    return *this;
}

tls_record_builder& tls_record_builder::construct(bool flag) {
    _construct = flag;
    return *this;
}

tls_record_builder& tls_record_builder::set_protected(bool protect) {
    _protected = protect;
    return *this;
}

tls_record_builder& tls_record_builder::add(tls_records* records, tls_content_type_t type, tls_session* session, std::function<return_t(tls_record*)> func) {
    __try2 {
        if (errorcode_t::success != _returncode) {
            __leave2;
        }
        if (records) {
            auto collection_error = records->get_returncode();
            if (errorcode_t::success != collection_error) {
                _returncode = collection_error;
                __leave2;
            }
            auto record = set(type).set(session).build();
            if (record) {
                if (func) {
                    auto test = func(record);
                    if (errorcode_t::success != test) {
                        _returncode = test;
                        records->set_returncode(test);
                        record->release();
                        __leave2;
                    }
                }
                *records << record;
                auto collection_error = records->get_returncode();
                if (errorcode_t::success != collection_error) {
                    _returncode = collection_error;
                }
            }
        }
    }
    __finally2 {}
    return *this;
}

tls_record* tls_record_builder::build() {
    tls_record* record = nullptr;
    if (errorcode_t::success != _returncode) {
        return record;
    }
    auto session = get_session();
    if (session) {
        auto session_type = session->get_type();
        t_enum_type<tls_content_type_t> ettype(get_type());
        switch (ettype.get()) {
            case tls_content_type_t::change_cipher_spec: {
                if ((session_type_t::dtls == session_type) && session->get_tls_protection().is_kindof_tls1_3()) {
                    record = new tls_record_unknown(get_type(), session);
                } else {
                    record = new tls_record_change_cipher_spec(session);
                }
            } break;
            case tls_content_type_t::alert: {
                if (is_construct()) {
                    // bool is_kind_of_tls = session->get_tls_protection().is_kindof_tls();
                    bool is_kind_of_tls13 = session->get_tls_protection().is_kindof_tls1_3();
                    bool apply_protection = session->get_session_info(get_direction()).apply_protection();
                    if (is_kind_of_tls13 && (apply_protection || is_protected())) {
                        record = new tls_record_application_data(session);  // encapsulation
                    } else {
                        record = new tls_record_alert(session);
                    }
                } else {
                    record = new tls_record_alert(session);
                }
            } break;
            case tls_content_type_t::handshake: {
                if (is_construct()) {
                    // bool is_kind_of_tls = session->get_tls_protection().is_kindof_tls();
                    bool is_kind_of_tls13 = session->get_tls_protection().is_kindof_tls1_3();
                    bool apply_protection = session->get_session_info(get_direction()).apply_protection();
                    if (is_kind_of_tls13 && (apply_protection || is_protected())) {
                        record = new tls_record_application_data(session);  // encapsulation
                    } else {
                        record = new tls_record_handshake(session);
                    }
                } else {
                    record = new tls_record_handshake(session);
                }
            } break;
            case tls_content_type_t::application_data: {
                if ((session_type_t::dtls == session_type) && session->get_tls_protection().is_kindof_tls1_3()) {
                    record = new tls_record_unknown(get_type(), session);
                } else {
                    record = new tls_record_application_data(session);
                }
            } break;
            case tls_content_type_t::ack: {
                record = new tls_record_ack(session);
            } break;
            case tls_content_type_t::heartbeat:
            case tls_content_type_t::tls12_cid:
            default: {
                uint8 first_byte = static_cast<uint8>(ettype.get());
                if (((first_byte & 0xe0) == TLS_CONTENT_TYPE_MASK_CIPHERTEXT) && (session_type_t::dtls == session_type) &&
                    session->get_tls_protection().is_kindof_tls1_3()) {
                    // DTLS 1.3 unified-header ciphertext.
                    record = new dtls13_ciphertext(get_type(), session);
                } else {
                    record = new tls_record_unknown(get_type(), session);
                }
            } break;
        }
    }
    return record;
}

tls_record* tls_record_builder::build(tls_content_type_t type, tls_session* session, std::function<return_t(tls_record*)> func) {
    tls_record* record = nullptr;
    if (errorcode_t::success != _returncode) {
        return record;
    }
    auto temp = set(type).set(session).build();
    if (temp) {
        if (func) {
            auto test = func(temp);
            if (errorcode_t::success == test) {
                record = temp;
            } else {
                _returncode = test;
                temp->release();
            }
        } else {
            record = temp;
        }
    }
    return record;
}

tls_session* tls_record_builder::get_session() const { return _session; }

tls_content_type_t tls_record_builder::get_type() const { return _type; }

tls_direction_t tls_record_builder::get_direction() const { return _dir; }

bool tls_record_builder::is_construct() const { return _construct; }

bool tls_record_builder::is_protected() const { return _protected; }

return_t tls_record_builder::get_returncode() const { return _returncode; }

tls_record_builder& tls_record_builder::clear_returncode() {
    _returncode = errorcode_t::success;
    return *this;
}

}  // namespace net
}  // namespace hotplace
