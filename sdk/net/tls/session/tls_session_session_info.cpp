/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_session.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <algorithm>
#include <atomic>
#include <cctype>
#include <hotplace/sdk/crypto/basic/openssl_prng.hpp>
#include <hotplace/sdk/net/basic/trial/tls_composer.hpp>
#include <hotplace/sdk/net/tls/dtls_record_arrange.hpp>
#include <hotplace/sdk/net/tls/dtls_record_publisher.hpp>
#include <hotplace/sdk/net/tls/quic_packet_publisher.hpp>
#include <hotplace/sdk/net/tls/quic_session.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_protection.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>
#include <hotplace/sdk/net/tls/types.hpp>

namespace hotplace {
namespace net {

tls_session::session_info::session_info() : _hstype(tls_handshake_type_t::client_hello), _protection(false), _active_cipher_suite(0) {}

void tls_session::session_info::set_status(tls_handshake_type_t type) { _hstype.store(type, std::memory_order_release); }

tls_handshake_type_t tls_session::session_info::get_status() const { return _hstype.load(std::memory_order_acquire); }

void tls_session::session_info::begin_protection() { _protection = true; }

bool tls_session::session_info::apply_protection() const { return _protection; }

void tls_session::session_info::reset_protection() { _protection = false; }

void tls_session::session_info::set_active_cipher_suite(uint16 ciphersuite) { _active_cipher_suite = ciphersuite; }

uint16 tls_session::session_info::get_active_cipher_suite() const { return _active_cipher_suite; }

uint64 tls_session::session_info::get_recordno(protection_space_t space) const {
    auto iter = _recordno_spaces.find(space);
    return (_recordno_spaces.end() != iter) ? iter->second : 0;
}

void tls_session::session_info::inc_recordno(protection_space_t space) { ++_recordno_spaces[space]; }

void tls_session::session_info::reset_recordno(protection_space_t space) {
    _recordno_spaces[space] = 0;
    if (protection_space_t::tls == space) {
        _kv.set(session_tls13_key_usage_bytes, 0);
    }
}

void tls_session::session_info::set_recordno(uint64 recordno, protection_space_t space) { _recordno_spaces[space] = recordno; }

void tls_session::session_info::push_alert(tls_alertlevel_t level, tls_alertdesc_t desc) {
    critical_section_guard guard(_info_lock);
    _alerts.push_back(alert(level, desc));
#if defined DEBUG
    tls_advisor* tlsadvisor = tls_advisor::get_instance();
    if (istraceable(trace_category_t::trace_category_net)) {
        trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_protection, [&](basic_stream& dbs) -> void {
            dbs.println(ANSI_ESCAPE "1;31malert level:%s desc:%s" ANSI_ESCAPE "0m", tlsadvisor->nameof_tls_alert_level(level).c_str(),
                        tlsadvisor->nameof_tls_alert_desc(desc).c_str());
        });
    }
#endif
}

void tls_session::session_info::get_alert(std::function<void(tls_alertlevel_t, tls_alertdesc_t)> func, uint8 flags) {
    critical_section_guard guard(_info_lock);
    for (auto iter = _alerts.begin(); iter != _alerts.end(); iter++) {
        const auto& item = *iter;
        func(item.level, item.desc);
    }
    if (0 == (session_alert_peek & flags)) {
        _alerts.clear();
    }
}

bool tls_session::session_info::has_alert(tls_alertlevel_t level) {
    bool ret = false;
    critical_section_guard guard(_info_lock);
    for (auto iter = _alerts.begin(); iter != _alerts.end(); iter++) {
        const auto& item = *iter;
        if (item.level == level) {
            ret = true;
            break;
        }
    }
    return ret;
}

t_key_value<uint8, uint64>& tls_session::session_info::get_keyvalue() { return _kv; }

binary_t tls_session::session_info::get_handshake_fragment() {
    critical_section_guard guard(_info_lock);
    return _handshake_fragment;
}

void tls_session::session_info::set_handshake_fragment(const binary_t& fragment) {
    critical_section_guard guard(_info_lock);
    _handshake_fragment = fragment;
}

void tls_session::session_info::clear_handshake_fragment() {
    critical_section_guard guard(_info_lock);
    _handshake_fragment.clear();
}

void tls_session::session_info::request_key_update_response() {
    critical_section_guard guard(_info_lock);
    _key_update_response_state |= 0x01;
}

bool tls_session::session_info::has_pending_key_update_response() {
    critical_section_guard guard(_info_lock);
    return (0 != _key_update_response_state);
}

bool tls_session::session_info::take_pending_key_update_response() {
    critical_section_guard guard(_info_lock);
    if (0 == (_key_update_response_state & 0x01)) {
        return false;
    }
    _key_update_response_state = static_cast<uint8>((_key_update_response_state & ~0x01) | 0x02);
    return true;
}

void tls_session::session_info::complete_key_update_response() {
    critical_section_guard guard(_info_lock);
    _key_update_response_state = static_cast<uint8>(_key_update_response_state & ~0x02);
}

void tls_session::session_info::restore_key_update_response() {
    critical_section_guard guard(_info_lock);
    _key_update_response_state = static_cast<uint8>((_key_update_response_state | 0x01) & ~0x02);
}

void tls_session::session_info::clear_key_update_response() {
    critical_section_guard guard(_info_lock);
    _key_update_response_state = 0;
}

void tls_session::session_info::mark_key_update_request_outstanding() {
    critical_section_guard guard(_info_lock);
    _key_update_request_outstanding = true;
}

bool tls_session::session_info::has_outstanding_key_update_request() {
    critical_section_guard guard(_info_lock);
    return _key_update_request_outstanding;
}

void tls_session::session_info::clear_key_update_request() {
    critical_section_guard guard(_info_lock);
    _key_update_request_outstanding = false;
}

}  // namespace net
}  // namespace hotplace
