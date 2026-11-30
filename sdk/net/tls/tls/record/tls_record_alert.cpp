/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_record_alert.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/nostd/binary.hpp>
#include <hotplace/sdk/base/nostd/enumclass.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_alert.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_builder.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_protection.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>
#include <vector>

namespace hotplace {
namespace net {

constexpr char constexpr_alert[] = "alert";
constexpr char constexpr_level[] = "alert level";
constexpr char constexpr_desc[] = "alert desc ";

return_t tls_flush_alerts(tls_session* session, tls_direction_t inbound_dir, tls_direction_t outbound_dir, std::function<return_t(binary_t&)> sender) {
    if ((nullptr == session) || (false == static_cast<bool>(sender))) {
        return errorcode_t::invalid_parameter;
    }

    std::vector<tls_session::alert> alerts;
    session->get_alert(inbound_dir, [&](tls_alertlevel_t level, tls_alertdesc_t desc) -> void { alerts.emplace_back(level, desc); });
    if (alerts.empty()) {
        return errorcode_t::success;
    }

    binary_t wire;
    return_t ret = errorcode_t::success;
    for (const auto& alert : alerts) {
        tls_record_builder builder;
        auto record = builder.set(session).set(tls_content_type_t::alert).set(outbound_dir).construct().build();
        if (nullptr == record) {
            ret = errorcode_t::internal_error;
            break;
        }

        *record << new tls_record_alert(session, alert.level, alert.desc);
        ret = record->write(outbound_dir, wire);
        record->release();
        if (errorcode_t::success != ret) {
            break;
        }
    }
    if (errorcode_t::success != ret) {
        return ret;
    }
    return sender(wire);
}

tls_record_alert::tls_record_alert(tls_session* session) : tls_record(tls_content_type_t::alert, session), _level(tls_alertlevel_t{}), _desc(tls_alertdesc_t::unknown) {}

tls_record_alert::tls_record_alert(tls_session* session, tls_alertlevel_t level, tls_alertdesc_t desc)
    : tls_record(tls_content_type_t::alert, session), _level(level), _desc(desc) {}

tls_record_alert::~tls_record_alert() {}

return_t tls_record_alert::do_postprocess(tls_direction_t dir) {
    auto session = get_session();
    auto& protection = session->get_tls_protection();
    if ((tls_alertlevel_t::warning == _level) && (tls_alertdesc_t::no_renegotiation == _desc) && (tls_flow_t::renegotiation == protection.get_flow())) {
        const bool client_declined_hello_request = (from_client == dir) && (0 == (session->get_session_status() & session_status_client_hello));
        const bool server_declined_client_hello = (from_server == dir) && (tls_handshake_type_t::client_hello == session->get_session_info(from_client).get_status()) &&
                                                  (tls_handshake_type_t::server_hello != session->get_session_info(from_server).get_status());
        if (client_declined_hello_request || server_declined_client_hello) {
            // A server can decline a client-initiated ClientHello, and a client
            // can decline a server HelloRequest. In either case no CCS has
            // activated new keys, so restore the completed handshake without
            // changing the active record protection or sequence numbers.
            if (server_declined_client_hello) {
                // Replace the transient ClientHello status with the completed
                // state in one publication; reset_session_status() would wake
                // the composer while the session is temporarily empty.
                session->restore_session_after_renegotiation_refusal();
            } else {
                // Publish the completed status only after both directional
                // handshake cursors and the flow have been restored.
                session->get_session_info(from_client).set_status(tls_handshake_type_t::finished);
                session->get_session_info(from_server).set_status(tls_handshake_type_t::finished);
                protection.set_flow(tls_flow_t::one_rtt);
                session->update_session_status(static_cast<session_status_t>(session_status_client_finished | session_status_server_finished));
            }
        }
    }
    return errorcode_t::success;
}

return_t tls_record_alert::do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    __try2 {
        {
            auto session = get_session();
            size_t tpos = 0;
            size_t recpos = offsetof_header();

            // RFC 8446 6.  Alert Protocol
            // RFC 5246 7.2.  Alert Protocol
            auto& session_info = session->get_session_info(dir);
            if (session_info.apply_protection()) {
                tls_protection& protection = session->get_tls_protection();
                // auto tlsversion = protection.get_tls_version();
                // auto cs = protection.get_cipher_suite();
                binary_t plaintext;

                // tls_advisor* tlsadvisor = tls_advisor::get_instance();
                auto limit = recpos + get_record_size();
                ret = protection.decrypt(session, dir, stream, limit, recpos, plaintext);
                if (errorcode_t::success == ret) {
                    ret = validate_record_size_limit(dir, plaintext.size());
                    if (errorcode_t::success != ret) {
                        __leave2;
                    }
                    tpos = 0;
                    ret = read_plaintext(dir, plaintext.data(), plaintext.size(), tpos);
                }
            } else {
                tpos = pos;
                ret = read_plaintext(dir, stream, size, tpos);
            }
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_record_alert::read_plaintext(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == stream) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (pos + 2 > size) {
            ret = errorcode_t::bad_data;
            __leave2;
        }

        uint8 level = 0;
        uint8 desc = 0;
        {
            level = stream[pos++];
            desc = stream[pos++];
        }
        t_enum_type<tls_alertlevel_t> etlevel(level);
        t_enum_type<tls_alertdesc_t> etdesc(desc);
        {
            _level = etlevel;
            _desc = etdesc;
        }

        check_status(dir);

        if (tls_alertlevel_t::fatal == etlevel) {
            auto session = get_session();
            // Publish terminal state before reset_session_status() wakes
            // handshake waiters; otherwise they can observe an empty status
            // snapshot and return mismatch before the read path retires TLS.
            session->mark_terminal();
            session->reset_session_status();
            session->push_alert(dir, etlevel, etdesc);
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_record, [&](basic_stream& dbs) -> void {
                tls_advisor* advisor = tls_advisor::get_instance();

                dbs.println(ANSI_ESCAPE "1;35m > %s" ANSI_ESCAPE "0m", constexpr_alert);
                dbs.println(" > %s %i %s", constexpr_level, etlevel, advisor->nameof_tls_alert_level(etlevel).c_str());
                dbs.println(" > %s %i %s", constexpr_desc, etdesc, advisor->nameof_tls_alert_desc(etdesc).c_str());
            });
        }
#endif
    }
    __finally2 {}
    return ret;
}

return_t tls_record_alert::do_write_body(tls_direction_t dir, binary_t& bin) {
    return_t ret = errorcode_t::success;
    binary_append(bin, get_level());
    binary_append(bin, get_desc());
    return ret;
}

bool tls_record_alert::apply_protection() const { return true; }

tls_record_alert& tls_record_alert::set(tls_alertlevel_t level, tls_alertdesc_t desc) {
    _level = level;
    _desc = desc;
    return *this;
}

void tls_record_alert::operator<<(tls_record* record) {
    if (record) {
        if (tls_content_type_t::alert == record->get_type()) {
            tls_record_alert* alert = (tls_record_alert*)record;
            set(alert->get_level(), alert->get_desc());
        }
        record->release();
    }
}

tls_alertlevel_t tls_record_alert::get_level() const { return _level; }

tls_alertdesc_t tls_record_alert::get_desc() const { return _desc; }

void tls_record_alert::check_status(tls_direction_t dir) {
    if ((tls_alertlevel_t::warning == get_level()) && (tls_alertdesc_t::close_notify == get_desc())) {
        auto session = get_session();
        if (from_client == dir) {
            session->update_session_status(session_status_client_close_notified);
        } else if (from_server == dir) {
            session->update_session_status(session_status_server_close_notified);
        }
    }
}

}  // namespace net
}  // namespace hotplace
