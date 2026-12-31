/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_record.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *          RFC 8446 The Transport Layer Security (TLS) Protocol Version 1.3
 *          RFC 6066 Transport Layer Security (TLS) Extensions: Extension Definitions
 *          RFC 5246 The Transport Layer Security (TLS) Protocol Version 1.2
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/nostd/enumclass.hpp>
#include <hotplace/sdk/base/nostd/exception.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/crypto/advisor/crypto_advisor.hpp>
#include <hotplace/sdk/crypto/basic/openssl_prng.hpp>
#include <hotplace/sdk/io/basic/payload.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_alert.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_builder.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_protection.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

constexpr char constexpr_content_type[] = "record content type";
constexpr char constexpr_record_version[] = "record version";
constexpr char constexpr_len[] = "len";
constexpr char constexpr_application_data[] = "application data";

constexpr char constexpr_group_tls[] = "tls";
constexpr char constexpr_group_dtls[] = "dtls";
constexpr char constexpr_dtls_epoch[] = "epoch";
constexpr char constexpr_dtls_record_seq[] = "sequence number";

constexpr size_t tls_plaintext_max_size = (1 << 14);
constexpr size_t tls12_ciphertext_max_size = (1 << 14) + 2048;
// RFC 6347 4.1: DTLS 1.2 record length must not exceed 2^14, including ciphertext.
constexpr size_t dtls_legacy_record_max_size = tls_plaintext_max_size;
constexpr size_t tls13_ciphertext_max_size = (1 << 14) + 256;

tls_record::tls_record(tls_content_type_t type, tls_session* session)
    : _content_type(type), _cond_dtls(false), _dtls_epoch(0), _dtls_record_seq(0), _bodysize(0), _flags(0), _session(session) {
    if (session) {
        session->addref();
    } else {
        throw exception(errorcode_t::no_session);
    }
    _shared.make_share(this);
}

tls_record::~tls_record() {
    auto session = get_session();
    if (session) {
        session->release();
    }
}

return_t tls_record::read(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    auto session = get_session();
    critical_section_guard record_guard(session->get_tls_protection().get_record_protection_lock(dir));
    const size_t record_pos = pos;
    const bool is_dtls = (session_type_t::dtls == session->get_type());
    auto& dtls_state = session->get_session_info(dir).get_keyvalue();
    const uint64 previous_dtls_epoch = dtls_state.get(session_dtls_epoch);
    const uint64 previous_dtls_seq = dtls_state.get(session_dtls_seq);
    bool dtls_header_state_staged = false;
    bool record_body_parsed = false;
    __try2 {
        if (session->is_terminal()) {
            ret = errorcode_t::disconnect;
            __leave2;
        }

        ret = do_preprocess(dir);
        if (errorcode_t::success != ret) {
            __leave2_trace(ret);
        }

        ret = do_read_header(dir, stream, size, pos);
        if (errorcode_t::success != ret) {
            __leave2_trace(ret);
        }
        // DTLS 1.2 protection reads the parsed epoch/sequence from session
        // state while decoding the body. Keep those candidate values available
        // during parsing, but do not commit them if the record is rejected.
        dtls_header_state_staged = is_dtls;

        size_t tpos = pos;
        ret = do_read_body(dir, stream, size, tpos);
        if (errorcode_t::warn_retry == ret) {
            // The handshake body may be fully consumed before postprocessing
            // requests a retry (for example, when ClientHello triggers HRR).
            // Preserve that cursor so the caller can discard the complete record.
            record_body_parsed = true;
            pos = tpos;
            __leave2_trace(ret);
        }
        if (errorcode_t::success != ret) {
            __leave2_trace(ret);
        }
        record_body_parsed = true;
        pos += get_body_size();

        ret = do_postprocess(dir);
        if (errorcode_t::success == ret) {
            session->compact_secrets_at_record_boundary();
        }
    }
    __finally2 {
        if (dtls_header_state_staged && (false == record_body_parsed)) {
            // A malformed body must not publish the record header's epoch and
            // sequence, nor leave the caller positioned inside a rejected record.
            dtls_state.set(session_dtls_epoch, previous_dtls_epoch);
            dtls_state.set(session_dtls_seq, previous_dtls_seq);
            pos = record_pos;
        }
    }
    return ret;
}

return_t tls_record::write(tls_direction_t dir, binary_t& bin) {
    return_t ret = errorcode_t::success;
    auto session = get_session();
    critical_section_guard record_guard(session->get_tls_protection().get_record_protection_lock(dir));
    auto snapshot = bin.size();
    bool write_body_started = false;
    bool write_header_started = false;
    bool peer_record_size_refusal = false;
    __try2 {
        if (session->is_terminal()) {
            ret = errorcode_t::disconnect;
            __leave2;
        }
#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_record, [&](basic_stream& dbs) -> void {
                tls_advisor* tlsadvisor = tls_advisor::get_instance();
                auto content_type = get_type();
                dbs.printf(ANSI_ESCAPE "1;36m");
                dbs.println("# write %s 0x%02x(%i) (%s)", constexpr_content_type, content_type, content_type, tlsadvisor->nameof_tls_record(content_type).c_str());
                dbs.printf(ANSI_ESCAPE "0m");
            });
        }
#endif
        ret = do_preprocess(dir);
        if (errorcode_t::success != ret) {
            __leave2_trace(ret);
        }

        // The body writer serializes plaintext. Record protection and its
        // sequence/key state begin in do_write_header(), so a body-serialization
        // failure can still be followed by a fatal Alert on the same session.
        write_body_started = true;
        binary_t body;
        ret = do_write_body(dir, body);
        if (errorcode_t::success != ret) {
            __leave2_trace(ret);
        }

        auto session_type = session->get_type();
        // Peer record_size_limit is checked in do_write_header() before
        // encryption. Preserve the session when that intentional refusal occurs
        // for either TLS version; no record sequence or protection state is consumed.
        if (((session_type_t::tls == session_type) || (session_type_t::dtls == session_type)) && apply_protection() &&
            session->get_session_info(dir).apply_protection()) {
            const auto peer_dir = (from_client == dir) ? from_server : from_client;
            const auto peer_limit = session->get_session_info(peer_dir).get_keyvalue().get(session_record_size_limit);
            peer_record_size_refusal = (peer_limit != 0) && (body.size() > peer_limit);
        }
        // auto& protection = session->get_tls_protection();
        auto is_dtls = (session_type == session_type_t::dtls);

        if (is_dtls) {
            auto& kv = session->get_session_info(dir).get_keyvalue();
            if (dont_control_dtls_sequence & get_flags()) {
                // do nothing
            } else {
                _dtls_epoch = t_narrow_cast(kv.get(session_dtls_epoch));
                _dtls_record_seq = kv.get(session_dtls_seq);
            }
        }

        write_header_started = true;
        ret = do_write_header(dir, bin, body);  // encryption
        if (errorcode_t::success != ret) {
            __leave2_trace(ret);
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_record, [&](basic_stream& dbs) -> void {
                if (get_flags()) {
                    dbs.printf(ANSI_ESCAPE "0;36m");
                } else {
                    dbs.printf(ANSI_ESCAPE "1;36m");
                }
                dbs.println("# record constructed");
                dbs.printf(ANSI_ESCAPE "0m");
                dump_memory(bin, &dbs, 16, 3, 0, dump_notrunc);
            });
        }
#endif

        ret = do_postprocess(dir);  // change secret, recno
        if (errorcode_t::success != ret) {
            __leave2;
        }

        if (is_dtls && (0 == (dont_control_dtls_sequence & get_flags()))) {
            change_epoch_seq(dir);
        }

        // The Finished record is now encrypted and postprocessed; only now may
        // lightweight-session compaction discard handshake-only traffic secrets.
        session->compact_secrets_at_record_boundary();
    }
    __finally2 {
        if (errorcode_t::success != ret) {
            bin.resize(snapshot);  // rollback
            constexpr uint64 tls12_record_sequence_max = ~static_cast<uint64>(0);
            constexpr uint64 tls12_record_sequence_reserve = 65535;
            constexpr uint64 tls12_record_sequence_reserve_start = tls12_record_sequence_max - (tls12_record_sequence_reserve - 1);
            const bool tls12_application_data_reserve_refusal = (false == write_body_started) && (errorcode_t::exceed == ret) &&
                                                                (tls_content_type_t::application_data == get_type()) && (session_type_t::tls == session->get_type()) &&
                                                                session->get_tls_protection().is_kindof_tls1_2() && session->get_session_info(dir).apply_protection() &&
                                                                (session->get_recordno(dir) >= tls12_record_sequence_reserve_start);
            const bool peer_limit_refusal = peer_record_size_refusal && (errorcode_t::exceed == ret);
            if ((false == tls12_application_data_reserve_refusal) && (false == peer_limit_refusal) && write_header_started &&
                (session_type_t::tls == session->get_type())) {
                // Once record protection has started, a failed write may have
                // consumed sequence/key state. Fail closed for TLS 1.2 and 1.3.
                // A handshake-body serialization failure before this point can
                // still be followed by a fatal Alert using the current sequence.
                session->mark_terminal();
            }
        }
    }
    return ret;
}

return_t tls_record::do_preprocess(tls_direction_t dir) { return errorcode_t::success; }

return_t tls_record::validate_record_size_limit(tls_direction_t dir, size_t plaintext_size) {
    auto session = get_session();
    if (((session_type_t::tls != session->get_type()) && (session_type_t::dtls != session->get_type())) || (false == session->get_session_info(dir).apply_protection())) {
        return errorcode_t::success;
    }

    auto peer_dir = (from_client == dir) ? from_server : from_client;
    auto receive_limit = session->get_session_info(peer_dir).get_keyvalue().get(session_record_size_limit);
    if (receive_limit && (plaintext_size > receive_limit)) {
        session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::record_overflow);
        return errorcode_t::overflow;
    }
    return errorcode_t::success;
}

return_t tls_record::do_postprocess(tls_direction_t dir) {
    auto session = get_session();
    /*
     * write process
     * - [record header] + [handshake + ... + finished handshake]
     * - encrypt handshake(s) using hs secret, recno (do_write_body)
     * - [record header] + [encrypted record body]
     * - using ap secret, reset recno (do_postprocess)
     */
    session->run_scheduled(dir);
    return errorcode_t::success;
}

return_t tls_record::do_read_header(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    size_t recpos = pos;
    __try2 {
        if (nullptr == stream) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto session = get_session();
        size_t minsize = (session_type_t::dtls == session->get_type()) ? sizeof(dtls_header) : sizeof(tls_header);

        if ((size < pos) || (size - pos < minsize)) {
            ret = errorcode_t::no_more;
            __leave2;
        }

        tls_advisor* tlsadvisor = tls_advisor::get_instance();

        uint8 content_type = 0;
#if defined DEBUG
        uint16 record_version = 0;
#endif
        uint16 len = 0;
        bool cond_dtls = false;
        uint16 key_epoch = 0;
        uint64 dtls_record_seq = 0;

        {
            /**
             * RFC 8446 5.1.  Record Layer
             *   enum {
             *       invalid(0),
             *       change_cipher_spec(20),
             *       alert(21),
             *       handshake(22),
             *       application_data(23),
             *       (255)
             *   } ContentType;
             *
             *   struct {
             *       ContentType type;
             *       ProtocolVersion legacy_record_version;
             *       uint16 length;
             *       opaque fragment[TLSPlaintext.length];
             *   } TLSPlaintext;
             *
             * RFC 9147 4.  The DTLS Record Layer
             *   Figure 2: DTLS 1.3 Record Formats
             *   Figure 3: DTLS 1.3 Unified Header
             *   Figure 4: DTLS 1.3 Header Examples
             */
            payload pl;
            pl << new payload_member(uint8(0), constexpr_content_type)                              // tls, dtls
               << new payload_member(uint16(0), true, constexpr_record_version)                     // tls, dtls
               << new payload_member(uint16(0), true, constexpr_dtls_epoch, constexpr_group_dtls)   // dtls
               << new payload_member(uint48_t(0), constexpr_dtls_record_seq, constexpr_group_dtls)  // dtls
               << new payload_member(uint16(0), true, constexpr_len);                               // tls, dtls

            auto lambda_check_dtls = [&tlsadvisor](payload* pl, payload_member* item) -> void {
                auto ver = pl->t_value_of<uint16>(item);
                t_enum_type<tls_version_t> etver(ver);
                pl->set_group(constexpr_group_dtls, tlsadvisor->is_kindof_dtls(etver));
            };
            pl.set_condition(constexpr_record_version, lambda_check_dtls);
            ret = pl.read(stream, size, pos);
            if (errorcode_t::success != ret) {
                // Record headers may arrive fragmented across transport reads.
                // Preserve payload::read()'s incomplete-input result instead
                // of consuming uninitialized header fields.
                __leave2;
            }

            content_type = pl.t_value_of<uint8>(constexpr_content_type);
#if defined DEBUG
            record_version = pl.t_value_of<uint16>(constexpr_record_version);
#endif
            len = pl.t_value_of<uint16>(constexpr_len);
            cond_dtls = pl.get_group_condition(constexpr_group_dtls);
            if (cond_dtls) {
                key_epoch = pl.t_value_of<uint16>(constexpr_dtls_epoch);
                dtls_record_seq = pl.t_value_of<uint64>(constexpr_dtls_record_seq);
            }
        }

        size_t max_record_size = dtls_legacy_record_max_size;
        if (session_type_t::tls == session->get_type()) {
            auto& protection = session->get_tls_protection();
            bool protected_record = session->get_session_info(dir).apply_protection();
            if (protection.is_kindof_tls1_3() || protection.is_kindof_tls1_3_early_data(session)) {
                protected_record = protected_record && (tls_content_type_t::application_data == t_enum_type<tls_content_type_t>(content_type));
                max_record_size = protected_record ? tls13_ciphertext_max_size : tls_plaintext_max_size;
            } else {
                max_record_size = protected_record ? tls12_ciphertext_max_size : tls_plaintext_max_size;
            }
        }
        if (len > max_record_size) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::record_overflow);
            ret = errorcode_t::overflow;
            __leave2;
        }
        if (size - pos < len) {
            ret = errorcode_t::bad_data;
            __leave2;
        }

        {
            t_enum_type<tls_content_type_t> etcontent_type(content_type);
            _content_type = etcontent_type;
            _bodysize = len;
            _cond_dtls = cond_dtls;
            if (cond_dtls) {
                _dtls_epoch = key_epoch;
            }
            _range.begin = recpos;
            _range.end = pos;
        }

        t_enum_type<tls_content_type_t> etcontent_type(content_type);

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_record, [&](basic_stream& dbs) -> void {
                tls_advisor* tlsadvisor = tls_advisor::get_instance();
                t_enum_type<tls_version_t> etrecord_version(record_version);

                dbs.println("# record (%s) [size 0x%zx(%zi) pos 0x%x]", tlsadvisor->nameof_direction(dir).c_str(), size, size, recpos);

                if (check_trace_level(loglevel_t::loglevel_debug)) {
                    uint16 content_header_size = 0;
                    if (tlsadvisor->is_kindof_tls(etrecord_version)) {
                        content_header_size = RTL_FIELD_SIZE(tls_content_t, tls);
                    } else {
                        content_header_size = RTL_FIELD_SIZE(tls_content_t, dtls);
                    }
                    dump_memory(stream + recpos, content_header_size + len, &dbs, 16, 3, 0, dump_notrunc);
                }

                dbs.println("> %s 0x%02x(%i) (%s)", constexpr_content_type, etcontent_type, etcontent_type, tlsadvisor->nameof_tls_record(etcontent_type).c_str());
                dbs.println(" > %s 0x%04x (%s)", constexpr_record_version, etrecord_version, tlsadvisor->nameof_tls_version(etrecord_version).c_str());
                if (is_dtls()) {
                    dbs.println(" > %s 0x%04x", constexpr_dtls_epoch, key_epoch);
                    dbs.println(" > %s 0x%012I64x (%I64u)", constexpr_dtls_record_seq, dtls_record_seq, dtls_record_seq);
                }
                dbs.println(" > %s 0x%04x(%i)", constexpr_len, len, len);
            });
        }
#endif
        if (cond_dtls) {
            _dtls_record_seq = dtls_record_seq;

            auto& kv = session->get_session_info(dir).get_keyvalue();
            kv.set(session_dtls_epoch, key_epoch);
            kv.set(session_dtls_seq, dtls_record_seq);
        }
    }
    __finally2 {
        if ((errorcode_t::success != ret) && (errorcode_t::block_segmented != ret)) {
            pos = recpos;  // rollback
        }
    }
    return ret;
}

return_t tls_record::do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) { return errorcode_t::not_supported; }

return_t tls_record::do_write_header(tls_direction_t dir, binary_t& bin, const binary_t& body) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto session = get_session();

        if (apply_protection() && session->get_session_info(dir).apply_protection()) {
            if ((session_type_t::tls == session->get_type()) || (session_type_t::dtls == session->get_type())) {
                auto peer_dir = (from_client == dir) ? from_server : from_client;
                auto peer_limit = session->get_session_info(peer_dir).get_keyvalue().get(session_record_size_limit);
                if (peer_limit && (body.size() > peer_limit)) {
                    ret = errorcode_t::exceed;
                    __leave2;
                }
            }
            binary_t additional;
            binary_t ciphertext;
            binary_t tag;

            auto& protection = session->get_tls_protection();
            auto record_version = protection.get_lagacy_version();
            auto cs = protection.get_cipher_suite(session, dir);
            tls_advisor* tlsadvisor = tls_advisor::get_instance();
            const tls_cipher_suite_t* hint = tlsadvisor->hintof_cipher_suite(cs);
            if (nullptr == hint) {
                ret = errorcode_t::not_supported;
                __leave2;
            }
            auto hint_cipher = tlsadvisor->hintof_blockcipher(cs);
            if (nullptr == hint_cipher) {
                ret = errorcode_t::not_supported;
                __leave2;
            }

            uint64 record_no = 0;
            uint16 keyepoch = 0;
            uint64 dtlsrecordseq = 0;
            if (tlsadvisor->is_kindof_tls(record_version)) {
                record_no = session->get_recordno(dir);
            } else {
                keyepoch = get_key_epoch();
                dtlsrecordseq = get_dtls_record_seq();
            }
            protection.write_aad(session, dir, additional, get_type(), record_version, record_no, keyepoch, dtlsrecordseq, t_narrow_cast(body.size()));

            ret = protection.encrypt(session, dir, body, ciphertext, additional, tag);
            if (errorcode_t::success != ret) {
                __leave2;
            }

            bool is_cbc = tlsadvisor->is_kindof_cbc(cs);
            if (is_cbc) {
                // nested tag
            } else {
                // concatenated tag
                binary_append(ciphertext, tag);
            }

            // content header + ciphertext
            ret = do_write_header_internal(dir, bin, ciphertext);
            if (errorcode_t::success != ret) {
                __leave2;
            }
        } else {
            ret = do_write_header_internal(dir, bin, body);
            if (errorcode_t::success != ret) {
                __leave2;
            }
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_record::do_write_header_internal(tls_direction_t dir, binary_t& bin, const binary_t& body) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto session = get_session();
        if (session_type_t::tls == session->get_type()) {
            auto& protection = session->get_tls_protection();
            bool protected_record = apply_protection() && session->get_session_info(dir).apply_protection();
            size_t max_record_size = tls_plaintext_max_size;
            if (protection.is_kindof_tls1_3() || protection.is_kindof_tls1_3_early_data(session)) {
                if (protected_record) {
                    max_record_size = tls13_ciphertext_max_size;
                }
            } else if (protected_record) {
                max_record_size = tls12_ciphertext_max_size;
            }
            if (body.size() > max_record_size) {
                ret = errorcode_t::exceed;
                __leave2;
            }
        }

        tls_advisor* tlsadvisor = tls_advisor::get_instance();
        auto record_version = get_legacy_version();
        // auto is_tls = tlsadvisor->is_kindof_tls(record_version);

        {
            _range.begin = bin.size();
            _bodysize = t_narrow_cast(body.size());
        }

        {
            payload pl;
            pl << new payload_member(uint8(get_type()), constexpr_content_type)                                         // tls, dtls
               << new payload_member(uint16(record_version), true, constexpr_record_version)                            // tls, dtls
               << new payload_member(uint16(get_key_epoch()), true, constexpr_dtls_epoch, constexpr_group_dtls)         // dtls
               << new payload_member(uint48_t(get_dtls_record_seq()), constexpr_dtls_record_seq, constexpr_group_dtls)  // dtls
               << new payload_member(uint16(body.size()), true, constexpr_len);                                         // tls, dtls

            pl.set_group(constexpr_group_dtls, tlsadvisor->is_kindof_dtls(record_version));
            pl.write(bin);
        }

        _range.end = bin.size();

        binary_append(bin, body);

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_record, [&](basic_stream& dbs) -> void {
                tls_advisor* tlsadvisor = tls_advisor::get_instance();
                // const auto& range = get_header_range();

                dbs.println("# record %s", (from_server == dir) ? "(server)" : (from_client == dir) ? "(client)" : "");

                auto content_type = get_type();
                auto len = body.size();
                dbs.println("> %s 0x%02x(%i) (%s)", constexpr_content_type, content_type, content_type, tlsadvisor->nameof_tls_record(content_type).c_str());
                dbs.println(" > %s 0x%04x (%s)", constexpr_record_version, record_version, tlsadvisor->nameof_tls_version(record_version).c_str());
                if (session_type_t::dtls == get_session()->get_type()) {
                    if (dont_control_dtls_sequence & get_flags()) {
                    } else {
                        uint16 key_epoch = get_key_epoch();
                        uint64 dtls_record_seq = get_dtls_record_seq();
                        dbs.println(" > %s 0x%04x", constexpr_dtls_epoch, key_epoch);
                        dbs.println(" > %s 0x%012I64x (%I64u)", constexpr_dtls_record_seq, dtls_record_seq, dtls_record_seq);
                    }
                }
                dbs.println(" > %s 0x%04x(%i)", constexpr_len, len, len);
            });
        }
#endif
    }
    __finally2 {}
    return ret;
}

return_t tls_record::do_write_body(tls_direction_t dir, binary_t& bin) { return errorcode_t::success; }

bool tls_record::apply_protection() const { return false; }

tls_session* tls_record::get_session() const { return _session; }

tls_content_type_t tls_record::get_type() const { return _content_type; }

tls_version_t tls_record::get_legacy_version() const {
    tls_version_t version = tls_version_t{};
    auto session = get_session();
    auto& protection = session->get_tls_protection();
    version = protection.get_lagacy_version();
    return version;
}

tls_version_t tls_record::get_tls_version() const {
    tls_version_t version = tls_version_t{};
    auto session = get_session();
    auto& protection = session->get_tls_protection();
    version = protection.get_tls_version();
    return version;
}

void tls_record::set_tls_version(tls_version_t version) {
    auto session = get_session();
    auto& protection = session->get_tls_protection();
    protection.set_tls_version(version);
}

bool tls_record::is_dtls() const { return _cond_dtls; }

uint16 tls_record::get_key_epoch() const { return _dtls_epoch; }

uint64 tls_record::get_dtls_record_seq() const { return _dtls_record_seq; }

uint16 tls_record::get_body_size() const { return _bodysize; }

size_t tls_record::get_record_size() const { return _range.width() + _bodysize; }

const range_t& tls_record::get_header_range() const { return _range; }

size_t tls_record::offsetof_header() const { return _range.begin; }

size_t tls_record::offsetof_body() const { return _range.end; }

void tls_record::operator<<(tls_record* record) {
    if (record) {
        record->release();
    }
}

void tls_record::operator<<(tls_handshake* handshake) {
    if (handshake) {
        handshake->release();
    }
}

tls_record& tls_record::add(tls_handshake* handshake) {
    *this << handshake;
    return *this;
}

tls_record& tls_record::add(tls_content_type_t type, tls_session* session, std::function<return_t(tls_record*)> func, bool upref) { return *this; }

tls_record& tls_record::add(tls_handshake_type_t type, tls_session* session, std::function<return_t(tls_handshake*)> func, bool upref) { return *this; }

void tls_record::addref() { _shared.addref(); }

void tls_record::release() { _shared.delref(); }

void tls_record::set_flags(uint32 flags) { _flags = flags; }

uint32 tls_record::get_flags() const { return _flags; }

void tls_record::change_epoch_seq(tls_direction_t dir) {
    auto session = get_session();
    auto& kv = session->get_session_info(dir).get_keyvalue();
    if (tls_content_type_t::change_cipher_spec == get_type()) {
        kv.inc(session_dtls_epoch);
        kv.set(session_dtls_seq, 0);
    } else {
        kv.inc(session_dtls_seq);
    }
}

}  // namespace net
}  // namespace hotplace
