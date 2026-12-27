/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_frame_http3_stream.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/io/basic/payload.hpp>
#include <hotplace/sdk/net/http/http3/http3_frame.hpp>
#include <hotplace/sdk/net/http/http_resource.hpp>
#include <hotplace/sdk/net/tls/quic/frame/quic_frame_http3_stream.hpp>
#include <hotplace/sdk/net/tls/quic/frame/quic_qpack_stream_preflight.hpp>
#include <hotplace/sdk/net/tls/quic/packet/quic_packet.hpp>
#include <hotplace/sdk/net/tls/quic/quic.hpp>
#include <hotplace/sdk/net/tls/quic/quic_encoded.hpp>
#include <hotplace/sdk/net/tls/quic_session.hpp>
#include <hotplace/sdk/net/tls/tls/tls.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

constexpr char constexpr_off_bit[] = "OFF bit (0x04)";
constexpr char constexpr_len_bit[] = "LEN bit (0x02)";
constexpr char constexpr_fin_bit[] = "FIN bit (0x01)";

constexpr char constexpr_type[] = "type";
constexpr char constexpr_stream_id[] = "stream id";
constexpr char constexpr_offset[] = "offset";
constexpr char constexpr_length[] = "length";
constexpr char constexpr_stream_data[] = "stream data";
constexpr char constexpr_unitype[] = "uni type";  // uni-directional

quic_frame_http3_stream::quic_frame_http3_stream(tls_session* session, uint8 type) : quic_frame_stream(session, type), _unitype(0) {}

quic_frame_http3_stream::~quic_frame_http3_stream() {}

return_t quic_frame_http3_stream::do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto type = get_type();
        bool offbit = (type & quic_frame_stream_off) ? true : false;
        bool lenbit = (type & quic_frame_stream_len) ? true : false;
        bool finbit = (type & quic_frame_stream_fin) ? true : false;

        payload pl;
        pl << new payload_member(new quic_encoded(uint64(0)), constexpr_stream_id)                 //
           << new payload_member(new quic_encoded(uint64(0)), constexpr_offset, constexpr_offset)  //
           << new payload_member(new quic_encoded(uint64(0)), constexpr_length, constexpr_length)  //
           << new payload_member(binary_t(), constexpr_stream_data);
        pl.set_group(constexpr_offset, offbit);
        pl.set_group(constexpr_length, lenbit);
        if (lenbit) {
            pl.set_reference_value(constexpr_stream_data, constexpr_length);
        }
        ret = pl.read(stream, size, pos);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        auto stream_id = pl.t_value_of<uint64>(constexpr_stream_id);
        auto offset = offbit ? pl.t_value_of<uint64>(constexpr_offset) : 0;
        binary_t stream_data;
        pl.get_binary(constexpr_stream_data, stream_data);

        if (offset > static_cast<uint64>(static_cast<size_t>(-1))) {
            ret = errorcode_t::out_of_range;
            __leave2;
        }
        auto data_offset = static_cast<size_t>(offset);
        if (stream_data.size() > (static_cast<size_t>(-1) - data_offset)) {
            ret = errorcode_t::out_of_range;
            __leave2;
        }

        auto session = get_session();
        auto& streams = session->get_quic_session().get_streams();
        bool unidirectional = streams.is_unidirectional_stream(stream_id);
        const uint64 unknown_unistream_type = static_cast<uint64>(-1);
        streams.reserve(stream_id, unidirectional ? unknown_unistream_type : 0, bin_wait_fin);

        ret = streams.write(stream_id, data_offset, stream_data.data(), stream_data.size(), finbit ? bin_set_fin : 0);
        if ((errorcode_t::success != ret) && (errorcode_t::do_nothing != ret)) {
            __leave2;
        }
        ret = errorcode_t::success;

        uint64 unitype = 0;
        bool unitype_known = false;
        if (unidirectional) {
            ret = streams.get_unistream_type(stream_id, unitype);
            unitype_known = (errorcode_t::success == ret) && (unknown_unistream_type != unitype);
            ret = errorcode_t::success;

            // The HTTP/3 stream type is a QUIC variable-length integer at stream offset zero.
            // Do not infer it from the first byte of an out-of-order payload fragment.
            if (false == unitype_known) {
                bool type_decoded = false;
                ret = streams.peek(stream_id, [&](const binary_t& bin, size_t& cursor) -> return_t {
                    if (bin.empty()) {
                        return errorcode_t::more_data;
                    }
                    size_t type_pos = 0;
                    auto parse_type_ret = quic_read_vle_int(bin.data(), bin.size(), type_pos, unitype);
                    if (errorcode_t::success == parse_type_ret) {
                        cursor = type_pos;
                        type_decoded = true;
                    }
                    return parse_type_ret;
                });
                if ((errorcode_t::more_data == ret) || (errorcode_t::fragmented == ret) || (errorcode_t::bad_data == ret)) {
                    ret = errorcode_t::success;
                }
                if (errorcode_t::success != ret) {
                    __leave2;
                }
                if (type_decoded) {
                    ret = streams.set_unistream_type(stream_id, unitype);
                    if (errorcode_t::success != ret) {
                        __leave2;
                    }
                    unitype_known = true;
                }
            }
        } else {
            unitype_known = true;
        }

        /*
         * Keep the raw QUIC stream offsets in the container. For a unidirectional
         * stream this includes the stream-type varint at offset zero. This allows a
         * nonzero-offset frame to arrive before the stream type without shifting or
         * misclassifying its payload.
         */
        bool parsed_to_contiguous_end = false;
        if (unitype_known) {
            ret = streams.peek(stream_id, [&](const binary_t& bin, size_t& cursor) -> return_t {
                if (unidirectional && (0 == cursor)) {
                    return errorcode_t::more_data;  // stream type prefix has not been consumed
                }
                if (cursor > bin.size()) {
                    return errorcode_t::more_data;
                }
                if (cursor == bin.size()) {
                    parsed_to_contiguous_end = true;
                    return errorcode_t::success;
                }

                return_t parse_ret = errorcode_t::success;
                switch (unitype) {
                    case h3_control_stream: {
                        http3_frames frames;
                        parse_ret = frames.read(session, bin.data(), bin.size(), cursor);
                    } break;
                    case h3_qpack_encoder_stream:
                    case h3_qpack_decoder_stream: {
                        auto complete_end = detail::qpack_complete_prefix(bin, cursor, unitype);
                        if (complete_end > cursor) {
                            qpack_encoder encoder;
                            std::list<http_compression_decode_t> kv;
                            auto& dyntable = session->get_quic_session().get_dynamic_table();
                            auto qpack_type = (h3_qpack_encoder_stream == unitype) ? qpack_quic_stream_encoder : qpack_quic_stream_decoder;
                            parse_ret = encoder.decode(&dyntable, bin.data(), complete_end, cursor, kv, qpack_type);
                        }
                        if ((errorcode_t::success == parse_ret) && (cursor < bin.size())) {
                            parse_ret = errorcode_t::more_data;
                        }
                    } break;
                    case h3_push_stream: {
                        parse_ret = errorcode_t::not_implemented;
                    } break;
                    default: {
                        // Unknown unidirectional stream types are ignored by HTTP/3.
                        cursor = bin.size();
                    } break;
                }

                parsed_to_contiguous_end = (errorcode_t::success == parse_ret) && (cursor == bin.size());
                return parse_ret;
            });

            // A partial HTTP/3 frame or QPACK instruction is expected while the
            // stream is still arriving. Its parse cursor is retained by peek().
            if ((errorcode_t::more_data == ret) || (errorcode_t::fragmented == ret) || (errorcode_t::bad_data == ret)) {
                ret = errorcode_t::success;
            }
            if (errorcode_t::success != ret) {
                __leave2;
            }
        }

        // Destructive consumption is deferred until FIN and complete byte coverage.
        // QPACK/control parsing above remains non-destructive and cursor-based.
        if (streams.is_ready_to_consume(stream_id)) {
            if ((false == unitype_known) || (false == parsed_to_contiguous_end)) {
                ret = errorcode_t::bad_request;
                __leave2;
            }
            binary_t consumed;
            ret = streams.consume(stream_id, consumed);
            if (errorcode_t::more_data == ret) {
                ret = errorcode_t::success;
            }
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_quic_frame, [&](basic_stream& dbs) -> void {
                auto tlsadvisor = tls_advisor::get_instance();
                dbs.println("   > %s %i", constexpr_fin_bit, finbit);
                dbs.println("   > %s %i", constexpr_len_bit, lenbit);
                dbs.println("   > %s %i", constexpr_off_bit, offbit);
                dbs.println("   > %s 0x%I64x (%I64i) %s", constexpr_stream_id, stream_id, stream_id, tlsadvisor->nameof_quic_streamid_type(stream_id).c_str());
                if (unidirectional && unitype_known) {
                    auto resource = http_resource::get_instance();
                    dbs.println("    > %s", resource->get_h3_stream_name(static_cast<uint8>(unitype)).c_str());
                }
                dbs.println("   > %s 0x%zx (%zi)", constexpr_stream_data, stream_data.size(), stream_data.size());
                if (check_trace_level(loglevel_t::loglevel_debug)) {
                    dump_memory(stream_data, &dbs, 16, 5, 0x0, dump_notrunc);
                }
            });
        }
#endif
    }
    __finally2 {}
    return ret;
}

return_t quic_frame_http3_stream::do_write_body(tls_direction_t dir, binary_t& bin) {
    return_t ret = errorcode_t::success;
    if (get_publisher()) {
        get_publisher()->consume(get_packet(), bin.size(), [&](segment_t& segment) -> return_t {
            binary_t temp;
            uint8 type = quic_frame_type_stream | quic_frame_stream_len;
            if (segment.pos) {
                type |= quic_frame_stream_off;
            }
            quic_write_vle_int(type, temp);
            quic_write_vle_int(_stream_id, temp);
            if (segment.pos) {
                quic_write_vle_int(segment.pos, temp);
            }

            segment.calc(bin.size() + temp.size());

            quic_write_vle_int(segment.len, temp);

            auto session = get_session();
            auto& streams = session->get_quic_session().get_streams();
            if (streams.is_unidirectional_stream(_stream_id)) {
                if (false == streams.exist(_stream_id)) {
                    quic_write_vle_int(_unitype, temp);
                    segment.calc(bin.size() + temp.size());
                }
            }

            return do_write_body(dir, segment.stream, segment.size, segment.pos, segment.len, bin);
        });
    }
    return ret;
}

return_t quic_frame_http3_stream::do_write_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t pos, size_t len, binary_t& bin) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (size && (nullptr == stream)) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        // size_t snapshot = bin.size();

        uint8 type = quic_frame_type_stream;
        type |= quic_frame_stream_len;
        if (pos) {
            type |= quic_frame_stream_off;
        }
        if (size == pos + len) {
            type |= quic_frame_stream_fin;
        }

        set_type(type);

        auto session = get_session();
        auto& streams = session->get_quic_session().get_streams();
        auto is_begin = false;
        size_t slen = len;
        if (streams.is_unidirectional_stream(_stream_id)) {
            is_begin = streams.reserve(_stream_id, _unitype);
            if (is_begin) {
                quic_encoded encoded_unitype(_unitype);
                slen += encoded_unitype.lsize();
            } else {
                uint64 unitype = 0;
                if (errorcode_t::success == streams.get_unistream_type(_stream_id, unitype)) {
                    _unitype = unitype;
                }
            }
            streams.append(_stream_id, stream + pos, len);
        }

        payload pl;
        pl << new payload_member(new quic_encoded(type), constexpr_type)                              //
           << new payload_member(new quic_encoded(uint64(_stream_id)), constexpr_stream_id)           //
           << new payload_member(new quic_encoded(uint64(pos)), constexpr_offset, constexpr_offset)   //
           << new payload_member(new quic_encoded(uint64(slen)), constexpr_length, constexpr_length)  //
           << new payload_member(new quic_encoded(_unitype), constexpr_unitype, constexpr_unitype)    //
           << new payload_member(stream + pos, len, false, constexpr_stream_data);
        pl.set_group(constexpr_offset, (pos > 0));
        pl.set_group(constexpr_unitype, is_begin);
        pl.write(bin);

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_quic_frame, [&](basic_stream& dbs) -> void {
                auto tlsadvisor = tls_advisor::get_instance();
                dbs.println(ANSI_ESCAPE "1;34m  + frame %s 0x%x(%i)" ANSI_ESCAPE "0m", tlsadvisor->nameof_quic_frame(type).c_str(), type, type);
                dbs.println("   > %s 0x%zx (%zi)", constexpr_offset, pos, pos);
                dbs.println("   > %s 0x%zx (%zi)" ANSI_ESCAPE "0m", constexpr_length, len, len);
                dbs.println("   > %s 0x%I64x (%I64i) %s", constexpr_stream_id, _stream_id, _stream_id, tlsadvisor->nameof_quic_streamid_type(_stream_id).c_str());
                auto resource = http_resource::get_instance();
                dbs.println("    > %s", resource->get_h3_stream_name(_unitype).c_str());
            });
        }
#endif
    }
    __finally2 {}

    return ret;
}

void quic_frame_http3_stream::set(uint64 stream_id, uint64 unitype) {
    _stream_id = stream_id;
    _unitype = unitype;
}

void quic_frame_http3_stream::set(uint64 stream_id, uint8 unitype) {
    quic_frame_stream::set(stream_id, unitype);
    _unitype = unitype;
}

http3_frames& quic_frame_http3_stream::get_frames() { return _frames; }

}  // namespace net
}  // namespace hotplace
