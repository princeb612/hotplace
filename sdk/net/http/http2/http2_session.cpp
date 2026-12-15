/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_session.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 *
 *
 * TODO
 *      priority
 */

#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/io/system/types.hpp>
#include <hotplace/sdk/net/http/hpack/hpack_dynamic_table.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_alt_svc.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_builder.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_continuation.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_data.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_goaway.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_headers.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_ping.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_priority.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_rst_stream.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_settings.hpp>
#include <hotplace/sdk/net/http/http2/http2_frame_window_update.hpp>
#include <hotplace/sdk/net/http/http2/http2_serverpush.hpp>
#include <hotplace/sdk/net/http/http2/http2_session.hpp>
#include <hotplace/sdk/net/http/http_request.hpp>
#include <hotplace/sdk/net/http/http_resource.hpp>
#include <hotplace/sdk/net/http/http_server.hpp>
#include <hotplace/sdk/net/server/network_session.hpp>
#include <limits>

namespace hotplace {
namespace net {

namespace {

bool parse_http2_content_length(http_request& request, uint64& content_length, bool& present) {
    const auto values = request.get_http_header().get_all("content-length");
    present = false;
    content_length = 0;

    for (const auto& raw_value : values) {
        size_t begin = 0;
        size_t end = raw_value.size();
        while ((begin < end) && ((' ' == raw_value[begin]) || ('\t' == raw_value[begin]))) {
            ++begin;
        }
        while ((end > begin) && ((' ' == raw_value[end - 1]) || ('\t' == raw_value[end - 1]))) {
            --end;
        }
        if (begin == end) {
            return false;
        }

        uint64 parsed = 0;
        for (size_t i = begin; i < end; ++i) {
            const char ch = raw_value[i];
            if ((ch < '0') || (ch > '9')) {
                return false;
            }
            const uint64 digit = static_cast<uint64>(ch - '0');
            if (parsed > ((std::numeric_limits<uint64>::max)() - digit) / 10) {
                return false;
            }
            parsed = (parsed * 10) + digit;
        }

        if (present && (parsed != content_length)) {
            return false;
        }
        content_length = parsed;
        present = true;
    }

    return true;
}

}  // namespace

http2_session::http2_session() : _last_stream_id(0), _enable_push(false) {}

http2_session& http2_session::consume(uint32 type, uint32 data_count, void* data_array[], http_server* server, http_request** request) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == data_array || nullptr == server || nullptr == request) {
            // ret = errorcode_t::invalid_parameter;
            __leave2;
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_consume, [&](basic_stream& dbs) -> void {
                netsocket_t* session_socket = (netsocket_t*)data_array[0];
                switch (type) {
                    case mux_connect:
                        dbs.println("[h2] connect %i", session_socket->event_handle->fd);
                        break;
                    case mux_read: {
                        dbs.println("[h2] read %i", session_socket->event_handle->fd);
                        byte_t* buf = (byte_t*)data_array[1];
                        size_t bufsize = (size_t)data_array[2];
                        dump_memory((byte_t*)buf, bufsize, &dbs, 16, 2, 0, dump_memory_flag_t::dump_notrunc);
                    } break;
                    case mux_disconnect:
                        dbs.println("[h2] disconnect %i", session_socket->event_handle->fd);
                        break;
                    default:
                        break;
                }
            });
        }
#endif

        // netsocket_t* session_socket = (netsocket_t*)data_array[0];
        byte_t* buf = (byte_t*)data_array[1];
        size_t bufsize = (size_t)data_array[2];

        network_session* session = (network_session*)data_array[3];

        binary_t bin_resp;
        ret = consume(buf, bufsize, request, bin_resp);

        if (session && false == bin_resp.empty()) {
            session->send(bin_resp.data(), bin_resp.size());
            if (errorcode_t::bad_data == ret) {
                network_stream* stream = session->getstream();
                if (stream) {
                    stream->set_close_after_write();
                }
            }
        }
    }
    __finally2 {}
    return *this;
}

return_t http2_session::consume(const byte_t* buf, size_t bufsize, http_request** request, binary_t& bin_resp) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == buf || nullptr == request) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        *request = nullptr;
        if (bufsize < sizeof(http2_frame_header_t)) {
            ret = errorcode_t::bad_data;
            __leave2;
        }

        constexpr char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        const uint16 sizeof_preface = 24;
        size_t pos_frame = 0;
        if (bufsize > sizeof_preface) {
            if (0 == strncmp((char*)buf, preface, sizeof_preface)) {
                pos_frame = sizeof_preface;
            }
        }

        http2_frame_header_t* hdr = (http2_frame_header_t*)(buf + pos_frame);
        auto type = hdr->type;
        uint8 flags = hdr->flags;
        uint32 stream_id = ntoh32(hdr->stream_id);

        // PUSH_PROMISE is server-to-client only. This session consumes frames
        // received by the server, so a peer-sent PUSH_PROMISE is a connection error.
        // Reject it before decoding its field block or mutating per-stream state.
        if (h2_frame_t::h2_frame_push_promise == type) {
            http2_frame_goaway goaway;
            goaway.set_last_id(_last_stream_id).set_errorcode(h2_protocol_error);
            ret = goaway.write(bin_resp);
            _flags.clear();
            _headers.clear();
            if (errorcode_t::success == ret) {
                ret = errorcode_t::bad_data;
            }
            __leave2;
        }

        uint32 mask = (h2_flag_end_stream | h2_flag_end_headers);
        http_request* req = nullptr;

        auto flags_pib = _flags.emplace(stream_id, flags);
        if (false == flags_pib.second) {
            flags_pib.first->second |= flags;
            flags = flags_pib.first->second;
        }
        auto iter = _headers.find(stream_id);
        if (_headers.end() != iter) {
            req = &iter->second;
        } else {
            req = &_headers[stream_id];  // insert
            (*req).set_hpack_dyntable(&_hpack_dyntable).set_stream_id(stream_id).set_version(2);
        }

        bool completion = (mask == (mask & flags)) ? true : false;
        bool reset = false;
        bool message_error = false;

        auto lambda_postread = [this, &bin_resp, &stream_id, &type, &req, &reset](http2_frame* frame) -> void {
            if (h2_frame_t::h2_frame_data == type) {
                http2_frame_data* frame_data = (http2_frame_data*)frame;
                req->add_content(frame_data->get_data());

                const auto content_types = req->get_http_header().get_all("Content-Type");
                const bool form_encoded = (1 == content_types.size()) && (std::string::npos != content_types.front().find("application/x-www-form-urlencoded"));
                if (form_encoded) {
                    const auto& content = req->get_content();
                    req->get_http_uri().set_query(content);
                }
            } else if (h2_frame_t::h2_frame_headers == type) {
                http2_frame_headers* frame_headers = (http2_frame_headers*)frame;
                const bool trailer_block = req->has_initial_headers_received();
                http_header* target = trailer_block ? &req->get_http_trailer() : &req->get_http_header();
                auto lambda = [&req, target, trailer_block](const std::string& name, const std::string& value) -> void {
                    if ((false == trailer_block) && (":path" == name)) {
                        req->get_http_uri().open(value);
                    }
                    target->append(name, value);
                };
                frame_headers->read_compressed_header(frame_headers->get_fragment(), lambda);
                if ((false == trailer_block) && (0 != (frame->get_flags() & h2_flag_end_headers))) {
                    req->set_initial_headers_received(true);
                }
            } else if (h2_frame_t::h2_frame_priority == type) {
            } else if (h2_frame_t::h2_frame_rst_stream == type) {
                reset = true;
            } else if (h2_frame_t::h2_frame_settings == type) {
                http2_frame_settings* frame_settings = (http2_frame_settings*)frame;

                // RFC 7541 6.5.2.  Defined SETTINGS Parameters
                // RFC 9113 6.5.2.  Defined Settings
                //                  SETTINGS_HEADER_TABLE_SIZE (0x01)
                //
                //  - http/2 frame type 4 SETTINGS
                //  > length 0x18(24) type 4 flags 00 stream identifier 00000000
                //  > flags [ ]
                //  > identifier 1 value 65536 (0x00010000)
                //  > identifier 2 value 0 (0x00000000)
                //  > identifier 4 value 6291456 (0x00600000)
                //  > identifier 6 value 262144 (0x00040000)

                uint32 table_size = 0;
                if (errorcode_t::success == frame_settings->find(h2_settings_header_table_size, table_size)) {
                    get_hpack_dyntable().set_capacity(table_size);
                }
                uint32 push = 0;
                if (errorcode_t::success == frame_settings->find(h2_settings_enable_push, push)) {
                    // RFC 7540 6.5.2.  Defined SETTINGS Parameters
                    // SETTINGS_ENABLE_PUSH (0x2)
                    enable_push(push ? true : false);
                }

                uint32 errorcode = 0;
                if (push > 1) {
                    // any value other than 0 or 1
                    errorcode = h2_protocol_error;
                }

                if (errorcode) {
                    http2_frame_goaway goaway;
                    goaway.set_stream_id(stream_id);
                    goaway.set_errorcode(errorcode);
                    goaway.write(bin_resp);
                } else {
                    http2_frame_settings resp_settings;

                    if (false == (frame->get_flags() & h2_flag_ack)) {
                        resp_settings.add(h2_settings_enable_push, push ? 1 : 0)
                            .add(h2_settings_max_concurrent_streams, 100)
                            .add(h2_settings_initial_window_size, 0xa00000);
                        resp_settings.write(bin_resp);

                        // A non-ACK SETTINGS frame must be acknowledged.
                        http2_frame_settings ack_settings;
                        ack_settings.set_flags(h2_flag_ack);
                        ack_settings.write(bin_resp);
                    }
                }
            } else if (h2_frame_t::h2_frame_ping == type) {
                frame->set_flags(h2_flag_ack);
                frame->write(bin_resp);
            } else if (h2_frame_t::h2_frame_goaway == type) {
            } else if (h2_frame_t::h2_frame_window_update == type) {
            } else if (h2_frame_t::h2_frame_continuation == type) {
                http2_frame_continuation* frame_continuation = (http2_frame_continuation*)frame;
                const bool trailer_block = req->has_initial_headers_received();
                http_header* target = trailer_block ? &req->get_http_trailer() : &req->get_http_header();
                auto lambda = [target](const std::string& name, const std::string& value) -> void { target->append(name, value); };
                frame_continuation->read_compressed_header(frame_continuation->get_fragment(), lambda);
                if ((false == trailer_block) && (0 != (frame->get_flags() & h2_flag_end_headers))) {
                    req->set_initial_headers_received(true);
                }
            }
        };

        http2_frame_builder builder;
        auto frame = builder.set(type).set(&_hpack_dyntable).build();
        if (nullptr == frame) {
            ret = errorcode_t::bad_data;
            _flags.erase(stream_id);
            _headers.erase(stream_id);
            __leave2;
        }

        ret = frame->read(buf, bufsize, pos_frame);
        if (errorcode_t::success != ret) {
            frame->release();
            _flags.erase(stream_id);
            _headers.erase(stream_id);
            __leave2;
        }

        if (h2_frame_t::h2_frame_headers == type) {
            const uint32 processed_stream_id = stream_id & 0x7fffffff;
            if (processed_stream_id > _last_stream_id) {
                _last_stream_id = processed_stream_id;
            }
        }

        lambda_postread(frame);
#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_consume, [&](basic_stream& dbs) -> void { frame->dump(&dbs); });
        }
#endif
        frame->release();

        // RFC 9113 8.1.1: Content-Length counts DATA content octets, excluding padding.
        // Validate the declaration once the initial field section is complete; reject
        // an overrun immediately and an underrun when END_STREAM completes the message.
        if (req->has_initial_headers_received()) {
            uint64 expected_content_length = 0;
            bool has_content_length = false;
            if (false == parse_http2_content_length(*req, expected_content_length, has_content_length)) {
                message_error = true;
            } else if (has_content_length) {
                const uint64 actual_content_length = static_cast<uint64>(req->get_content().size());
                if ((actual_content_length > expected_content_length) || (completion && (actual_content_length != expected_content_length))) {
                    message_error = true;
                }
            }
        }

        if (message_error) {
            http2_frame_rst_stream rst_stream;
            rst_stream.set_stream_id(stream_id);
            rst_stream.set_errorcode(h2_protocol_error);
            ret = rst_stream.write(bin_resp);
            _flags.erase(stream_id);
            _headers.erase(stream_id);
            __leave2;
        }

        /**
         * if END_HEADERS and END_STREAM is set
         * after handling DATA, HEADERS, CONTINUATION frames
         */
        if (completion) {
            *request = new http_request(*req);
        }
        if (completion || reset) {
            _flags.erase(stream_id);
            _headers.erase(stream_id);
        }
    }
    __finally2 {}
    return ret;
}

hpack_dynamic_table& http2_session::get_hpack_dyntable() { return _hpack_dyntable; }

http2_session& http2_session::enable_push(bool enable) {
    _enable_push = enable;
    return *this;
}

bool http2_session::is_push_enabled() { return _enable_push; }

}  // namespace net
}  // namespace hotplace
