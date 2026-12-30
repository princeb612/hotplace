/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   network_stream.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   network_stream implementation.
 *
 * Revision History
 * Date         Name                Description
 */

#include <cstdlib>
#include <cstring>
#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/nostd/memory.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/net/basic/server_socket.hpp>
#include <hotplace/sdk/net/server/netstream_data.hpp>
#include <hotplace/sdk/net/server/network_protocol.hpp>
#include <hotplace/sdk/net/server/network_protocol_group.hpp>
#include <hotplace/sdk/net/server/network_stream.hpp>
#include <hotplace/sdk/net/server/protocol_stream.hpp>
#include <hotplace/sdk/net/server/read_queue.hpp>
#include <new>
#include <utility>

namespace hotplace {
namespace net {

network_stream::network_stream() : _send_offset(0), _send_async_inflight(false), _send_prepare_inflight(false), _send_abort_pending(false), _send_clear_pending(false) {}

network_stream::~network_stream() {
    critical_section_guard guard(_send_lock);
    get_send_queue().clear();
    _send_offset = 0;
    _send_async_inflight = false;
    _send_prepare_inflight = false;
    _send_abort_pending = false;
    _send_clear_pending = false;
}

return_t network_stream::enqueue_send_queue(send_queue<network_protocol_send_t>* staged) {
    if (nullptr == staged) {
        return errorcode_t::invalid_parameter;
    }
    if (staged->empty()) {
        return errorcode_t::success;
    }

    critical_section_guard guard(_send_lock);
    if (protocol_send_abort == staged->front().kind) {
        if (_send_async_inflight || _send_prepare_inflight) {
            /*
             * The leased head may still be referenced by WSASend or by an
             * Adapter preparation call outside this queue lock. Keep that
             * node stable, discard later queued data, and place the abort
             * marker immediately after it. The lease settlement retires the
             * head and preserves the marker.
             */
            if (false == get_send_queue().empty()) {
                auto next = get_send_queue().begin();
                ++next;
                get_send_queue().remove(next, get_send_queue().end());
            }
            get_send_queue().splice(get_send_queue().end(), *staged);
            _send_abort_pending = true;
            _send_clear_pending = false;
            return errorcode_t::success;
        }
        get_send_queue().clear();
        _send_offset = 0;
        _send_abort_pending = false;
        _send_clear_pending = false;
    }
    get_send_queue().splice(get_send_queue().end(), *staged);
    return errorcode_t::success;
}

return_t network_stream::enqueue_send(const byte_t* data, size_t size) {
    if (nullptr == data || 0 == size) {
        return errorcode_t::invalid_parameter;
    }

    critical_section_guard guard(_send_lock);
    if ((false == get_send_queue().empty()) && (protocol_send_data != get_send_queue().back().kind)) {
        return errorcode_t::invalid_context;
    }

    try {
        network_protocol_send_t send_item;
        send_item.kind = protocol_send_data;
        send_item.data.assign(data, data + size);
        get_send_queue().append(std::move(send_item));
    } catch (const std::bad_alloc&) {
        return errorcode_t::out_of_memory;
    } catch (...) {
        return errorcode_t::unexpected;
    }
    return errorcode_t::success;
}

return_t network_stream::flush_send(server_socket* adapter, socket_context_t* context, bool* drained, bool settle_disposition) {
    if (nullptr == adapter || nullptr == context || nullptr == drained) {
        return errorcode_t::invalid_parameter;
    }
    *drained = false;

    return_t ret = errorcode_t::success;
    size_t queued_items = 0;
    bool queue_snapshot_taken = false;
    for (;;) {
        const char* send_data = nullptr;
        size_t size_remaining = 0;
        {
            critical_section_guard guard(_send_lock);
            if (_send_async_inflight || _send_prepare_inflight) {
                return errorcode_t::success;
            }
            if (false == queue_snapshot_taken) {
                queued_items = get_send_queue().size();
                queue_snapshot_taken = true;
            }
            if (0 == queued_items) {
                *drained = get_send_queue().empty() || protocol_send_close_after_flush == get_send_queue().front().kind;
                return ret;
            }

            /*
             * Abort is immediate: do not flush wire bytes that have not reached
             * the socket. A close-after-flush marker waits for the Session-owned
             * Wire FIFO to drain in the coordinator.
             */
            if ((false == get_send_queue().empty()) && (protocol_send_abort == get_send_queue().front().kind)) {
                if (settle_disposition) {
                    get_send_queue().remove_front();
                    _send_offset = 0;
                    if (context->wire_stream) {
                        context->wire_stream->clear_send();
                    }
                    return errorcode_t::disconnect;
                }
                return errorcode_t::success;
            }

            if (get_send_queue().empty() || (protocol_send_data != get_send_queue().front().kind)) {
                *drained = (errorcode_t::success == ret) && (get_send_queue().empty() || protocol_send_close_after_flush == get_send_queue().front().kind);
                return ret;
            }

            network_protocol_send_t& send_item = get_send_queue().front();
            if (_send_offset > send_item.data.size()) {
                get_send_queue().clear();
                _send_offset = 0;
                return errorcode_t::unexpected;
            }
            size_remaining = send_item.data.size() - _send_offset;
            if (0 == size_remaining) {
                get_send_queue().remove_front();
                _send_offset = 0;
                if (queued_items > 0) {
                    --queued_items;
                }
                continue;
            }

            /*
             * Reserve the exact FIFO head and offset before dropping the lock.
             * Producers may append behind it; abort/clear defer retirement until
             * this Adapter call settles, so send_data remains valid.
             */
            _send_prepare_inflight = true;
            send_data = (const char*)send_item.data.data() + _send_offset;
        }

        size_t cbsent = 0;
        bool would_block = false;
        /*
         * Adapters serialize cleartext into the Session-owned Wire FIFO.
         * Adapter/TLS work is deliberately outside the Network Send Queue lock.
         */
        ret = adapter->prepare_send(context, send_data, size_remaining, &cbsent);
        if (adapter->support_tls() && (errorcode_t::not_supported == ret || errorcode_t::exceed == ret)) {
            /*
             * Trial TLS 1.2 may need a synchronous renegotiation flight before
             * it can accept this application record. Preserve that established
             * control path while ordinary records remain queue-only here.
             */
            ret = adapter->send(context, send_data, size_remaining, &cbsent);
        }
#if defined __linux__
        if (errorcode_t::ewouldblock == ret) {
            ret = errorcode_t::success;
            cbsent = 0;
            would_block = true;
        }
#elif defined _WIN32 || defined _WIN64
        if (WSAEWOULDBLOCK == ret.code) {
            ret = errorcode_t::success;
            cbsent = 0;
            would_block = true;
        }
#endif

        bool continue_preparing = false;
        {
            critical_section_guard guard(_send_lock);
            if (false == _send_prepare_inflight) {
                return errorcode_t::unexpected;
            }
            _send_prepare_inflight = false;

            if (_send_abort_pending) {
                /*
                 * Abort supersedes the leased cleartext remainder. The abort
                 * marker stays queued for Session disposition settlement.
                 */
                if (false == get_send_queue().empty()) {
                    get_send_queue().remove_front();
                }
                _send_offset = 0;
                _send_abort_pending = false;
                _send_clear_pending = false;
            } else if (_send_clear_pending) {
                get_send_queue().clear();
                _send_offset = 0;
                _send_clear_pending = false;
            } else if (errorcode_t::success != ret) {
                get_send_queue().clear();
                _send_offset = 0;
            } else {
                if (get_send_queue().empty() || (protocol_send_data != get_send_queue().front().kind) || (_send_offset > get_send_queue().front().data.size())) {
                    return errorcode_t::unexpected;
                }
                size_t remaining = get_send_queue().front().data.size() - _send_offset;
                if ((cbsent > remaining) || ((0 == cbsent) && (0 != remaining))) {
                    if (would_block && (0 == cbsent)) {
                        /* would-block leaves the exact head and offset queued */
                        *drained = false;
                        return errorcode_t::success;
                    }
                    get_send_queue().clear();
                    _send_offset = 0;
                    return errorcode_t::unexpected;
                }

                _send_offset += cbsent;
                if (_send_offset == get_send_queue().front().data.size()) {
                    get_send_queue().remove_front();
                    _send_offset = 0;
                    if (queued_items > 0) {
                        --queued_items;
                    }
                    continue_preparing = (queued_items > 0) && (false == get_send_queue().empty()) && (protocol_send_data == get_send_queue().front().kind);
                }
            }

            *drained = (errorcode_t::success == ret) && (get_send_queue().empty() || protocol_send_close_after_flush == get_send_queue().front().kind);
        }

        if (errorcode_t::success != ret) {
            return ret;
        }
        if (continue_preparing) {
            continue;
        }
        return ret;
    }
}

return_t network_stream::peek_disposition(network_protocol_send_kind_t* disposition) {
    if (nullptr == disposition) {
        return errorcode_t::invalid_parameter;
    }
    *disposition = protocol_send_data;

    critical_section_guard guard(_send_lock);
    if (_send_async_inflight || _send_prepare_inflight || get_send_queue().empty() || (protocol_send_data == get_send_queue().front().kind)) {
        return errorcode_t::empty;
    }
    *disposition = get_send_queue().front().kind;
    return errorcode_t::success;
}

return_t network_stream::take_disposition(network_protocol_send_kind_t* disposition) {
    if (nullptr == disposition) {
        return errorcode_t::invalid_parameter;
    }
    *disposition = protocol_send_data;

    critical_section_guard guard(_send_lock);
    if (_send_async_inflight || _send_prepare_inflight || get_send_queue().empty() || (protocol_send_data == get_send_queue().front().kind)) {
        return errorcode_t::empty;
    }
    *disposition = get_send_queue().front().kind;
    get_send_queue().remove_front();
    _send_offset = 0;
    return errorcode_t::success;
}

return_t network_stream::begin_async(const char** data, size_t* size) {
    if ((nullptr == data) || (nullptr == size)) {
        return errorcode_t::invalid_parameter;
    }

    *data = nullptr;
    *size = 0;
    critical_section_guard guard(_send_lock);
    if (_send_async_inflight || _send_prepare_inflight) {
        return errorcode_t::invalid_context;
    }
    if (get_send_queue().empty() || (protocol_send_data != get_send_queue().front().kind)) {
        return errorcode_t::empty;
    }

    network_protocol_send_t& send_item = get_send_queue().front();
    if ((_send_offset >= send_item.data.size())) {
        return errorcode_t::unexpected;
    }

    _send_async_inflight = true;
    *data = (const char*)send_item.data.data() + _send_offset;
    *size = send_item.data.size() - _send_offset;
    return errorcode_t::success;
}

return_t network_stream::complete_async(size_t transferred, bool succeeded, bool* drained) {
    if (nullptr == drained) {
        return errorcode_t::invalid_parameter;
    }

    *drained = false;
    critical_section_guard guard(_send_lock);
    if (false == _send_async_inflight) {
        return errorcode_t::invalid_context;
    }

    _send_async_inflight = false;
    if (_send_abort_pending) {
        /*
         * Abort supersedes the unsent suffix of the leased head. The marker
         * remains at the front for the owning Session's abort state machine.
         */
        if (false == get_send_queue().empty()) {
            get_send_queue().remove_front();
        }
        _send_offset = 0;
        _send_abort_pending = false;
        _send_clear_pending = false;
    } else if (_send_clear_pending) {
        get_send_queue().clear();
        _send_offset = 0;
        _send_clear_pending = false;
    } else if (succeeded) {
        if (get_send_queue().empty() || (protocol_send_data != get_send_queue().front().kind) || (_send_offset >= get_send_queue().front().data.size())) {
            return errorcode_t::unexpected;
        }
        size_t remaining = get_send_queue().front().data.size() - _send_offset;
        if ((0 == transferred) || (transferred > remaining)) {
            return errorcode_t::unexpected;
        }
        _send_offset += transferred;
        if (_send_offset == get_send_queue().front().data.size()) {
            get_send_queue().remove_front();
            _send_offset = 0;
        }
    }

    *drained = get_send_queue().empty();
    return errorcode_t::success;
}

return_t network_stream::clear_send() {
    critical_section_guard guard(_send_lock);
    if (_send_async_inflight || _send_prepare_inflight) {
        _send_clear_pending = true;
    } else {
        get_send_queue().clear();
        _send_offset = 0;
        _send_abort_pending = false;
        _send_clear_pending = false;
    }
    return errorcode_t::success;
}

return_t network_stream::dispatch_protocol_read(network_protocol_group* protocol_group, network_protocol* selected_protocol, protocol_stream* target,
                                                network_protocol_extstate_provider* extstate_provider, network_protocol_parse_result_t* output_parse_result) {
    if (output_parse_result) {
        *output_parse_result = network_protocol_parse_result_t();
    }
    return_t ret = errorcode_t::success;
    return_t test = errorcode_t::success;

    basic_stream bufstream;

    protocol_state_t state = protocol_state_t::invalid;
    size_t message_size = 0;
    size_t roll_count = 0;
    bool _run = true;
    int priority = 0;
    bool stop_after_message = false;
    network_protocol_parse_result_t parse_result;

    read_queue& input = get_read_queue();
    critical_section_guard guard(input._read_lock);

    for (netstream_data* buffer_object : input._read_queue) {
        roll_count++;

        network_protocol* protocol = selected_protocol;
        test = bufstream.write(buffer_object->content(), buffer_object->size()); /* append */
        if (errorcode_t::success != test) {
            ret = test;
            _run = false;
            break;
        }

        /*
         * Protocol classification and parsing operate on the complete input
         * batch already admitted to this Read Queue. Accumulate every queued
         * node before parsing so suffix bytes after a stop boundary are present
         * in bufstream, and a fully buffered body suppresses premature 100-continue.
         */
        if (buffer_object != input._read_queue.back()) {
            continue;
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_consume, [&](basic_stream& dbs) -> void {
                dbs << "[ns] protocol input size=" << bufstream.size() << "\n";
                dump_memory(bufstream.data(), bufstream.size(), &dbs, 16, 2, 0, dump_notrunc);
            });
        }
#endif
        if (nullptr == protocol) {
            test = protocol_group->is_kind_of(bufstream.data(), bufstream.size(), &protocol);  // reference counter ++
        } else {
            test = errorcode_t::success;
        }
#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_consume, [&](basic_stream& dbs) -> void {
                dbs << "[ns] protocol classify result=" << (int)test << " protocol=" << (protocol ? protocol->protocol_id() : "(none)") << "\n";
            });
        }
#endif

        if (errorcode_t::more_data == test) {
            ret = test;
        } else if (errorcode_t::success == test) {
            auto lambda_deleter = [](network_protocol* object) -> void {
                if (object) {
                    object->release();
                }
            };
            auto protocol_ptr = custom::make_promise_on_destruction<network_protocol>(nullptr == selected_protocol ? protocol : nullptr, lambda_deleter);
            network_protocol* protocol_interpreter = (nullptr == selected_protocol) ? protocol_ptr.get() : selected_protocol;

            parse_result = network_protocol_parse_result_t();
            network_protocol_extstate* extstate = extstate_provider ? extstate_provider->get_protocol_extstate(protocol_interpreter) : nullptr;
            test = protocol_interpreter->read_stream(&bufstream, extstate, &parse_result);
#if defined DEBUG
            if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
                trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_consume, [&](basic_stream& dbs) -> void {
                    dbs << "[ns] protocol parse result=" << (int)test << " state=" << (int)parse_result.state << " consumed=" << parse_result.consumed_size
                        << " size=" << bufstream.size() << "\n";
                });
            }
#endif
            message_size = parse_result.consumed_size;
            state = parse_result.state;
            priority = parse_result.priority;
            stop_after_message = parse_result.stop_after_message;
            if (output_parse_result) {
                *output_parse_result = parse_result;
            }
            if (errorcode_t::more_data == test) {
                state = protocol_state_t::data;
            } else if (errorcode_t::success != test) {
                ret = test;
                state = protocol_state_t::forged;
                _run = false;
            }

            if (protocol_state_t::complete == state && (0 == message_size || message_size > bufstream.size())) {
                ret = errorcode_t::bad_data;
                state = protocol_state_t::forged;
                _run = false;
            }

            if (protocol_state_t::invalid == state) {
                ret = errorcode_t::bad_data;
                state = protocol_state_t::forged;
                _run = false;
            }

            switch (state) {
                case protocol_state_t::complete: {
                    /*
                     * Prepare the retained suffix before publishing the parsed
                     * unit downstream. No allocation may be needed after that
                     * publication succeeds.
                     */
                    netstream_data* suffix_node = nullptr;
                    byte_t* suffix_data = nullptr;
                    size_t suffix_size = 0;
                    size_t queued_size = 0;
                    for (netstream_data* queued : input._read_queue) {
                        size_t next_size = queued_size + queued->size();
                        if ((nullptr == suffix_node) && (queued_size <= message_size) && (message_size < next_size)) {
                            suffix_node = queued;
                            suffix_size = next_size - message_size;
                        }
                        queued_size = next_size;
                    }

                    if (message_size > queued_size) {
                        ret = errorcode_t::bad_data;
                        state = protocol_state_t::forged;
                        _run = false;
                        break;
                    }

                    if (nullptr != suffix_node) {
                        suffix_data = static_cast<byte_t*>(malloc(suffix_size));
                        if (nullptr == suffix_data) {
                            ret = errorcode_t::out_of_memory;
                            _run = false;
                            break;
                        }
                        memcpy(suffix_data, bufstream.data() + message_size, suffix_size);
                    }

                    ret = target->get_read_queue().produce(bufstream.data(), message_size, buffer_object->get_sockaddr());
                    if (errorcode_t::success != ret) {
                        if (suffix_data) {
                            free(suffix_data);
                        }
                        _run = false;
                        break;
                    }

                    /* Delivery succeeded: retire the prefix and install the
                     * preallocated suffix using only non-failing operations. */
                    if (nullptr != suffix_node) {
                        while (input._read_queue.front() != suffix_node) {
                            netstream_data* queued = input._read_queue.front();
                            queued->release();
                            input._read_queue.pop_front();
                        }
                        free(suffix_node->_ptr);
                        suffix_node->_ptr = suffix_data;
                        suffix_node->_size = suffix_size;
                        suffix_node->_priority = priority;
                        suffix_data = nullptr;
                    } else {
                        size_t consumed = message_size;
                        while (consumed > 0) {
                            netstream_data* queued = input._read_queue.front();
                            consumed -= queued->size();
                            queued->release();
                            input._read_queue.pop_front();
                        }
                    }

                    ret = (stop_after_message || input._read_queue.empty()) ? errorcode_t::success : errorcode_t::more_data;
                    _run = false;
#if defined DEBUG
                    if (istraceable(trace_category_t::trace_category_net)) {
                        trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_consume,
                                          [&](basic_stream& dbs) -> void { dbs.println("* protocol complete %zi out of %zi", message_size, bufstream.size()); });
                    }
#endif
                } break;
                case protocol_state_t::forged:
                case protocol_state_t::crash:
                case protocol_state_t::large: {
                    _run = false;
                } break;
                default:
                    break;
            }

            if (false == _run) {
                break;
            }
        } else {
            // not in (errorcode_t::success, errorcode_t::more_data)
            while (roll_count--) {
                buffer_object = input._read_queue.front();
                buffer_object->release();
                input._read_queue.pop_front();
            }

            break;
        }
    }  // for-loop

    switch (state) {
        case protocol_state_t::complete:
            /* Prefix retirement and suffix installation are committed in the
             * parser branch only after downstream delivery succeeds. */
            break;
        case protocol_state_t::forged:
        case protocol_state_t::crash:
        case protocol_state_t::large:
            input.clear_locked();
            break;
        default:
            break;
    }

    return ret;
}

}  // namespace net
}  // namespace hotplace
