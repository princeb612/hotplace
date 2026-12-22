/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   network_wire_stream.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Inbound and outbound socket-side wire stream ownership.
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/net/server/network_wire_stream.hpp>
#include <new>
#include <utility>

namespace hotplace {
namespace net {

return_t network_wire_stream::enqueue_send(const binary_t& wire) {
    if (wire.empty()) {
        return errorcode_t::success;
    }

    try {
        critical_section_guard guard(_send_lock);
        get_send_queue().append(wire);
    } catch (const std::bad_alloc&) {
        return errorcode_t::out_of_memory;
    } catch (...) {
        return errorcode_t::unexpected;
    }
    return errorcode_t::success;
}

return_t network_wire_stream::enqueue_send(binary_t&& wire) {
    if (wire.empty()) {
        return errorcode_t::success;
    }

    try {
        critical_section_guard guard(_send_lock);
        get_send_queue().append(std::move(wire));
    } catch (const std::bad_alloc&) {
        return errorcode_t::out_of_memory;
    } catch (...) {
        return errorcode_t::unexpected;
    }
    return errorcode_t::success;
}

return_t network_wire_stream::flush_send(const std::function<return_t(const char*, size_t, size_t*)>& sender, bool* drained) {
    if ((nullptr == drained) || (false == (bool)sender)) {
        return errorcode_t::invalid_parameter;
    }

    *drained = false;
    critical_section_guard guard(_send_lock);
    if (_send_async_inflight) {
        return errorcode_t::success;
    }

    return_t ret = errorcode_t::success;
    while (false == get_send_queue().empty()) {
        binary_t& wire = get_send_queue().front();
        if (_send_offset > wire.size()) {
            ret = errorcode_t::unexpected;
            break;
        }

        size_t remaining = wire.size() - _send_offset;
        if (0 == remaining) {
            get_send_queue().remove_front();
            _send_offset = 0;
            continue;
        }

        size_t sent = 0;
        ret = sender((const char*)wire.data() + _send_offset, remaining, &sent);
#if defined __linux__
        if (errorcode_t::ewouldblock == ret) {
            ret = errorcode_t::success;
            break;
        }
#elif defined _WIN32 || defined _WIN64
        if (WSAEWOULDBLOCK == ret.code) {
            ret = errorcode_t::success;
            break;
        }
#endif
        if (errorcode_t::success != ret) {
            break;
        }
        if ((sent > remaining) || (0 == sent)) {
            ret = errorcode_t::unexpected;
            break;
        }

        _send_offset += sent;
        if (_send_offset == wire.size()) {
            get_send_queue().remove_front();
            _send_offset = 0;
        }
    }

    *drained = get_send_queue().empty();
    return ret;
}

return_t network_wire_stream::begin_async(const char** data, size_t* size) {
    if ((nullptr == data) || (nullptr == size)) {
        return errorcode_t::invalid_parameter;
    }

    *data = nullptr;
    *size = 0;
    critical_section_guard guard(_send_lock);
    if (_send_async_inflight) {
        return errorcode_t::invalid_context;
    }
    if (get_send_queue().empty()) {
        return errorcode_t::empty;
    }

    binary_t& wire = get_send_queue().front();
    if (_send_offset >= wire.size()) {
        return errorcode_t::unexpected;
    }

    _send_async_inflight = true;
    *data = (const char*)wire.data() + _send_offset;
    *size = wire.size() - _send_offset;
    return errorcode_t::success;
}

return_t network_wire_stream::complete_async(size_t transferred, bool succeeded, bool* drained) { return complete_async(transferred, succeeded, drained, nullptr); }

return_t network_wire_stream::complete_async(size_t transferred, bool succeeded, bool* drained, bool* discarded) {
    if (nullptr == drained) {
        return errorcode_t::invalid_parameter;
    }

    *drained = false;
    if (discarded) {
        *discarded = false;
    }
    critical_section_guard guard(_send_lock);
    if (false == _send_async_inflight) {
        return errorcode_t::invalid_context;
    }

    _send_async_inflight = false;
    return_t ret = errorcode_t::success;
    if (succeeded) {
        if (get_send_queue().empty() || (_send_offset >= get_send_queue().front().size())) {
            ret = errorcode_t::unexpected;
        } else {
            size_t remaining = get_send_queue().front().size() - _send_offset;
            if ((0 == transferred) || (transferred > remaining)) {
                ret = errorcode_t::unexpected;
            } else {
                _send_offset += transferred;
                if (_send_offset == get_send_queue().front().size()) {
                    get_send_queue().remove_front();
                    _send_offset = 0;
                }
            }
        }
    }

    if (_send_clear_pending) {
        if (discarded) {
            *discarded = true;
        }
        get_send_queue().clear();
        _send_offset = 0;
        _send_clear_pending = false;
    }
    *drained = get_send_queue().empty();
    return ret;
}

void network_wire_stream::clear_send() {
    critical_section_guard guard(_send_lock);
    if (_send_async_inflight) {
        _send_clear_pending = true;
    } else {
        get_send_queue().clear();
        _send_offset = 0;
        _send_clear_pending = false;
    }
}

return_t network_wire_stream::transfer_send_from(network_wire_stream* source) {
    if (nullptr == source) {
        return errorcode_t::invalid_parameter;
    }
    if (source == this) {
        return errorcode_t::success;
    }

    critical_section_guard source_guard(source->_send_lock);
    critical_section_guard target_guard(_send_lock);
    if (_send_async_inflight || source->_send_async_inflight || (false == get_send_queue().empty()) || (0 != _send_offset)) {
        return errorcode_t::invalid_context;
    }

    get_send_queue().splice(get_send_queue().end(), source->get_send_queue());
    _send_offset = source->_send_offset;
    _send_clear_pending = source->_send_clear_pending;
    source->_send_offset = 0;
    source->_send_clear_pending = false;
    return errorcode_t::success;
}

return_t network_wire_stream::attach_send(socket_context_t* context) {
    if (nullptr == context) {
        return errorcode_t::invalid_parameter;
    }

    if (context->wire_stream && (context->wire_stream != context->wire_stream_owner.get()) && (context->wire_stream != this)) {
        return errorcode_t::invalid_context;
    }

    if (context->wire_stream_owner) {
        return_t ret = transfer_send_from(context->wire_stream_owner.get());
        if (errorcode_t::success != ret) {
            return ret;
        }
        context->wire_stream_owner.reset();
    }

    context->wire_stream = this;
    return errorcode_t::success;
}

}  // namespace net
}  // namespace hotplace
