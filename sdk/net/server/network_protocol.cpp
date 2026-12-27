/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   network_protocol.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/net/server/network_protocol.hpp>

namespace hotplace {
namespace net {

network_protocol::network_protocol() {
    _shared.make_share(this);
    _constraints.resize(protocol_constraints_t::protocol_constraints_the_end);
}

network_protocol::~network_protocol() {}

return_t network_protocol::is_kind_of(void* stream, size_t stream_size) const { return errorcode_t::success; }

return_t network_protocol::read_stream(basic_stream* stream, size_t* consumed_size, protocol_state_t* state, int* priority) {
    if (nullptr == stream || nullptr == consumed_size || nullptr == state) {
        return errorcode_t::invalid_parameter;
    }

    *consumed_size = stream->size();
    *state = protocol_state_t::complete;
    if (priority) {
        *priority = 0;
    }
    return errorcode_t::success;
}

return_t network_protocol::read_stream(basic_stream* stream, network_protocol_extstate* extstate, size_t* consumed_size, protocol_state_t* state, int* priority) {
    return read_stream(stream, consumed_size, state, priority);
}

return_t network_protocol::read_stream(basic_stream* stream, network_protocol_parse_result_t* result) {
    if (nullptr == stream || nullptr == result) {
        return errorcode_t::invalid_parameter;
    }

    *result = network_protocol_parse_result_t();
    return_t ret = read_stream(stream, &result->consumed_size, &result->state, &result->priority);
    result->header_ready = (protocol_state_t::header == result->state);
    return ret;
}

return_t network_protocol::read_stream(basic_stream* stream, network_protocol_extstate* extstate, network_protocol_parse_result_t* result) {
    if (nullptr == stream || nullptr == result) return errorcode_t::invalid_parameter;
    if (nullptr == extstate) {
        return read_stream(stream, result);
    }
    *result = network_protocol_parse_result_t();
    return_t ret = read_stream(stream, extstate, &result->consumed_size, &result->state, &result->priority);
    result->header_ready = (protocol_state_t::header == result->state);
    return ret;
}

network_protocol_extstate* network_protocol::create_extstate() const { return nullptr; }
network_protocol_extstate_provider::~network_protocol_extstate_provider() {
    for (auto& item : _extstates) delete item.second;
}
network_protocol_extstate* network_protocol_extstate_provider::get_protocol_extstate(network_protocol* protocol) {
    if (nullptr == protocol) return nullptr;
    const char* id = protocol->protocol_id();
    if (nullptr == id || 0 == *id) return nullptr;
    critical_section_guard guard(_extstate_lock);
    auto found = _extstates.find(id);
    if (_extstates.end() != found) return found->second;
    network_protocol_extstate* state = nullptr;
    try {
        state = protocol->create_extstate();
        if (state) _extstates.emplace(id, state);
    } catch (...) {
        delete state;
        state = nullptr;
    }
    return state;
}

return_t network_protocol::set_constraints(protocol_constraints_t id, size_t value) {
    return_t ret = errorcode_t::success;
    if (id < protocol_constraints_t::protocol_constraints_the_end) {
        _constraints[id] = value;
    } else {
        ret = errorcode_t::invalid_request;
    }
    return ret;
}

size_t network_protocol::get_constraints(protocol_constraints_t id) const {
    size_t ret_value = 0;
    if (id < protocol_constraints_t::protocol_constraints_the_end) {
        ret_value = _constraints[id];
    }
    return ret_value;
}

bool network_protocol::use_alpn() const { return false; }

int network_protocol::addref() { return _shared.addref(); }

int network_protocol::release() { return _shared.delref(); }

}  // namespace net
}  // namespace hotplace
