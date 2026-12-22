/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   network_protocol.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <algorithm>
#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/nostd/list.hpp>
#include <hotplace/sdk/base/nostd/memory.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/net/server/network_protocol.hpp>
#include <hotplace/sdk/net/server/network_session.hpp>
#include <new>
#include <utility>

namespace hotplace {
namespace net {

network_protocol_session::network_protocol_session() : _session_data(nullptr) {}

network_protocol_session::~network_protocol_session() { clear_session_data(); }

return_t network_protocol_session::add_session_data(network_session_data* data) {
    if (nullptr == data) {
        return errorcode_t::invalid_parameter;
    }

    critical_section_guard guard(_lock);
    if (_session_data) {
        auto iter = std::find(_session_data->begin(), _session_data->end(), data);
        if (_session_data->end() != iter) {
            return errorcode_t::already_exist;
        }
    }

    bool allocated = false;
    try {
        if (nullptr == _session_data) {
            _session_data = new session_data_list_t;
            allocated = true;
        }
        _session_data->push_back(data);
    } catch (const std::bad_alloc&) {
        if (allocated) {
            delete _session_data;
            _session_data = nullptr;
        }
        return errorcode_t::out_of_memory;
    } catch (...) {
        if (allocated) {
            delete _session_data;
            _session_data = nullptr;
        }
        return errorcode_t::unexpected;
    }

    return errorcode_t::success;
}

return_t network_protocol_session::remove_session_data(network_session_data* data) {
    if (nullptr == data) {
        return errorcode_t::invalid_parameter;
    }

    network_session_data* retired_data = nullptr;
    session_data_list_t* retired_list = nullptr;
    {
        critical_section_guard guard(_lock);
        if (nullptr == _session_data) {
            return errorcode_t::not_found;
        }

        auto iter = std::find(_session_data->begin(), _session_data->end(), data);
        if (_session_data->end() == iter) {
            return errorcode_t::not_found;
        }

        retired_data = *iter;
        _session_data->erase(iter);
        if (_session_data->empty()) {
            retired_list = _session_data;
            _session_data = nullptr;
        }
    }

    delete retired_data;
    delete retired_list;
    return errorcode_t::success;
}

return_t network_protocol_session::clear_session_data() {
    session_data_list_t* retired_list = nullptr;
    {
        critical_section_guard guard(_lock);
        retired_list = _session_data;
        _session_data = nullptr;
    }

    if (retired_list) {
        for (network_session_data* data : *retired_list) {
            delete data;
        }
        delete retired_list;
    }
    return errorcode_t::success;
}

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

return_t network_protocol::read_stream(basic_stream* stream, network_protocol_parse_result_t* result) {
    if (nullptr == stream || nullptr == result) {
        return errorcode_t::invalid_parameter;
    }

    *result = network_protocol_parse_result_t();
    return_t ret = read_stream(stream, &result->consumed_size, &result->state, &result->priority);
    result->header_ready = (protocol_state_t::header == result->state);
    return ret;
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
