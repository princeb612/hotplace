/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   network_protocol_session.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Ownership container for subordinate Network Session data.
 *
 * Revision History
 * Date         Name                Description
 */

#include <algorithm>
#include <hotplace/sdk/net/server/network_protocol_session.hpp>
#include <hotplace/sdk/net/server/network_session.hpp>
#include <new>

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

}  // namespace net
}  // namespace hotplace
