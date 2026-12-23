/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   network_session_manager.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/base/types.hpp>
#include <hotplace/sdk/net/basic/ipaddr/sdk.hpp>
#include <hotplace/sdk/net/basic/openssl/sdk.hpp>
#include <hotplace/sdk/net/basic/server_socket.hpp>
#include <hotplace/sdk/net/server/network_server.hpp>
#include <hotplace/sdk/net/server/network_session_manager.hpp>
#include <new>

namespace hotplace {
namespace net {

network_session_manager::network_session_manager() : _server_conf(nullptr), _datagram_retiring_all(false), _admission_closed(false) {}

network_session_manager::~network_session_manager() { shutdown(); }

void network_session_manager::set_server_conf(server_conf* conf) { _server_conf = conf; }

server_conf* network_session_manager::get_server_conf() { return _server_conf; }

return_t network_session_manager::connected(handle_t event_socket, sockaddr_storage_t* addr, server_socket* svr_socket, socket_context_t* socket_handle,
                                            network_session** ptr_session_object) {
    return_t ret = errorcode_t::success;
    network_session* session_object = nullptr;
    network_session* failed_session = nullptr;

    __try2 {
        if (nullptr == addr || nullptr == svr_socket || nullptr == ptr_session_object) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        *ptr_session_object = nullptr;

        critical_section_guard guard(_session_lock);
        if (_admission_closed) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        auto pairib = _session_map.emplace(event_socket, (network_session*)nullptr);
        if (true == pairib.second) {
            session_object = new network_session(svr_socket);
            server_conf* conf = get_server_conf();
            if (conf) {
                uint16 tcp_bufsize = conf->get(netserver_config_t::serverconf_tcp_bufsize);
                session_object->get_buffer()->set_bufsize(tcp_bufsize);  // 0 for default buffer size
            }
            ret = session_object->connected(event_socket, addr, socket_handle);
            if (errorcode_t::success == ret) {
                pairib.first->second = session_object;
                *ptr_session_object = session_object;
            } else {
                _session_map.erase(pairib.first);
                failed_session = session_object;
                session_object = nullptr;
            }
        } else {
            ret = errorcode_t::already_assigned;
        }
    }
    __finally2 {
        if (failed_session) {
            failed_session->release();
        }
    }

    return ret;
}

return_t network_session_manager::find(handle_t event_socket, network_session** ptr_session_object) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == ptr_session_object) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        critical_section_guard guard(_session_lock);
        if (_admission_closed) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }
        auto iter = _session_map.find(event_socket);
        if (_session_map.end() == iter) {
            ret = errorcode_t::not_found;
        } else {
            network_session* session_object = iter->second;
            session_object->addref(); /* in-use */
            *ptr_session_object = session_object;
        }
    }
    __finally2 {}

    return ret;
}

network_session* network_session_manager::operator[](handle_t event_socket) {
    network_session* ptr_session_object = nullptr;

    find(event_socket, &ptr_session_object);
    return ptr_session_object;
}

return_t network_session_manager::ready_to_close(handle_t event_socket, network_session** ptr_session_object) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == ptr_session_object) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        critical_section_guard guard(_session_lock);
        if (_admission_closed) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }
        auto iter = _session_map.find(event_socket);
        if (_session_map.end() == iter) {
            ret = errorcode_t::not_found;
        } else {
            network_session* session_object = iter->second;
            if (false == session_object->begin_retirement()) {
                ret = errorcode_t::invalid_context;
                __leave2;
            }
            *ptr_session_object = session_object;

            _session_map.erase(iter);
        }
    }
    __finally2 {}

    return ret;
}

void network_session_manager::close_operation_admission() {
    critical_section_guard guard(_session_lock);
    _admission_closed = true;
    _datagram_retiring_all = true;

    for (auto& item : _session_map) {
        item.second->close_operation_admission();
    }
    for (auto& item : _dgram_session_map) {
        item.second->close_operation_admission();
    }
}

return_t network_session_manager::snapshot_stream_sessions(std::vector<network_session*>& sessions) {
    if (false == sessions.empty()) {
        return errorcode_t::invalid_parameter;
    }
    try {
        critical_section_guard guard(_session_lock);
        sessions.reserve(_session_map.size());
        for (auto& item : _session_map) {
            network_session* session_object = item.second;
            if (SOCK_STREAM == session_object->get_server_socket()->socket_type()) {
                session_object->addref();
                sessions.push_back(session_object);
            }
        }
    } catch (const std::bad_alloc&) {
        for (network_session* session_object : sessions) {
            session_object->release();
        }
        sessions.clear();
        return errorcode_t::out_of_memory;
    } catch (...) {
        for (network_session* session_object : sessions) {
            session_object->release();
        }
        sessions.clear();
        return errorcode_t::unexpected;
    }
    return errorcode_t::success;
}

void network_session_manager::take_all_for_retirement(retirement_batch_t& batch) {
    close_operation_admission();
    critical_section_guard guard(_session_lock);
    _admission_closed = true;
    _datagram_retiring_all = true;

    /*
     * The caller keeps this batch as the independent owner across close retries.
     * Once populated, swapping with the now-empty Manager maps would transfer
     * those references back into the Manager and make the retry lose its drain set.
     */
    if (batch.sessions.empty() && batch.datagram_sessions.empty()) {
        batch.sessions.swap(_session_map);
        batch.datagram_sessions.swap(_dgram_session_map);
    }
}

void network_session_manager::begin_retirement(retirement_batch_t& batch) {
    for (auto& item : batch.sessions) {
        bool stream_socket = (SOCK_STREAM == item.second->get_server_socket()->socket_type());
        item.second->begin_retirement(stream_socket);
    }
    for (auto& item : batch.datagram_sessions) {
        item.second->begin_retirement(false);
    }
}

void network_session_manager::shutdown() {
    retirement_batch_t batch;
    take_all_for_retirement(batch);
    begin_retirement(batch);
    for (auto& item : batch.sessions) {
        item.second->release();
    }
    for (auto& item : batch.datagram_sessions) {
        item.second->release();
    }
}

return_t network_session_manager::get_dgram_session(network_session** ptr_session_object, handle_t listen_sock, server_socket* svr_socket,
                                                    socket_context_t* socket_handle) {
    if (nullptr == svr_socket || nullptr == ptr_session_object) {
        return errorcode_t::invalid_parameter;
    }
    *ptr_session_object = nullptr;
    (void)socket_handle;

    {
        critical_section_guard guard(_session_lock);
        if (_admission_closed || _datagram_retiring_all) {
            return errorcode_t::invalid_context;
        }
        auto iter = _session_map.find(listen_sock);
        if (_session_map.end() != iter) {
            network_session* session_object = iter->second;
            session_object->addref();
            *ptr_session_object = session_object;
            return errorcode_t::success;
        }
    }

    network_session* candidate = new network_session(svr_socket);
    server_conf* conf = get_server_conf();
    if (conf) {
        uint16 udp_bufsize = conf->get(netserver_config_t::serverconf_udp_bufsize);
        candidate->get_buffer()->set_bufsize(udp_bufsize);  // 0 for default buffer size
        candidate->_datagram_peer_options.peer_idle_timeout_seconds = conf->get(netserver_config_t::serverconf_peer_state_idle_timeout);
        candidate->_datagram_peer_options.peer_max_entries = conf->get(netserver_config_t::serverconf_peer_state_max_entries);
    }

    return_t ret = candidate->get_server_socket()->support_tls() ? candidate->dtls_session_open(listen_sock) : candidate->udp_session_open(listen_sock);
    if (errorcode_t::success != ret) {
        candidate->release();
        return ret;
    }

    network_session* session_object = nullptr;
    bool rejected = false;
    {
        critical_section_guard guard(_session_lock);
        if (_admission_closed || _datagram_retiring_all) {
            rejected = true;
        } else {
            auto pairib = _session_map.emplace(listen_sock, candidate);
            if (pairib.second) {
                session_object = candidate;  // the initial reference belongs to the manager
                candidate = nullptr;
            } else {
                session_object = pairib.first->second;
            }
            session_object->addref();
        }
    }
    if (candidate) {
        candidate->release();
    }
    if (rejected) {
        return errorcode_t::invalid_context;
    }

    *ptr_session_object = session_object;
    return errorcode_t::success;
}

return_t network_session_manager::get_dgram_cookie_session(network_session** ptr_session_object, handle_t listen_sock, const sockaddr_storage_t* addr,
                                                           server_socket* svr_socket, socket_context_t* socket_handle) {
    if (nullptr == addr || nullptr == svr_socket || nullptr == ptr_session_object) {
        return errorcode_t::invalid_parameter;
    }
    *ptr_session_object = nullptr;
    (void)socket_handle;

    binary_t cookie;
    generate_cookie_sockaddr(cookie, (sockaddr*)addr, sizeof(sockaddr_storage_t));

    network_session* session_object = nullptr;
    {
        critical_section_guard guard(_session_lock);
        if (_admission_closed || _datagram_retiring_all) {
            return errorcode_t::invalid_context;
        }
        auto iter = _dgram_session_map.find(cookie);
        if (_dgram_session_map.end() != iter) {
            session_object = iter->second;
            session_object->addref();
        }
    }

    if (nullptr == session_object) {
        network_session* candidate = new network_session(svr_socket, addr);
        server_conf* conf = get_server_conf();
        if (conf) {
            uint16 udp_bufsize = conf->get(netserver_config_t::serverconf_udp_bufsize);
            candidate->get_buffer()->set_bufsize(udp_bufsize);  // 0 for default buffer size
            candidate->_datagram_peer_options.peer_idle_timeout_seconds = conf->get(netserver_config_t::serverconf_peer_state_idle_timeout);
            candidate->_datagram_peer_options.peer_max_entries = conf->get(netserver_config_t::serverconf_peer_state_max_entries);
        }

        return_t open_result = candidate->dtls_session_open(listen_sock, cookie);
        if (errorcode_t::success != open_result) {
            candidate->release();
            return open_result;
        }

        bool rejected = false;
        {
            critical_section_guard guard(_session_lock);
            if (_admission_closed || _datagram_retiring_all) {
                rejected = true;
            } else {
                auto pairib = _dgram_session_map.emplace(cookie, candidate);
                if (pairib.second) {
                    session_object = candidate;  // the initial reference belongs to the manager
                    candidate = nullptr;
                } else {
                    session_object = pairib.first->second;
                }
                session_object->addref();
            }
        }
        if (candidate) {
            candidate->release();
        }
        if (rejected) {
            return errorcode_t::invalid_context;
        }
    }

    return_t ret = session_object->dtls_session_handshake();
    if (errorcode_t::success != ret) {
        network_session* manager_reference = nullptr;
        ready_to_close_dgram(addr, session_object, &manager_reference);
        if (manager_reference) {
            manager_reference->release();
        }
        session_object->release();
        return ret;
    }

#if defined DEBUG
    if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
        trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_net_produce, [&](basic_stream& dbs) -> void {
            std::string address;
            sockaddr_string(*addr, address);
            dbs.println("> session %p address %s cookie %s", session_object, address.c_str(), base16_encode(cookie).c_str());
        });
    }
#endif

    *ptr_session_object = session_object;
    return errorcode_t::success;
}

return_t network_session_manager::ready_to_close_dgram(const sockaddr_storage_t* addr, network_session* expected_session, network_session** ptr_session_object) {
    if (nullptr == addr || nullptr == expected_session || nullptr == ptr_session_object) {
        return errorcode_t::invalid_parameter;
    }
    *ptr_session_object = nullptr;

    binary_t cookie;
    generate_cookie_sockaddr(cookie, (sockaddr*)addr, sizeof(sockaddr_storage_t));

    network_session* session_object = nullptr;
    {
        critical_section_guard guard(_session_lock);
        if (_admission_closed) {
            return errorcode_t::invalid_context;
        }
        auto iter = _dgram_session_map.find(cookie);
        if (_dgram_session_map.end() == iter) {
            return errorcode_t::not_found;
        }
        if (iter->second != expected_session) {
            return errorcode_t::invalid_context;
        }
        session_object = iter->second;
        _dgram_session_map.erase(iter);
    }

    /* The map reference is transferred even if another retirement already won. */
    session_object->begin_retirement(false);
    *ptr_session_object = session_object;
    return errorcode_t::success;
}

}  // namespace net
}  // namespace hotplace
