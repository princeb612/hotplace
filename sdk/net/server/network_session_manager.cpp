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
#include <hotplace/sdk/net/server/network_session.hpp>
#include <vector>

namespace hotplace {
namespace net {

network_session_manager::network_session_manager() : _server_conf(nullptr), _dgram_session_id(0) {}

network_session_manager::~network_session_manager() { shutdown(); }

void network_session_manager::set_server_conf(server_conf* conf) { _server_conf = conf; }

server_conf* network_session_manager::get_server_conf() { return _server_conf; }

return_t network_session_manager::connected(handle_t event_socket, sockaddr_storage_t* addr, server_socket* svr_socket, socket_context_t* socket_handle,
                                            network_session** ptr_session_object) {
    return_t ret = errorcode_t::success;
    network_session* session_object = nullptr;

    __try2 {
        if (nullptr == addr || nullptr == svr_socket || nullptr == ptr_session_object) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        critical_section_guard guard(_session_lock);

        session_object = new network_session(svr_socket);
        server_conf* conf = get_server_conf();
        if (conf) {
            uint16 tcp_bufsize = conf->get(netserver_config_t::serverconf_tcp_bufsize);
            session_object->get_buffer()->set_bufsize(tcp_bufsize);  // 0 for default buffer size
        }
        session_object->connected(event_socket, addr, socket_handle);

        auto pairib = _session_map.emplace(session_object->get_session_id(), session_object);
        if (false == pairib.second) {
            session_object->release();
            ret = errorcode_t::already_assigned;
            __leave2;
        }
        *ptr_session_object = session_object;
    }
    __finally2 {}

    return ret;
}

return_t network_session_manager::find(session_id_t session_id, network_session** ptr_session_object) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == ptr_session_object || 0 == session_id) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        critical_section_guard guard(_session_lock);
        auto iter = _session_map.find(session_id);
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

network_session* network_session_manager::operator[](session_id_t session_id) {
    network_session* ptr_session_object = nullptr;

    find(session_id, &ptr_session_object);
    return ptr_session_object;
}

return_t network_session_manager::ready_to_close(session_id_t session_id, network_session** ptr_session_object) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == ptr_session_object || 0 == session_id) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        critical_section_guard guard(_session_lock);
        auto iter = _session_map.find(session_id);
        if (_session_map.end() == iter) {
            ret = errorcode_t::not_found;
        } else {
            network_session* session_object = iter->second;
            *ptr_session_object = session_object;

            _session_map.erase(iter);
            if (_dgram_session_id == session_id) {
                _dgram_session_id = 0;
            }
        }
    }
    __finally2 {}

    return ret;
}

void network_session_manager::shutdown() {
    std::vector<network_session*> sessions;
    {
        critical_section_guard guard(_session_lock);
        for (auto& item : _session_map) {
            sessions.push_back(item.second);
        }
        _session_map.clear();
        _dgram_session_id = 0;
        for (auto& item : _dgram_session_map) {
            sessions.push_back(item.second);
        }
        _dgram_session_map.clear();
    }

    for (auto session_object : sessions) {
        session_object->retire();
        session_object->close_socket_handle();
        session_object->release();
    }
}

return_t network_session_manager::get_dgram_session(network_session** ptr_session_object, handle_t listen_sock, server_socket* svr_socket,
                                                    socket_context_t* socket_handle) {
    return_t ret = errorcode_t::success;
    network_session* session_object = nullptr;

    __try2 {
        if (nullptr == svr_socket || nullptr == ptr_session_object) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        critical_section_guard guard(_session_lock);

        if (0 == _dgram_session_id) {
            session_object = new network_session(svr_socket);
            server_conf* conf = get_server_conf();
            if (conf) {
                uint16 udp_bufsize = conf->get(netserver_config_t::serverconf_udp_bufsize);
                session_object->get_buffer()->set_bufsize(udp_bufsize);  // 0 for default buffer size
            }
            if (session_object->get_server_socket()->support_tls()) {
                session_object->dtls_session_open(listen_sock);
            } else {
                session_object->udp_session_open(listen_sock);
            }

            _dgram_session_id = session_object->get_session_id();
            auto pairib = _session_map.emplace(_dgram_session_id, session_object);
            if (false == pairib.second) {
                _dgram_session_id = 0;
                session_object->release();
                ret = errorcode_t::already_assigned;
                __leave2;
            }
        } else {
            auto iter = _session_map.find(_dgram_session_id);
            if (_session_map.end() == iter) {
                _dgram_session_id = 0;
                ret = errorcode_t::not_found;
                __leave2;
            }
            session_object = iter->second;
        }

        if (session_object) {
            session_object->addref();
            *ptr_session_object = session_object;
        }
    }
    __finally2 {}

    return ret;
}

return_t network_session_manager::get_dgram_cookie_session(network_session** ptr_session_object, handle_t listen_sock, const sockaddr_storage_t* addr,
                                                           server_socket* svr_socket, socket_context_t* socket_handle) {
    return_t ret = errorcode_t::success;
    network_session* session_object = nullptr;

    __try2 {
        if (nullptr == addr || nullptr == svr_socket || nullptr == ptr_session_object) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        critical_section_guard guard(_session_lock);

        binary_t cookie;
        generate_cookie_sockaddr(cookie, (sockaddr*)addr, sizeof(sockaddr_storage_t));

        auto pairib = _dgram_session_map.emplace(cookie, (network_session*)nullptr);
        if (true == pairib.second) {
            session_object = new network_session(svr_socket, addr);
            server_conf* conf = get_server_conf();
            if (conf) {
                uint16 udp_bufsize = conf->get(netserver_config_t::serverconf_udp_bufsize);
                session_object->get_buffer()->set_bufsize(udp_bufsize);  // 0 for default buffer size
            }
            pairib.first->second = session_object;
            session_object->dtls_session_open(listen_sock, cookie);
            session_object->dtls_session_handshake();
            *ptr_session_object = session_object;
        } else {
            session_object = pairib.first->second;
            session_object->dtls_session_handshake();
            *ptr_session_object = session_object;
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

        if (session_object) {
            session_object->addref();
        }
    }
    __finally2 {}
    return ret;
}

}  // namespace net
}  // namespace hotplace
