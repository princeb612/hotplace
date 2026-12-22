/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   server_conf.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/net/server/network_server.hpp>

namespace hotplace {
namespace net {

server_conf::server_conf() : t_key_value<netserver_config_t, uint16>() {
    set(netserver_config_t::serverconf_concurrent_event, 1024)  // concurrent (linux epoll concerns, windows ignore)
        .set(netserver_config_t::serverconf_concurrent_tls_accept, 1)
        .set(netserver_config_t::serverconf_concurrent_network, 2)
        .set(netserver_config_t::serverconf_concurrent_consume, 2)
        .set(netserver_config_t::serverconf_peer_state_idle_timeout, 300)
        .set(netserver_config_t::serverconf_peer_state_max_entries, 4096);
}

server_conf::server_conf(const server_conf& other) : t_key_value<netserver_config_t, uint16>(other) {}

}  // namespace net
}  // namespace hotplace
