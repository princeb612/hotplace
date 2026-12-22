/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   types.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Forward declarations for the network server, session, stream, and protocol
 *         interfaces in sdk/net/server.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_SERVER_TYPES__
#define __HOTPLACE_SDK_NET_SERVER_TYPES__

#include <hotplace/sdk/net/types.hpp>

namespace hotplace {
namespace net {

// net/server

class network_server;
class network_session;
class network_session_data;
class network_session_manager;
class network_stream;
class netstream_data;
class network_protocol;
class network_protocol_dispatcher;
class network_protocol_group;
class server_conf;

typedef network_session_manager net_session_manager;

}  // namespace net
}  // namespace hotplace

#endif
