/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   network_protocol_dispatcher.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Protocol selection and incremental stream-framing dispatcher.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_SERVER_NETWORKPROTOCOLDISPATCHER__
#define __HOTPLACE_SDK_NET_SERVER_NETWORKPROTOCOLDISPATCHER__

#include <hotplace/sdk/net/server/network_protocol_group.hpp>
#include <hotplace/sdk/net/server/protocol_stream.hpp>
#include <hotplace/sdk/net/server/types.hpp>

namespace hotplace {
namespace net {

/** Stateless Protocol selector/framer; accepts cleartext Network input and emits logical units. */
class HOTPLACE_NET_API network_protocol_dispatcher {
   public:
    network_protocol_dispatcher() = default;
    ~network_protocol_dispatcher() = default;
    return_t select_protocol(network_stream* source, network_protocol_group* protocol_group, network_protocol** protocol);
    return_t read(network_protocol_group* protocol_group, network_stream* from, protocol_stream* target, network_protocol_extstate_provider* extstate_provider = nullptr);
    /** Reclassify the current accumulated input and process at most one complete unit before the server callback. */
    return_t read_once(network_protocol_group* protocol_group, network_stream* from, protocol_stream* target, network_protocol_parse_result_t* parse_result = nullptr,
                       network_protocol_extstate_provider* extstate_provider = nullptr);
    return_t read_protocol(network_protocol* protocol, network_stream* from, protocol_stream* target);
    /** Direct selected-Protocol counterpart of read_once(); selection is scoped to this call only. */
    return_t read_protocol_once(network_protocol* protocol, network_stream* from, protocol_stream* target, network_protocol_parse_result_t* parse_result = nullptr);
    /** Transfer already-serialized transport output units into the Network Send Queue. */
    return_t write(protocol_stream* from, network_stream* target);

   private:
    friend class read_queue;
    return_t dispatch(network_stream* from, network_protocol_group* protocol_group, protocol_stream* target, network_protocol_extstate_provider* extstate_provider);
    return_t dispatch_protocol(network_stream* from, network_protocol* protocol, protocol_stream* target, network_protocol_extstate_provider* extstate_provider);
    return_t do_write(read_queue* from, protocol_stream* target);
    return_t do_writep(network_stream* from, network_protocol_group* protocol_group, network_protocol* protocol, protocol_stream* target,
                       network_protocol_parse_result_t* parse_result, network_protocol_extstate_provider* extstate_provider);
};

/** Backward-compatible name for the renamed Protocol-stage dispatcher. */
using network_stream_dispatcher = network_protocol_dispatcher;

}  // namespace net
}  // namespace hotplace
#endif
