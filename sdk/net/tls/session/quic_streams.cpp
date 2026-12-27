/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_streams.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/net/tls/quic/types.hpp>
#include <hotplace/sdk/net/tls/quic_streams.hpp>

namespace hotplace {
namespace net {

quic_streams::quic_streams() : t_binaries<uint64, uint64>() {}

return_t quic_streams::set_unistream_type(uint64 stream_id, uint64 type) { return set_tag(stream_id, type); }

return_t quic_streams::get_unistream_type(uint64 stream_id, uint64& type) { return get_tag(stream_id, type); }

bool quic_streams::is_unidirectional_stream(uint64 stream_id) const { return (quic_stream_unidirectional == (stream_id & quic_stream_unidirectional)); }

}  // namespace net
}  // namespace hotplace
