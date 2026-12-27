/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_streams.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   QUIC stream metadata registry mapping stream identifiers to their
 *         unidirectional stream types (QUIC variable-length integers).
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_TLS_QUICSTREAMS__
#define __HOTPLACE_SDK_NET_TLS_QUICSTREAMS__

#include <string.h>

#include <hotplace/sdk/base/nostd/binaries.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Registry of QUIC unidirectional stream types.
 * @details Extends the binary key/value container with helpers for associating a stream
 *          identifier with its full QUIC variable-length stream type and checking whether
 *          an identifier is unidirectional.
 * @example
 *          quic_streams streams;
 *          streams.set_unistream_type(stream_id, h3_control_stream);
 */
class HOTPLACE_NET_API quic_streams : public t_binaries<uint64, uint64> {
   public:
    quic_streams();

    /** @brief Store the decoded QUIC variable-length unidirectional stream type. */
    return_t set_unistream_type(uint64 stream_id, uint64 type);
    /** @brief Retrieve the decoded QUIC variable-length unidirectional stream type. */
    return_t get_unistream_type(uint64 stream_id, uint64& type);

    /** @brief Return whether the stream identifier encodes unidirectional directionality. */
    bool is_unidirectional_stream(uint64 stream_id) const;

   protected:
   private:
};

}  // namespace net
}  // namespace hotplace

#endif
