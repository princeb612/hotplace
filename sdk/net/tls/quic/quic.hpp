/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   QUIC variable-length integer and packet-number encoding/decoding helpers
 *         shared by packet and frame codecs.
 *
 * Revision History
 * Date         Name                Description
 *
 * reference
 *  https://quic.xargs.org/
 *
 * studying...
 *
 * RFC 9000 QUIC: A UDP-Based Multiplexed and Secure Transport
 * RFC 9001 Using TLS to Secure QUIC
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_QUIC__
#define __HOTPLACE_SDK_NET_TLS_QUIC_QUIC__

#include <hotplace/sdk/io/basic/payload.hpp>
#include <hotplace/sdk/net/tls/quic/types.hpp>
#include <hotplace/sdk/net/tls/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Decode one QUIC variable-length integer and advance the input cursor.
 * @param[in] stream - (const byte_t*)
 * @param[in] size - (size_t)
 * @param[in,out] pos - (size_t&)
 * @param[out] value - (uint64&)
 * @remarks RFC 9000
 *            16.  Variable-Length Integer Encoding
 *              Table 4: Summary of Integer Encodings
 *            17.1.  Packet Number Encoding and Decoding
 *            A.1.  Sample Variable-Length Integer Decoding
 *              Figure 45: Sample Variable-Length Integer Decoding Algorithm
 */
HOTPLACE_NET_API return_t quic_read_vle_int(const byte_t* stream, size_t size, size_t& pos, uint64& value);
/**
 * @brief Encode one QUIC variable-length integer using the shortest valid representation.
 * @param[in] value - (uint64)
 * @param[out] bin - (binary_t&)
 * @remarks RFC 9000
 *            16.  Variable-Length Integer Encoding
 *              Table 4: Summary of Integer Encodings
 *            17.1.  Packet Number Encoding and Decoding
 *            A.1.  Sample Variable-Length Integer Decoding
 *              Figure 45: Sample Variable-Length Integer Decoding Algorithm
 */
HOTPLACE_NET_API return_t quic_write_vle_int(uint64 value, binary_t& bin);
/**
 * @brief Encode a QUIC variable-length integer using a caller-selected byte length.
 * @remarks
 *          quic_write_vle_int(23, bin);    // 0x17
 *          quic_write_vle_int(23, 2, bin); // 0x0417
 */
HOTPLACE_NET_API return_t quic_write_vle_int(uint64 value, uint8 prefix, binary_t& bin);

/** @brief Return the encoded byte length for a QUIC variable-length integer. */
HOTPLACE_NET_API return_t quic_length_vle_int(uint64 value, uint8& length);
/** @brief Return the encoded byte length, or zero when the value is not representable. */
HOTPLACE_NET_API uint8 quic_length_vle_int(uint64 value);

/**
 * @brief   RFC 9000
 *            17.1.  Packet Number Encoding and Decoding
 *            A.2.  Sample Packet Number Encoding Algorithm
 *              Figure 46: Sample Packet Number Encoding Algorithm
 */
/** @brief Select a truncated packet-number representation from the full number and largest acknowledged number. */
HOTPLACE_NET_API return_t encode_packet_number(uint64 full_pn, uint64 largest_acked, uint64& represent, uint8& nbits);

/**
 * @brief   RFC 9000
 *            17.1.  Packet Number Encoding and Decoding
 *            A.3.  Sample Packet Number Decoding Algorithm
 *              Figure 47: Sample Packet Number Decoding Algorithm
 */
/** @brief Reconstruct a full packet number from its truncated wire value. */
HOTPLACE_NET_API return_t decode_packet_number(uint64 largest_pn, uint64 truncated_pn, uint8 pn_nbits, uint64& value);

}  // namespace net
}  // namespace hotplace

#endif
