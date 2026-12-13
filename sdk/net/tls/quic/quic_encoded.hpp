/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   quic_encoded.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   payload_encoded specialization for QUIC variable-length integers and
 *         length-prefixed byte strings.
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

#ifndef __HOTPLACE_SDK_NET_TLS_QUIC_QUICENCODED__
#define __HOTPLACE_SDK_NET_TLS_QUIC_QUICENCODED__

#include <hotplace/sdk/io/basic/payload.hpp>
#include <hotplace/sdk/net/tls/quic/types.hpp>
#include <hotplace/sdk/net/tls/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief QUIC variable-length integer and byte-string payload encoding.
 * @details Numeric values use the QUIC 1-, 2-, 4-, or 8-byte encoding. String and
 *          binary values use a variable-length prefix followed by the raw data. The
 *          object integrates with payload_member for structured payload composition.
 * @sa      payload_member
 * @remarks
 *          sketch
 *          // Token Length (i),
 *          // Token (..),
 *          // 05 74 6F 6B 65 6E -- -- -- -- -- -- -- -- -- -- | .token
 *
 *          // payload set_reference_value interface
 *          payload pl1;
 *          binary_t bin1;
 *          pl1 << new payload_member(new quic_encoded(5)) << new payload_member("token");
 *          pl1.write(bin1);
 *
 *          payload pl2;
 *          binary_t bin2;
 *          pl2 << new payload_member(new quic_encoded(int(0)), "len") << new payload_member(binary_t(), "token");
 *          pl2.set_reference_value("token", "len");  // length of "token" is value of "len"
 *          pl2.read(bin1);
 *          pl2.write(bin2);
 *
 *          // simple
 *          payload pl3;
 *          binary_t bin3;
 *          pl3 << new payload_member(new quic_encoded("token"));
 *          pl3.write(bin3);
 *
 *          payload pl4;
 *          binary_t bin4;
 *          pl4 << new payload_member(new quic_encoded);
 *          pl4.read(bin3);
 *          pl4.write(bin4);
 */
class HOTPLACE_NET_API quic_encoded : public payload_encoded {
   public:
    quic_encoded();
    quic_encoded(const quic_encoded& other);
    quic_encoded(quic_encoded&& other);
    /**
     * @brief Construct a QUIC variable-length integer from a numeric value.
     * @details The representable range is 0 through 2^62-1.
     */
    quic_encoded(uint64 data);
    quic_encoded(uint64 data, uint8 prefix);
    /**
     * @brief Construct a length-prefixed string or binary value.
     */
    quic_encoded(const char* data);
    quic_encoded(const std::string& data);
    quic_encoded(const binary_t& data);

    virtual ~quic_encoded();

    /** @brief Replace the encoded value with a length-prefixed C string. */
    quic_encoded& set(const char* data);
    /** @brief Replace the encoded value with a length-prefixed string. */
    quic_encoded& set(const std::string& data);
    /** @brief Replace the encoded value with a length-prefixed byte vector. */
    quic_encoded& set(const binary_t& data);

    virtual size_t lsize() const;  // length size
    virtual size_t value() const;
    virtual const byte_t* data() const;
    virtual void write(binary_t& target);

    virtual size_t lsize(const byte_t* stream, size_t size) const;
    virtual size_t value(const byte_t* stream, size_t size) const;
    virtual return_t read(const byte_t* stream, size_t size, size_t& pos);

    virtual variant& get_variant();

   protected:
   private:
    bool _datalink;
    uint64 _value;
    uint8 _sizeof_value;
    variant _data;
};

}  // namespace net
}  // namespace hotplace

#endif
