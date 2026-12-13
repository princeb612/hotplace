/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_quic_transport_parameters.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS extension codec for QUIC transport parameters exchanged in the
 *         TLS handshake, using QUIC variable-length integers and typed values.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONQUICTRANSPORTPARAMETERS__
#define __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONQUICTRANSPORTPARAMETERS__

#include <hotplace/sdk/base/basic/variant.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>

namespace hotplace {
namespace net {

/**
 * @brief QUIC transport-parameter extension carried in the TLS handshake.
 *
 * Stores parameter identifiers with integer, binary, or empty values and
 * encodes/decodes their QUIC variable-length integer representation. The
 * static helpers operate on parameter lists independently of the enclosing
 * TLS extension; access to the instance list is protected by its lock.
 */
class HOTPLACE_NET_API tls_extension_quic_transport_parameters : public tls_extension {
   public:
    tls_extension_quic_transport_parameters(tls_handshake* handshake);
    virtual ~tls_extension_quic_transport_parameters();

    /** @brief Add or replace an integer-valued QUIC transport parameter. */
    tls_extension_quic_transport_parameters& set(uint64 id, uint64 value);
    /** @brief Add or replace a byte-string-valued QUIC transport parameter. */
    tls_extension_quic_transport_parameters& set(uint64 id, const binary_t& value);

    /** @brief Decode a sequence of QUIC transport parameters from a TLS extension body. */
    static return_t read_quic_params(const byte_t* stream, size_t size, size_t& pos, std::list<std::pair<uint64, variant>>& params);
    /** @brief Encode one QUIC transport parameter into its wire representation. */
    static return_t write_quic_param(uint64 id, const variant& value, binary_t& params);

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    critical_section _lock;
    std::list<std::pair<uint64, variant>> _params;
};

}  // namespace net
}  // namespace hotplace

#endif
