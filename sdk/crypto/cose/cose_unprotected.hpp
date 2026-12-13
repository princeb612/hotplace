/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   cose_unprotected.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_CRYPTO_COSE_COSEUNPROTECTED__
#define __HOTPLACE_SDK_CRYPTO_COSE_COSEUNPROTECTED__

#include <hotplace/sdk/crypto/basic/types.hpp>
#include <hotplace/sdk/crypto/cose/cose_data.hpp>
#include <hotplace/sdk/crypto/cose/types.hpp>
#include <hotplace/sdk/io/cbor/cbor.hpp>

namespace hotplace {
namespace crypto {

/**
 * @brief unprotected
 */
class HOTPLACE_CRYPTO_API cose_unprotected {
    friend class cose_composer;
    friend class cose_data;
    friend class cose_recipient;

   public:
    cose_unprotected();
    ~cose_unprotected();

    /**
     * @brief add
     */
    cose_unprotected& add(cose_key_t key, int32 value);
    cose_unprotected& add(cose_key_t key, const char* value);
    cose_unprotected& add(cose_key_t key, std::string& value);
    cose_unprotected& add(cose_key_t key, const std::string& value);
    cose_unprotected& add(cose_key_t key, binary_t& value);
    cose_unprotected& add(cose_key_t key, const binary_t& value);
    /**
     * @brief ephemeral key
     * @param[in] key - (cose_key_t) cose_key_t::epk
     * @param[in] curve - (uint16)
     * @param[in] x - (const binary_t&)
     * @param[in] y - (const binary_t&)
     */
    cose_unprotected& add(cose_key_t key, uint16 curve, const binary_t& x, const binary_t& y);
    cose_unprotected& add(cose_key_t key, uint16 curve, const binary_t& x, bool ysign);
    /**
     * @brief counter signature
     */
    cose_unprotected& add(cose_alg_t alg, const char* kid, const binary_t& signature);
    /**
     * @brief data
     */
    cose_data& data();
    /**
     * @brief clear
     */
    cose_unprotected& clear();
    /**
     * @brief cbor
     */
    cbor_map* cbor();

   protected:
    /**
     * @brief set
     */
    return_t set(cbor_map* object);

   private:
    cose_data _unprotected;
};

}  // namespace crypto
}  // namespace hotplace

#endif
