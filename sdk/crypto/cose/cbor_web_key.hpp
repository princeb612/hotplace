/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   cbor_web_key.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_CRYPTO_COSE_CBORWEBKEY__
#define __HOTPLACE_SDK_CRYPTO_COSE_CBORWEBKEY__

#include <hotplace/sdk/crypto/cose/types.hpp>

namespace hotplace {
namespace crypto {

class HOTPLACE_CRYPTO_API cbor_web_key : public crypto_keychain {
   public:
    cbor_web_key();
    virtual ~cbor_web_key();

    /**
     * @brief load from buffer
     * @param[in] cryptokey - (crypto_key*)
     * @param[in] mode - (keyflag_t) see keyflag_t
     * @param[in] buffer - (const char*)
     * @param[in] size - (size_t)
     * @param[in] desc - (keydesc&& optional)
     * @param[in] flag - (int optional)
     * @return error code (see error.hpp)
     */
    virtual return_t load(crypto_key* cryptokey, keyflag_t mode, const char* buffer, size_t size, keydesc&& desc = {}, int flag = 0);
    /**
     * @brief   load key from a buffer
     * @param[in] crypto_key - (crypto_key *)
     * @param[in] buf - (const std::string&)
     * @param[in] flag - (int optional) reserved
     * @return  error code (see error.hpp)
     */
    return_t load_b16(crypto_key* crypto_key, const std::string& buf, int flag = 0);
    return_t load_b16(crypto_key* crypto_key, const char* buffer, size_t size, int flag = 0);
    /**
     * @brief   load key from a buffer
     * @param[in] crypto_key - (crypto_key *)
     * @param[in] buffer - (byte_t* const)
     * @param[in] size - (size_t)
     * @param[in] flag - (int optional) reserved
     * @return  error code (see error.hpp)
     */
    return_t load(crypto_key* crypto_key, const byte_t* buffer, size_t size, int flag = 0);
    /**
     * @brief   load key from a buffer
     * @param[in] crypto_key - (crypto_key *)
     * @param[in] buffer - (const binary_t&)
     * @param[in] flag - (int) reserved
     * @return  error code (see error.hpp)
     */
    return_t load(crypto_key* crypto_key, const binary_t& buffer, int flag = 0);
    /**
     * @brief   load key from a buffer
     * @param[in] crypto_key - (crypto_key *)
     * @param[in] root - (cbor_object*)
     * @param[in] flag - (int optional) reserved
     * @return  error code (see error.hpp)
     */
    return_t load(crypto_key* crypto_key, cbor_object* root, int flag = 0);
    /**
     * @brief write into buffer
     * @param[in] cryptokey - (const crypto_key*)
     * @param[in] mode - (keyflag_t) see keyflag_t
     * @param[in] stream - (stream_t*)
     * @param[in] flags - (int) public_key | private_key
     * @return error code (see error.hpp)
     */
    virtual return_t write(const crypto_key* cryptokey, keyflag_t mode, stream_t* stream, int flags = public_key);
    /**
     * @brief   write
     * @param[in] cryptokey - (const crypto_key*)
     * @param[in] stream - (stream_t*)
     * @param[in] flags - (int optional) public_key | private_key
     * @return  error code (see error.hpp)
     */
    return_t write(const crypto_key* cryptokey, stream_t* stream, int flags = public_key);
    /**
     * @brief   write
     * @param[in] crypto_key - (const crypto_key*)
     * @param[out] buf - (std::string&) base16 null-terminated
     * @param[in] flags - (int optional) public_key | private_key
     * @return  error code (see error.hpp)
     */
    return_t write(const crypto_key* crypto_key, std::string& buf, int flags = public_key);
    /**
     * @brief   write
     * @param[in] crypto_key - (const crypto_key*)
     * @param[out] cbor - (binary_t&)
     * @param[in] flags - (int optional) public_key | private_key
     * @return  error code (see error.hpp)
     */
    return_t write(const crypto_key* crypto_key, binary_t& cbor, int flags = public_key);
    /**
     * @brief   key member function to write
     * @param[in] crypto_key - (const crypto_key*)
     * @param[out] root - (cbor_object**) call release to free
     * @param[in] flags - (int optional) public_key | private_key
     * @return  error code (see error.hpp)
     * @example
     *          crypto_key key;
     *          cwk.load (&key, input);
     *          cbor_obect* root = nullptr;
     *          cwk.write (&key, &root);
     *          cbor_publisher publisher;
     *          binary_t cbor;
     *          publisher.publish (root, &cbor); // same write
     *          basic_stream diagnostic;
     *          publisher.publish (root, &diagnostic); // same diagnose
     *          root->release ();
     */
    return_t write(const crypto_key* crypto_key, cbor_object** root, int flags = public_key);
    /**
     * @brief   diagnostic
     * @param[in] crypto_key - (const crypto_key*)
     * @param[out] stream - (stream_t*)
     * @param[in] flags - (int optional) public_key | private_key
     */
    return_t diagnose(const crypto_key* crypto_key, stream_t* stream, int flags = public_key);

   protected:
    return_t do_load(crypto_key* crypto_key, cbor_object* object, int flag);
};

}  // namespace crypto
}  // namespace hotplace

#endif
