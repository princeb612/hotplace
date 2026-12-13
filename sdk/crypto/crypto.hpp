/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   crypto.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_CRYPTO_CRYPTO__
#define __HOTPLACE_SDK_CRYPTO_CRYPTO__

#include <hotplace/sdk/crypto/types.hpp>

namespace hotplace {
namespace crypto {

/**
 * encapsulates all members as crypt_context_t
 *
 * class openssl_crypt : public crypt_t {
 *   virtual crypt_poweredby_t get_type() const { return crypt_poweredby_t::openssl; }
 * };
 * class cryptopp_crypt : public crypt_t {
 *   virtual crypt_poweredby_t get_type() const { return crypt_poweredby_t::cryptopp; }
 * };
 * // ...
 */

enum class crypt_ctrl_t {
    unknown = 0,
    padding = 1,  // EVP_CIPHER_CTX_set_padding
    nsize = 2,    // SET_IVLEN=15-L
    tsize = 3,    // AEAD_SET_TAG
};

class crypt_t {
   public:
    virtual ~crypt_t() = default;
    /**
     * @brief create a context handle
     * @param[out] handle - (crypt_context_t**)
     * @param[in] algorithm - (crypt_algorithm_t)
     * @param[in] mode - (crypt_mode_t)
     * @param[in] key - (const unsigned char*)
     * @param[in] size_key - (size_t)
     * @param[in] iv - (const unsigned char*)
     * @param[in] size_iv - (size_t)
     * @return error code (see error.hpp)
     * @example
     *        crypt_context_t* handle = nullptr;
     *        crypt.open(&handle, crypt_algorithm_t::aes256, crypt_mode_t::cbc, key, size_key, iv, size_iv);
     *        crypt.close(handle);
     */
    virtual return_t open(crypt_context_t** handle, crypt_algorithm_t algorithm, crypt_mode_t mode, const unsigned char* key, size_t size_key, const unsigned char* iv,
                          size_t size_iv) const = 0;
    /**
     * @brief create a context handle (symmetric)
     * @param[out] handle - (crypt_context_t**)
     * @param[in] algorithm - (crypt_algorithm_t)
     * @param[in] mode - (crypt_mode_t)
     * @param[in] key - (const binary_t&)
     * @param[in] iv - (const binary_t&)
     * @return error code (see error.hpp)
     */
    virtual return_t open(crypt_context_t** handle, crypt_algorithm_t algorithm, crypt_mode_t mode, const binary_t& key, const binary_t& iv) const = 0;
    /**
     * @brief create a context handle (symmetric)
     * @param[out] handle - (crypt_context_t**)
     * @param[in] cipher - (const char*) ex. "aes-128-cbc"
     * @param[in] key - (const binary_t&)
     * @param[in] iv - (const binary_t&)
     * @return error code (see error.hpp)
     */
    virtual return_t open(crypt_context_t** handle, const char* cipher, const unsigned char* key, size_t size_key, const unsigned char* iv, size_t size_iv) const = 0;
    virtual return_t open(crypt_context_t** handle, const char* cipher, const binary_t& key, const binary_t& iv) const = 0;
    /**
     * @brief destroy a context handle
     * @param[in] handle - (crypt_context_t*)
     * @return error code (see error.hpp)
     */
    virtual return_t close(crypt_context_t* handle) const = 0;
    /**
     * @brief set
     * @param[in] handle - (crypt_context_t*)
     * @param[in] id - (crypt_ctrl_t)
     * @param[in] param - (uint16)
     */
    virtual return_t set(crypt_context_t* handle, crypt_ctrl_t id, uint16 param) const = 0;
    /**
     * @brief encrypt
     * @param[in] handle - (crypt_context_t*)
     * @param[in] plaintext - (const unsigned char*)
     * @param[in] plainsize - (size_t)
     * @param[out] ciphertext - (unsigned char**) call free_data to free
     * @param[out] ciphersize - (size_t*)
     * @return error code (see error.hpp)
     * @example
     *        crypt.encrypt(handle, plaintext, plainsize, &ciphertext, &ciphersize);
     *        crypt.free_data(ciphertext);
     */
    virtual return_t encrypt(crypt_context_t* handle, const unsigned char* plaintext, size_t plainsize, unsigned char** ciphertext, size_t* ciphersize) const = 0;
    /**
     * @brief encrypt
     * @param[in] handle - (crypt_context_t*)
     * @param[in] plaintext - (const unsigned char*)
     * @param[in] plainsize - (size_t)
     * @param[out] ciphertext - (binary_t&)
     * @return error code (see error.hpp)
     * @example
     */
    virtual return_t encrypt(crypt_context_t* handle, const unsigned char* plaintext, size_t plainsize, binary_t& ciphertext) const = 0;
    /**
     * @brief encrypt
     * @param[in] handle - (crypt_context_t*)
     * @param[in] plaintext - (const binary_t&)
     * @param[out] ciphertext - (binary_t&)
     * @return error code (see error.hpp)
     * @example
     */
    virtual return_t encrypt(crypt_context_t* handle, const binary_t& plaintext, binary_t& ciphertext) const = 0;

    /**
     * @brief encrypt (GCM)
     * @param[in] handle - (crypt_context_t*)
     * @param[in] plaintext - (const unsigned char*)
     * @param[in] plainsize - (size_t)
     * @param[out] ciphertext - (binary_t&)
     * @param[in] aad - (const binary_t&)
     * @param[out] tag - (binary_t&)
     */
    virtual return_t encrypt(crypt_context_t* handle, const unsigned char* plaintext, size_t plainsize, binary_t& ciphertext, const binary_t& aad,
                             binary_t& tag) const = 0;
    /**
     * @brief encrypt (GCM/CCM)
     * @param[in] handle - (crypt_context_t*)
     * @param[in] plaintext - (const binary_t&)
     * @param[out] ciphertext - (binary_t&)
     * @param[in] aad - (const binary_t&)
     * @param[out] tag - (binary_t&)
     * @return error code (see error.hpp)
     */
    virtual return_t encrypt(crypt_context_t* handle, const binary_t& plaintext, binary_t& ciphertext, const binary_t& aad, binary_t& tag) const = 0;

    /**
     * @brief decrypt
     * @param[in] handle - (crypt_context_t*)
     * @param[in] ciphertext - (const unsigned char*)
     * @param[in] ciphersize - (size_t)
     * @param[out] plaintext - (unsigned char**)
     * @param[out] plainsize - (size_t*)
     * @return error code (see error.hpp)
     * @example
     *        crypt.decrypt(handle, ciphertext, ciphersize, &data_decrypted, &size_decrypted);
     *        crypt.free_data(data_decrypted);
     */
    virtual return_t decrypt(crypt_context_t* handle, const unsigned char* ciphertext, size_t ciphersize, unsigned char** plaintext, size_t* plainsize) const = 0;
    /**
     * @brief decrypt
     * @param[in] handle - (crypt_context_t*)
     * @param[in] ciphertext - (const unsigned char*)
     * @param[in] ciphersize - (size_t)
     * @param[out] plaintext - (binary_t&)
     * @return error code (see error.hpp)
     */
    virtual return_t decrypt(crypt_context_t* handle, const unsigned char* ciphertext, size_t ciphersize, binary_t& plaintext) const = 0;
    /**
     * @brief decrypt
     * @param[in] handle - (crypt_context_t*)
     * @param[in] ciphertext - (const binary_t&)
     * @param[out] plaintext - (binary_t&)
     * @return error code (see error.hpp)
     */
    virtual return_t decrypt(crypt_context_t* handle, const binary_t& ciphertext, binary_t& plaintext) const = 0;

    /**
     * @brief decrypt (GCM/CCOM)
     * @param[in] handle - (crypt_context_t*)
     * @param[in] ciphertext - (const unsigned char*)
     * @param[in] ciphersize - (size_t)
     * @param[out] plaintext - (binary_t&)
     * @param[in] aad - (const binary_t&)
     * @param[in] tag - (const binary_t&)
     * @return error code (see error.hpp)
     */
    virtual return_t decrypt(crypt_context_t* handle, const unsigned char* ciphertext, size_t ciphersize, binary_t& plaintext, const binary_t& aad,
                             const binary_t& tag) const = 0;
    /**
     * @brief decrypt (GCM/CCOM)
     * @param[in] handle - (crypt_context_t*)
     * @param[in] ciphertext - (const binary_t&)
     * @param[out] plaintext - (binary_t&)
     * @param[in] aad - (const binary_t&)
     * @param[in] tag - (const binary_t&)
     * @return error code (see error.hpp)
     */
    virtual return_t decrypt(crypt_context_t* handle, const binary_t& ciphertext, binary_t& plaintext, const binary_t& aad, const binary_t& tag) const = 0;

    /**
     * @brief free
     * @param[in] data - (unsigned char*)
     * @return error code (see error.hpp)
     */
    virtual return_t free_data(unsigned char* data) const = 0;

    /**
     * @brief crypt_poweredby_t
     * @return see crypt_poweredby_t
     */
    virtual crypt_poweredby_t get_type() const = 0;
    /**
     * @brief query
     * @param[in] handle - (crypt_context_t*)
     * @param[in] cmd - (size_t) 1 key size, 2 iv size
     * @param[out] value - (size_t&)
     * @return error code (see error.hpp)
     */
    virtual return_t query(crypt_context_t* handle, size_t cmd, size_t& value) const = 0;

   protected:
};

class hash_t {
   public:
    virtual ~hash_t() = default;
    /**
     * @brief open (hash, HMAC, CMAC)
     * @param[out] handle - (hash_context_t**)
     * @param[in] alg - (hash_algorithm_t)
     * @param[in] key - (const unsigned char* optional)
     * @param[in] keysize - (size_t optional)
     * @return error code (see error.hpp)
     * @example
     *    binary_t hash_data;
     *    // hash
     *    hash.open(&handle, hash_algorithm_t::sha2_256);
     *    hash.hash(handle, source, source_size, hash_data);
     *    hash.close(handle)
     *    // hash
     *    hash.open(&handle, "sha256"); // wo key
     *    hash.hash(handle, source, source_size, hash_data);
     *    hash.close(handle)
     *    // hmac (HS256)
     *    hash.open(&handle, hash_algorithm_t::sha2_256, key, key_size);
     *    hash.hash(handle, source, source_size, hash_data);
     *    hash.close(handle)
     *    // hmac (HS256)
     *    hash.open(&handle, "sha256", key, key_size);
     *    hash.hash(handle, source, source_size, hash_data);
     *    hash.close(handle)
     *    // cmac (AES-128-CBC)
     *    hash.open(&handle, crypt_algorithm_t::aes128, key, key_size);
     *    hash.hash(handle, source, source_size, hash_data);
     *    hash.close(handle)
     *    // cmac (AES-128-CBC)
     *    hash.open(&handle, "aes-128-cbc", key, key_size);
     *    hash.hash(handle, source, source_size, hash_data);
     *    hash.close(handle)
     */
    virtual return_t open(hash_context_t** handle, const char* algorithm, const unsigned char* key = nullptr, size_t keysize = 0) const = 0;
    /**
     * @brief open (HMAC, CMAC)
     */
    virtual return_t open(hash_context_t** handle, const char* algorithm, const binary_t& key) const = 0;

    virtual return_t open(hash_context_t** handle, hash_algorithm_t alg, const unsigned char* key = nullptr, size_t keysize = 0) const = 0;
    /**
     * @brief open (HMAC)
     */
    virtual return_t open(hash_context_t** handle, hash_algorithm_t alg, const binary_t& key) const = 0;
    /**
     * @brief open (CMAC)
     * @param[out] handle - (hash_context_t**)
     * @param[in] alg - (crypt_algorithm_t)
     * @param[in] mode - (crypt_mode_t)
     * @param[in] key - (const unsigned char*)
     * @param[in] keysize - (size_t)
     * @return error code (see error.hpp)
     */
    virtual return_t open(hash_context_t** handle, crypt_algorithm_t alg, crypt_mode_t mode, const unsigned char* key, size_t keysize) const = 0;
    /**
     * @brief open (CMAC)
     */
    virtual return_t open(hash_context_t** handle, crypt_algorithm_t alg, crypt_mode_t mode, const binary_t& key) const = 0;
    /**
     * @brief close
     * @param[in] handle - (hash_context_t*)
     * @return error code (see error.hpp)
     */
    virtual return_t close(hash_context_t* handle) const = 0;
    /**
     * @brief initialize a new digest operation
     * @param[in] handle - (hash_context_t*)
     * @return error code (see error.hpp)
     * @example
     *        hash.init(handle);
     *        hash.update(handle, input_data, input_size);
     *        hash.finalize(handle, &output_data, &output_size);
     *        hash.free_data(output_data);
     */
    virtual return_t init(hash_context_t* handle) const = 0;
    /**
     * @brief update
     * @param[in] handle - (hash_context_t*)
     * @param[in] data - (const byte_t*)
     * @param[in] datasize - (size_t)
     * @return error code (see error.hpp)
     * @example
     *        hash.init(handle);
     *        hash.update(handle, input_data, input_size);
     *        hash.finalize(handle, &output_data, &output_size);
     *        hash.free_data(output_data);
     */
    virtual return_t update(hash_context_t* handle, const byte_t* data, size_t datasize) const = 0;
    virtual return_t update(hash_context_t* handle, const binary_t& input) const = 0;

    /**
     * @brief   update and get hash
     * @sample
     *          hash.open(&handle, "sha256");
     *          hash.init(handle);
     *          hash.update(handle, (byte_t*)stream1, strlen(stream1), hash_stream1);
     *          _logger->hdump("stream1", hash_stream1);
     *          hash.update(handle, (byte_t*)stream2, strlen(stream2), hash_stream2);
     *          _logger->hdump("stream1", hash_stream2);
     *          hash.close(handle);
     */
    virtual return_t update(hash_context_t* handle, const byte_t* data, size_t datasize, binary_t& digest) const = 0;
    virtual return_t update(hash_context_t* handle, const binary_t& input, binary_t& digest) const = 0;

    /**
     * @brief get
     * @param[in] handle - (hash_context_t*)
     * @param[out] data - (byte_t**)
     * @param[out] datasize - (size_t *) call free_data to free
     * @return error code (see error.hpp)
     * @example
     *        hash.init(handle);
     *        hash.update(handle, input_data, input_size);
     *        hash.finalize(handle, &output_data, &output_size);
     *        hash.free_data(output_data);
     */
    virtual return_t finalize(hash_context_t* handle, byte_t** data, size_t* datasize) const = 0;
    /**
     * @brief finalize
     * @param[in] handle - (hash_context_t*)
     * @param[out] hash - (binary_t&)
     */
    virtual return_t finalize(hash_context_t* handle, binary_t& hash) const = 0;
    /**
     * @brief get
     * @param[in] handle - (hash_context_t*)
     * @param[in] source_data - (const byte_t*)
     * @param[in] source_size - (size_t)
     * @param[out] output - (binary_t&)
     * @return error code (see error.hpp)
     * @example
     *        hash.hash(handle, input_data, input_size, output);
     */
    virtual return_t hash(hash_context_t* handle, const byte_t* source_data, size_t source_size, binary_t& output) const = 0;
    /**
     * @brief free
     * @param[in] data - (void*)
     * @return error code (see error.hpp)
     */
    virtual return_t free_data(void* data) const = 0;

    /**
     * @brief type
     * @return see crypt_poweredby_t
     */
    virtual crypt_poweredby_t get_type() const = 0;
};

}  // namespace crypto
}  // namespace hotplace

#endif
