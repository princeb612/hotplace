/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   openssl_hash.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *  RFC 2104 HMAC: Keyed-Hashing for Message Authentication
 *  RFC 4493 The AES-CMAC Algorithm
 *
 * Revision History
 * Date         Name                Description
 * 2009.12.11   Soo Han, Kim        implemented hmac (codename.merlin)
 */

#ifndef __HOTPLACE_SDK_CRYPTO_BASIC_OPENSSLHASH__
#define __HOTPLACE_SDK_CRYPTO_BASIC_OPENSSLHASH__

#include <hotplace/sdk/base/stream/basic_stream.hpp>  // basic_stream
#include <hotplace/sdk/crypto/basic/types.hpp>
#include <hotplace/sdk/crypto/crypto.hpp>

namespace hotplace {
namespace crypto {

class HOTPLACE_CRYPTO_API openssl_hash : public hash_t {
   public:
    /**
     * @brief constructor
     */
    openssl_hash();
    /**
     * @brief destructor
     */
    virtual ~openssl_hash();
    /**
     * @brief open (hash, HMAC, CMAC)
     * @param[out] handle - (hash_context_t**)
     * @param[in] algorithm - (const char*)
     *      "md4", "md5"
     *      "sha1", "sha224", "sha256", "sha384", "sha512", "sha2-512/224", "sha2-512/256"
     *      "sha3-224", "sha3-256", "sha3-384", "sha3-512"
     *      "shake128", "shake256"
     *      "blake2b512", "blake2s256"
     *      "ripemd160", "whirlpool"
     *
     *      unsupported algorithms
     *      openssl 1.1.1 - sha2-512/224, sha2-512/256
     *      openssl 3.0   - md4, whirlpool
     *      openssl 3.1   - md4, whirlpool
     *
     * @param[in] key - (const unsigned char* optional)
     * @param[in] keysize - (size_t optional)
     * @return error code (see error.hpp)
     * @remarks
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
    virtual return_t open(hash_context_t** handle, const char* algorithm, const unsigned char* key = nullptr, size_t keysize = 0) const;
    /**
     * @brief open (HMAC, CMAC)
     * @param[out] handle - (hash_context_t**)
     * @param[in] algorithm - (const char*)
     * @param[in] key - (const binary_t&)
     */
    virtual return_t open(hash_context_t** handle, const char* algorithm, const binary_t& key) const;

    /**
     * @brief open (hash, HMAC)
     * @param[out] handle - (hash_context_t**)
     * @param[in] alg - (hash_algorithm_t)
     * @param[in] key - (const unsigned char* optional)
     * @param[in] keysize - (size_t optional)
     * @return error code (see error.hpp)
     */
    virtual return_t open(hash_context_t** handle, hash_algorithm_t alg, const unsigned char* key = nullptr, size_t keysize = 0) const;
    /**
     * @brief open (HMAC)
     */
    virtual return_t open(hash_context_t** handle, hash_algorithm_t alg, const binary_t& key) const;
    /**
     * @brief open (CMAC)
     * @param[out] handle - (hash_context_t**)
     * @param[in] alg - (crypt_algorithm_t)
     * @param[in] mode - (crypt_mode_t)
     * @param[in] key - (const unsigned char* optional)
     * @param[in] keysize - (size_t optional)
     * @return error code (see error.hpp)
     */
    virtual return_t open(hash_context_t** handle, crypt_algorithm_t alg, crypt_mode_t mode, const unsigned char* key, size_t keysize) const;
    /**
     * @brief open (CMAC)
     */
    virtual return_t open(hash_context_t** handle, crypt_algorithm_t alg, crypt_mode_t mode, const binary_t& key) const;
    /**
     * @brief close
     * @param[in] handle - (hash_context_t*)
     * @return error code (see error.hpp)
     */
    virtual return_t close(hash_context_t* handle) const;
    /**
     * @brief init
     * @param[in] handle - (hash_context_t*)
     * @return error code (see error.hpp)
     * @example
     *        hash.init(handle);
     *        hash.update(handle, input_data, input_size);
     *        hash.finalize(handle, &output_data, &output_size);
     *        hash.free_data(output_data);
     */
    virtual return_t init(hash_context_t* handle) const;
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
    virtual return_t update(hash_context_t* handle, const byte_t* data, size_t datasize) const;
    virtual return_t update(hash_context_t* handle, const binary_t& input) const;

    /**
     * @brief   transcript-hash function
     * @sample
     *          hash.open(&handle, "sha256");
     *          hash.init(handle);
     *          hash.update(handle, (byte_t*)stream1, strlen(stream1), hash_stream1);
     *          _logger->hdump("stream1", hash_stream1);
     *          hash.update(handle, (byte_t*)stream2, strlen(stream2), hash_stream2);
     *          _logger->hdump("stream1", hash_stream2);
     *          hash.close(handle);
     */
    virtual return_t update(hash_context_t* handle, const byte_t* data, size_t datasize, binary_t& digest) const;
    virtual return_t update(hash_context_t* handle, const binary_t& input, binary_t& digest) const;

    /**
     * @brief hash
     * @param[in] handle - (hash_context_t*)
     * @param[out] output - (byte_t**)
     * @param[out] outputsize - (size_t *) call free_data to free
     * @return error code (see error.hpp)
     * @example
     *        hash.init(handle);
     *        hash.update(handle, input_data, input_size);
     *        hash.finalize(handle, &output_data, &output_size);
     *        hash.free_data(output_data);
     */
    virtual return_t finalize(hash_context_t* handle, byte_t** output, size_t* outputsize) const;
    /**
     * @brief finalize
     * @param[in] handle - (hash_context_t*)
     * @param[out] output - (binary_t&)
     */
    virtual return_t finalize(hash_context_t* handle, binary_t& output) const;
    /**
     * @brief free
     * @param[in] data - (void*)
     * @return error code (see error.hpp)
     * @example
     *        hash.init(handle);
     *        hash.update(handle, input_data, input_size);
     *        hash.finalize(handle, &output_data, &output_size);
     *        hash.free_data(output_data);
     */
    virtual return_t free_data(void* data) const;
    /**
     * @brief hash
     * @param[in] handle - (hash_context_t*)
     * @param[in] data - (const byte_t*)
     * @param[in] datasize - (size_t)
     * @param[out] output - (binary_t&)
     * @return error code (see error.hpp)
     * @remarks
     *        simply replace a serial method call (init, update, finalize, free_data in a low)
     */
    virtual return_t hash(hash_context_t* handle, const byte_t* data, size_t datasize, binary_t& output) const;

    /**
     * @brief duplicate
     * @param[out] duplicated - (hash_context_t**)
     * @param[in] handle - (hash_context_t*)
     */
    return_t dup(hash_context_t** duplicated, hash_context_t* handle) const;

    /**
     * @brief type
     * @return crypt_poweredby_t
     */
    virtual crypt_poweredby_t get_type() const;
};

class HOTPLACE_CRYPTO_API openssl_digest : public openssl_hash {
   public:
    openssl_digest();
    virtual ~openssl_digest();

    return_t digest(const char* alg, const binary_t& input, binary_t& output) const;
    return_t digest(hash_algorithm_t alg, const binary_t& input, binary_t& output) const;

    return_t digest(const char* alg, const basic_stream& input, binary_t& output) const;
    return_t digest(const char* alg, const basic_stream& input, std::string& hashstring, encoding_t encoding = encoding_t::encoding_base16) const;

    return_t digest(const char* alg, const std::string& input, binary_t& output) const;
    return_t digest(const char* alg, const std::string& input, std::string& hashstring, encoding_t encoding = encoding_t::encoding_base16) const;
};

class HOTPLACE_CRYPTO_API openssl_mac {
   public:
    openssl_mac();

    static return_t hmac(const char* alg, const binary_t& key, const binary_t& input, binary_t& output);
    static return_t hmac(const char* alg, const binary_t& key, const byte_t* stream, size_t size, binary_t& output);
    static return_t hmac(hash_algorithm_t alg, const binary_t& key, const binary_t& input, binary_t& output);
    static return_t hmac(hash_algorithm_t alg, const binary_t& key, const byte_t* stream, size_t size, binary_t& output);
    /**
     * @brief   AES Cipher-Based Message Authentication Code (AES-CMAC)
     * @desc    RFC 4493 The AES-CMAC Algorithm
     *          see also kdf_ckdf
     * @remarks
     *          run as openssl_kdf::cmac_kdf_extract
     *          see also RFC 4615 Figure 1.  The AES-CMAC-PRF-128 Algorithm
     *
     *          not the same algorithm AES-CBC-MAC
     *          see also RFC 8152 9.2.  AES Message Authentication Code (AES-CBC-MAC)
     */
    static return_t cmac(const char* alg, const binary_t& key, const binary_t& input, binary_t& output);
    static return_t cmac(crypt_algorithm_t alg, const binary_t& key, const binary_t& input, binary_t& output);

    /**
     * @brief   CBC-MAC
     * @desc    insecure... just study
     *          RFC 3610 Counter with CBC-MAC (CCM)
     *          2.2.  Authentication
     *
     *          The first step is to compute the authentication field T.  This is
     *          done using CBC-MAC [MAC].  We first define a sequence of blocks B_0,
     *          B_1, ..., B_n and then apply CBC-MAC to these blocks.
     *
     *          The result is a sequence of blocks B0, B1, ..., Bn.  The CBC-MAC is
     *          computed by:
     *
     *             X_1 := E( K, B_0 )
     *             X_i+1 := E( K, X_i XOR B_i )  for i=1, ..., n
     *             T := first-M-bytes( X_n+1 )
     *
     *          cf. OMAC
     *          OMAC is the first good CBC-MAC derivative that uses a single key.
     *          OMAC works the same way CBC-MAC does until the last block, where it XORs the state with an additional value before encrypting.
     */
    // return_t cbc_mac_rfc3610(const char* alg, const binary_t& key, const binary_t& iv, const binary_t& input, binary_t& tag, size_t tagsize);
    /**
     * @brief   RFC 8152 9.2. AES Message Authentication Code (AES-CBC-MAC)
     * @desc
     *          reference https://travis-ci.org/cose-wg/
     *          cbc_mac_rfc3610 difference ... encrypt final block w/ IV
     */
    static return_t cbc_mac(const char* alg, const binary_t& key, const binary_t& iv, const binary_t& input, binary_t& tag, size_t tagsize);
};

}  // namespace crypto
}  // namespace hotplace

#endif
