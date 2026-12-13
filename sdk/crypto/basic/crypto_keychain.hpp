/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   crypto_keychain.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_CRYPTO_BASIC_CRYPTOKEYCHAIN__
#define __HOTPLACE_SDK_CRYPTO_BASIC_CRYPTOKEYCHAIN__

#include <hotplace/sdk/crypto/basic/crypto_key.hpp>

namespace hotplace {
namespace crypto {

enum keyflag_t {
    key_ownspec = 0,   // JWK, CWK, ...
    key_pemfile = 1,   // PEM
    key_certfile = 2,  // Certificate (public key)
    key_derfile = 3,   // DER
};

/**
 * @brief   key chain
 * @remarks
 *                              PEM     Certificate     DER
 *          load_keyfiletype     O           O           O
 *          write_keyfiletype    O
 *
 *          add_keytype_encoding(key, nid, key parameters, keydesc)
 *              key
 *                  container class crypto_key*
 *                      search      : select, find
 *                      enumeration : for_each
 *                      key access  : get_key, get_public_key, get_private_key
 *              keytype
 *                  rsa     RSA
 *                  ec2     EC, OKP
 *                  ec      EC
 *                  okp     OKP
 *                  oct     oct(HMAC)
 *                  dh      DH
 *              encoding
 *                  b64     BASE64 encoding     "AAECAw=="
 *                  b64u    BASE64URL encoding  "AAECAw"
 *                  b16     BASE16 encoding     "00010203"
 *                  b16rfc  BASE16 RFC style    "00 01 02 03", "00:01:02:03", "[0, 1, 2, 3]"
 *              key parameter
 *                  RSA
 *                      nid      : nid_rsa, nid_rsapss
 *                      bits     : MUST greater than 2048
 *                      p, q     : public key
 *                      d        : private key
 *                  EC
 *                      nid      : see ec_curve_t
 *                      x, y     : public key
 *                      x, ysign : public key (compressed coordinates)
 *                      d        : private key
 *                  OKP
 *                      nid      : ec_x25519, ec_x448, ec_ed25519, ec_ed448
 *                      x        : public key
 *                      d        : private key
 *                  OCT(HMAC)
 *                      nid      : nid_oct
 *                      k        : key
 *                  DH
 *                      nid      : nid_ffdhe2048, nid_ffdhe3072, nid_ffdhe4096, nid_ffdhe6144, nid_ffdhe8192
 *                      pub      : public key
 *                      priv     : private key
 *              keydesc
 *                  kid : key identifier
 *                  algorithm : algorithm description
 *                  usage : use_any, use_enc, use_sig (each of them stand for any, encryption, signature)
 */
class HOTPLACE_CRYPTO_API crypto_keychain {
   public:
    /**
     * @brief constructor
     */
    crypto_keychain();
    /**
     * @brief destructor
     */
    ~crypto_keychain();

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
    virtual return_t load(crypto_key* cryptokey, keyflag_t mode, const char* buffer, size_t size, keydesc&& desc = keydesc(), int flag = 0);
    virtual return_t load_ownspec(crypto_key* cryptokey, const char* buffer, size_t size, keydesc&& desc = keydesc(), int flag = 0);
    return_t load_pem(crypto_key* cryptokey, const char* buffer, size_t size, keydesc&& desc = keydesc(), int flag = 0);
    return_t load_cert(crypto_key* cryptokey, const char* buffer, size_t size, keydesc&& desc = keydesc(), int flag = 0);
    return_t load_der(crypto_key* cryptokey, const byte_t* buffer, size_t size, keydesc&& desc = keydesc(), int flag = 0);
    /**
     * @brief write into buffer
     * @param[in] cryptokey - (crypto_key*)
     * @param[in] mode - (keyflag_t) see keyflag_t
     * @param[in] stream - (stream_t*)
     * @param[in] flag - (int) public_key | private_key
     * @return error code (see error.hpp)
     */
    virtual return_t write(const crypto_key* cryptokey, keyflag_t mode, stream_t* stream, int flag = 0);
    return_t write_pem(const crypto_key* cryptokey, stream_t* stream, int flag = 0);

    template <typename TYPE>
    return_t t_write_der(const X509* x509, TYPE& buffer, std::function<void(const byte_t*, int, TYPE&)> func);
    return_t write_der(const X509* x509, stream_t* stream);
    return_t write_der(const X509* x509, binary_t& bin);
    /**
     * @brief load from file
     * @param[in] cryptokey - (crypto_key*)
     * @param[in] mode - (keyflag_t) see keyflag_t
     * @param[in] file - (const char*)
     * @param[in] desc - (keydesc&&)
     * @param[in] flag - (int) reserved
     * @return error code (see error.hpp)
     */
    virtual return_t load_file(crypto_key* cryptokey, keyflag_t mode, const char* file, keydesc&& desc = keydesc(), int flag = 0);
    /**
     * @brief write to file
     * @param[in] cryptokey - (crypto_key *)
     * @param[in] mode - (keyflag_t) see keyflag_t
     * @param[in] file - (const char*)
     * @param[in] flag - (int) reserved
     * @return error code (see error.hpp)
     */
    virtual return_t write_file(const crypto_key* cryptokey, keyflag_t mode, const char* file, int flag = 0);

    /**
     * @brief keygen
     * @param[in] libctx - (OSSL_LIB_CTX* optional)
     * @param[out] pkey - (EVP_PKEY**)
     * @param[in] name - (const char*)
     * @return error code (see error.hpp)
     *         errorcode_t::not_supported - openssl 3.5 required
     */
    return_t pkey_keygen_byname(OSSL_LIB_CTX* libctx, EVP_PKEY** pkey, const char* name);
    /**
     * @brief encode
     * @param[in] libctx - (OSSL_LIB_CTX* optional)
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[out] keydata - (binary_t&)
     * @param[in] encoding - (key_encoding_t)
     *      pkey_encode_format
     *          key_encoding_priv_pem
     *          key_encoding_encrypted_priv_pem
     *          key_encoding_pub_pem
     *          key_encoding_priv_der
     *          key_encoding_encrypted_priv_der
     *          key_encoding_pub_der
     *      pkey_encode_raw
     *          key_encoding_priv_raw
     *          key_encoding_pub_raw
     * @param[in] passphrase - (const char* optional)
     * @return error code (see error.hpp)
     *         errorcode_t::not_supported - openssl 3.5 required
     */
    return_t pkey_encode(OSSL_LIB_CTX* libctx, const EVP_PKEY* pkey, binary_t& keydata, key_encoding_t encoding, const char* passphrase = nullptr);
    return_t pkey_encode_format(OSSL_LIB_CTX* libctx, const EVP_PKEY* pkey, binary_t& keydata, key_encoding_t encoding, const char* passphrase = nullptr);
    return_t pkey_encode_raw(OSSL_LIB_CTX* libctx, const EVP_PKEY* pkey, binary_t& keydata, key_encoding_t encoding);
    /**
     * @brief encode
     * @param[in] libctx - (OSSL_LIB_CTX*)
     * @param[out] pkey - (EVP_PKEY**)
     * @param[in] keydata - (const binary_t&)
     * @param[in] encoding - (key_encoding_t)
     *      pkey_decode_format
     *          key_encoding_priv_pem
     *          key_encoding_encrypted_priv_pem
     *          key_encoding_pub_pem
     *          key_encoding_priv_der
     *          key_encoding_encrypted_priv_der
     *          key_encoding_pub_der
     * @param[in] passphrase - (const char* optional)
     * @return error code (see error.hpp)
     *         errorcode_t::not_supported - openssl 3.5 required
     */
    return_t pkey_decode(OSSL_LIB_CTX* libctx, EVP_PKEY** pkey, const binary_t& keydata, key_encoding_t encoding, const char* passphrase = nullptr);
    return_t pkey_decode(OSSL_LIB_CTX* libctx, EVP_PKEY** pkey, const byte_t* keystream, size_t keysize, key_encoding_t encoding, const char* passphrase = nullptr);
    return_t pkey_decode_format(OSSL_LIB_CTX* libctx, EVP_PKEY** pkey, const binary_t& keydata, key_encoding_t encoding, const char* passphrase = nullptr);
    return_t pkey_decode_format(OSSL_LIB_CTX* libctx, EVP_PKEY** pkey, const byte_t* keystream, size_t keysize, key_encoding_t encoding,
                                const char* passphrase = nullptr);
    /**
     * @param[in] encoding - (key_encoding_t)
     *      pkey_decode_raw
     *          key_encoding_priv_raw
     *          key_encoding_pub_raw
     * @example
     *      // TLS 1.3 keyshare encoding
     *      // name        pubkey.size
     *      // ML-KEM-512          800
     *      // ML-KEM-768         1184
     *      // ML-KEM-1024        1568
     *      pkey_decode_raw(nullptr, "ML-KEM-512", &pkey, pubkey, key_encoding_pub_raw);
     */
    return_t pkey_decode(OSSL_LIB_CTX* libctx, const char* name, EVP_PKEY** pkey, const binary_t& keydata, key_encoding_t encoding, const char* passphrase = nullptr);
    return_t pkey_decode(OSSL_LIB_CTX* libctx, const char* name, EVP_PKEY** pkey, const byte_t* keystream, size_t keysize, key_encoding_t encoding,
                         const char* passphrase = nullptr);
    return_t pkey_decode_raw(OSSL_LIB_CTX* libctx, const char* name, EVP_PKEY** pkey, const binary_t& keydata, key_encoding_t encoding);
    return_t pkey_decode_raw(OSSL_LIB_CTX* libctx, const char* name, EVP_PKEY** pkey, const byte_t* keystream, size_t keysize, key_encoding_t encoding);

    /**
     * @brief encode
     * @param[in] libctx - (OSSL_LIB_CTX*)
     * @param[in] pkey - (EVP_PKEY*)
     * @return error code (see error.hpp)
     *         errorcode_t::not_supported - openssl 3.5 required
     */
    bool pkey_is_private(OSSL_LIB_CTX* libctx, const EVP_PKEY* pkey);

    /**
     * @brief add
     */
    return_t add(crypto_key* cryptokey, uint32 nid, keydesc&& desc);

    /**
     * @brief   "RSA"
     * @param[in] nid - (uint32) EVP_PKEY_RSA (NID_rsaEncryption), EVP_PKEY_RSA2 (NID_rsa)
     */
    return_t add_rsa(crypto_key* cryptokey, uint32 nid, size_t bits, keydesc&& desc);
    return_t add_rsa(crypto_key* cryptokey, jwa_t alg, size_t bits, keydesc&& desc);
    return_t add_rsa(crypto_key* cryptokey, uint32 nid, const binary_t& n, const binary_t& e, const binary_t& d, keydesc&& desc);
    return_t add_rsa(crypto_key* cryptokey, jwa_t alg, const binary_t& n, const binary_t& e, const binary_t& d, keydesc&& desc);
    return_t add_rsa(crypto_key* cryptokey, uint32 nid, const binary_t& n, const binary_t& e, const binary_t& d, const binary_t& p, const binary_t& q, const binary_t& dp,
                     const binary_t& dq, const binary_t& qi, keydesc&& desc);
    return_t add_rsa(crypto_key* cryptokey, jwa_t alg, const binary_t& n, const binary_t& e, const binary_t& p, const binary_t& q, const binary_t& dp, const binary_t& dq,
                     const binary_t& qi, const binary_t& d, keydesc&& desc);

    return_t add_rsa(crypto_key* cryptokey, uint32 nid, encoding_t encoding, const char* n, const char* e, const char* d, keydesc&& desc);
    return_t add_rsa_b64(crypto_key* cryptokey, uint32 nid, const char* n, const char* e, const char* d, keydesc&& desc);
    return_t add_rsa_b64(crypto_key* cryptokey, uint32 nid, const char* n, const char* e, const char* d, const char* p, const char* q, const char* dp, const char* dq,
                         const char* qi, keydesc&& desc);
    return_t add_rsa_b64u(crypto_key* cryptokey, uint32 nid, const char* n, const char* e, const char* d, keydesc&& desc);
    return_t add_rsa_b64u(crypto_key* cryptokey, uint32 nid, const char* n, const char* e, const char* d, const char* p, const char* q, const char* dp, const char* dq,
                          const char* qi, keydesc&& desc);
    return_t add_rsa_b16(crypto_key* cryptokey, uint32 nid, const char* n, const char* e, const char* d, keydesc&& desc);
    return_t add_rsa_b16(crypto_key* cryptokey, uint32 nid, const char* n, const char* e, const char* d, const char* p, const char* q, const char* dp, const char* dq,
                         const char* qi, keydesc&& desc);
    return_t add_rsa_b16rfc(crypto_key* cryptokey, uint32 nid, const char* n, const char* e, const char* d, keydesc&& desc);
    return_t add_rsa_b16rfc(crypto_key* cryptokey, uint32 nid, const char* n, const char* e, const char* d, const char* p, const char* q, const char* dp, const char* dq,
                            const char* qi, keydesc&& desc);

    /**
     * add_ec2 support EC and OKP
     * add_ec  support only EC
     *
     * nid, curve list
     * kty OSSL-NID TLS-group curve
     * EC       704    N/A    secp112r1 wap-wsg-idm-ecid-wtls6
     * EC       705    N/A    secp112r2
     * EC       706    N/A    secp128r1
     * EC       707    N/A    secp128r2
     * EC       708    0x000f ansip160k1 secp160k1
     * EC       709    0x0010 ansip160r1 secp160r1 wap-wsg-idm-ecid-wtls7
     * EC       710    0x0011 ansip160r2 secp160r2
     * EC       711    0x0012 ansip192k1 secp192k1
     * EC       409    0x0013 P-192 prime192v1 secp192r1
     * EC       712    0x0014 ansip224k1 secp224k1
     * EC       713    0x0015 P-224 ansip224r1 secp224r1 wap-wsg-idm-ecid-wtls12
     * EC       714    0x0016 ansip256k1 secp256k1
     * EC       415    0x0017 P-256 prime256v1 secp256r1
     * EC       715    0x0018 P-384 ansip384r1 secp384r1
     * EC       716    0x0019 P-521 ansip521r1 secp521r1
     * EC       717    N/A    sect113r1 wap-wsg-idm-ecid-wtls4
     * EC       718    N/A    sect113r2
     * EC       719    N/A    sect131r1
     * EC       720    N/A    sect131r2
     * EC       721    0x0001 K-163 ansit163k1 sect163k1 wap-wsg-idm-ecid-wtls3
     * EC       722    0x0002 ansit163r1 sect163r1
     * EC       723    0x0003 B-163 ansit163r2 sect163r2
     * EC       724    0x0004 ansit193r1 sect193r1
     * EC       725    0x0005 sect193r2
     * EC       726    0x0006 K-233 ansit233k1 sect233k1 wap-wsg-idm-ecid-wtls10
     * EC       727    0x0007 B-233 ansit233r1 sect233r1 wap-wsg-idm-ecid-wtls11
     * EC       728    0x0008 ansit239k1 sect239k1
     * EC       729    0x0009 K-283 ansit283k1 sect283k1
     * EC       730    0x000a B-283 ansit283r1 sect283r1
     * EC       731    0x000b K-409 ansit409k1 sect409k1
     * EC       732    0x000c B-409 ansit409r1 sect409r1
     * EC       733    0x000d K-571 ansit571k1 sect571k1
     * EC       734    0x000e B-571 ansit571r1 sect571r1
     * OKP     1034    0x001d X25519
     * OKP     1035    0x001e X448
     * OKP     1087    N/A    Ed25519
     * OKP     1088    N/A    Ed448
     * EC       921    N/A    brainpoolP160r1
     * EC       922    N/A    brainpoolP160t1
     * EC       923    N/A    brainpoolP192r1
     * EC       924    N/A    brainpoolP192t1
     * EC       925    N/A    brainpoolP224r1
     * EC       926    N/A    brainpoolP224t1
     * EC       927    0x001a brainpoolP256r1
     * EC       928    N/A    brainpoolP256t1
     * EC       929    N/A    brainpoolP320r1
     * EC       930    N/A    brainpoolP320t1
     * EC       931    0x001b brainpoolP384r1
     * EC       932    N/A    brainpoolP384t1
     * EC       933    0x001c brainpoolP512r1
     * EC       934    N/A    brainpoolP512t1
     */

    /**
     * @brief   generate EC/OKP
     * @param[in] cryptokey - (crypto_key*)
     * @param[in] nid - (uint32)
     * @param[in] desc - (keydesc&&)
     */
    return_t add_ec2(crypto_key* cryptokey, uint32 nid, keydesc&& desc);
    return_t add_ec2(crypto_key* cryptokey, const char* curve, keydesc&& desc);
    /**
     * @brief   ECC/OKP
     * @param[in] cryptokey - (crypto_key*)
     * @param[in] nid - (uint32)
     * @param[in] x - (const binary_t&)
     * @param[in] y - (const binary_t&)
     * @param[in] d - (const binary_t&)
     * @param[in] desc - (keydesc&&)
     */
    return_t add_ec2(crypto_key* cryptokey, uint32 nid, const binary_t& x, const binary_t& y, const binary_t& d, keydesc&& desc);
    return_t add_ec2(crypto_key* cryptokey, uint32 nid, encoding_t encoding, const char* x, const char* y, const char* d, keydesc&& desc);
    return_t add_ec2_b64(crypto_key* cryptokey, uint32 nid, const char* x, const char* y, const char* d, keydesc&& desc);
    return_t add_ec2_b64u(crypto_key* cryptokey, uint32 nid, const char* x, const char* y, const char* d, keydesc&& desc);
    return_t add_ec2_b16(crypto_key* cryptokey, uint32 nid, const char* x, const char* y, const char* d, keydesc&& desc);
    return_t add_ec2_b16rfc(crypto_key* cryptokey, uint32 nid, const char* x, const char* y, const char* d, keydesc&& desc);

    return_t add_ec2(crypto_key* cryptokey, const char* curve, encoding_t encoding, const char* x, const char* y, const char* d, keydesc&& desc);
    return_t add_ec2_b64(crypto_key* cryptokey, const char* curve, const char* x, const char* y, const char* d, keydesc&& desc);
    return_t add_ec2_b64u(crypto_key* cryptokey, const char* curve, const char* x, const char* y, const char* d, keydesc&& desc);
    return_t add_ec2_b16(crypto_key* cryptokey, const char* curve, const char* x, const char* y, const char* d, keydesc&& desc);
    return_t add_ec2_b16rfc(crypto_key* cryptokey, const char* curve, const char* x, const char* y, const char* d, keydesc&& desc);

    /**
     * @brief   load ECC
     * @param[in] cryptokey - (crypto_key*)
     * @param[in] nid - (uint32)
     * @param[in] desc - (keydesc&&)
     */
    return_t add_ec(crypto_key* cryptokey, uint32 nid, keydesc&& desc);
    /**
     * @brief Add an EC key from its public and optional private coordinates.
     * @param[in] cryptokey - (crypto_key*) Destination key object.
     * @param[in] nid - (uint32) OpenSSL curve identifier.
     * @param[in] x - (const binary_t&) Public X coordinate.
     * @param[in] y - (const binary_t&) Public Y coordinate.
     * @param[in] d - (const binary_t&) Optional private scalar.
     * @param[in] desc - (keydesc&&) Key metadata.
     * @return error code (see error.hpp).
     */
    return_t add_ec(crypto_key* cryptokey, uint32 nid, const binary_t& x, const binary_t& y, const binary_t& d, keydesc&& desc);
    /**
     * @brief   load OKP
     * @param[in] cryptokey - (crypto_key*)
     * @param[in] nid - (uint32)
     * @param[in] desc - (keydesc&&)
     */
    return_t add_okp(crypto_key* cryptokey, uint32 nid, keydesc&& desc);
    return_t add_okp(crypto_key* cryptokey, const char* curve, keydesc&& desc);
    /**
     * @brief Add an OKP key from its public and private key material.
     * @param[in] cryptokey - (crypto_key*) Destination key object.
     * @param[in] nid - (uint32) OpenSSL curve identifier.
     * @param[in] x - (const binary_t&) Public key bytes.
     * @param[in] d - (const binary_t&) Private key bytes.
     * @param[in] desc - (keydesc&&) Key metadata.
     * @return error code (see error.hpp).
     */
    return_t add_okp(crypto_key* cryptokey, uint32 nid, const binary_t& x, const binary_t& d, keydesc&& desc);
    return_t add_okp(crypto_key* cryptokey, const char* curve, const binary_t& x, const binary_t& d, keydesc&& desc);
    return_t add_okp(crypto_key* cryptokey, uint32 nid, const byte_t* x, size_t xsize, const byte_t* d, size_t dsize, keydesc&& desc);

    /**
     * @brief   EC
     */

    return_t add_ec(crypto_key* cryptokey, uint32 nid, jwa_t alg, const binary_t& x, const binary_t& y, const binary_t& d, keydesc&& desc);

    return_t add_ec(crypto_key* cryptokey, const char* curve, keydesc&& desc);
    return_t add_ec(crypto_key* cryptokey, const char* curve, const binary_t& x, const binary_t& y, const binary_t& d, keydesc&& desc);

    return_t add_ec(crypto_key* cryptokey, uint32 nid, encoding_t encoding, const char* x, const char* y, const char* d, keydesc&& desc);
    return_t add_ec_b64(crypto_key* cryptokey, uint32 nid, const char* x, const char* y, const char* d, keydesc&& desc);
    return_t add_ec_b64u(crypto_key* cryptokey, uint32 nid, const char* x, const char* y, const char* d, keydesc&& desc);
    return_t add_ec_b16(crypto_key* cryptokey, uint32 nid, const char* x, const char* y, const char* d, keydesc&& desc);
    return_t add_ec_b16rfc(crypto_key* cryptokey, uint32 nid, const char* x, const char* y, const char* d, keydesc&& desc);

    return_t add_ec(crypto_key* cryptokey, const char* curve, encoding_t encoding, const char* x, const char* y, const char* d, keydesc&& desc);
    return_t add_ec_b64(crypto_key* cryptokey, const char* curve, const char* x, const char* y, const char* d, keydesc&& desc);
    return_t add_ec_b64u(crypto_key* cryptokey, const char* curve, const char* x, const char* y, const char* d, keydesc&& desc);
    return_t add_ec_b16(crypto_key* cryptokey, const char* curve, const char* x, const char* y, const char* d, keydesc&& desc);
    return_t add_ec_b16rfc(crypto_key* cryptokey, const char* curve, const char* x, const char* y, const char* d, keydesc&& desc);

    /**
     * @brief   EC compressed
     * @example
     *          const char* x = "98f50a4ff6c05861c8860d13a638ea56c3f5ad7590bbfbf054e1c7b4d91d6280";
     *          keychain.add_ec_compressed_b16(&key, ec_p256, x, true, nullptr, keydesc("test"));
     *          // ybit = true
     *          // y    = f01400b089867804b8e9fc96c3932161f1934f4223069170d924b7e03bf822bb
     * @remarks
     *          y0 (even), y1 (odd)
     *
     *          02 || x (ysign 0, y0)
     *          03 || x (ysign 1, y1)
     *
     *          ex. P-256 33 bytes
     *          02 || x (32 bytes)
     *          03 || x (32 bytes)
     */
    return_t add_ec_compressed(crypto_key* cryptokey, uint32 nid, const binary_t& x, bool ysign, const binary_t& d, keydesc&& desc);
    return_t add_ec_compressed(crypto_key* cryptokey, const char* curve, const binary_t& x, bool ysign, const binary_t& d, keydesc&& desc);

    return_t add_ec_compressed(crypto_key* cryptokey, uint32 nid, encoding_t encoding, const char* x, bool ysign, const char* d, keydesc&& desc);
    return_t add_ec_compressed_b64(crypto_key* cryptokey, uint32 nid, const char* x, bool ysign, const char* d, keydesc&& desc);
    return_t add_ec_compressed_b64u(crypto_key* cryptokey, uint32 nid, const char* x, bool ysign, const char* d, keydesc&& desc);
    return_t add_ec_compressed_b16(crypto_key* cryptokey, uint32 nid, const char* x, bool ysign, const char* d, keydesc&& desc);
    return_t add_ec_compressed_b16rfc(crypto_key* cryptokey, uint32 nid, const char* x, bool ysign, const char* d, keydesc&& desc);
    return_t add_ec_compressed(crypto_key* cryptokey, const char* curve, encoding_t encoding, const char* x, bool ysign, const char* d, keydesc&& desc);
    return_t add_ec_compressed_b64(crypto_key* cryptokey, const char* curve, const char* x, bool ysign, const char* d, keydesc&& desc);
    return_t add_ec_compressed_b64u(crypto_key* cryptokey, const char* curve, const char* x, bool ysign, const char* d, keydesc&& desc);
    return_t add_ec_compressed_b16(crypto_key* cryptokey, const char* curve, const char* x, bool ysign, const char* d, keydesc&& desc);
    return_t add_ec_compressed_b16rfc(crypto_key* cryptokey, const char* curve, const char* x, bool ysign, const char* d, keydesc&& desc);

    /**
     * @brief   EC uncompressed
     * @example
     *          const char* uncompressed_key_p256 =
     *              "04a6da7392ec591e17abfd535964b99894d13befb221b3def2ebe3830eac8f0151812677c4d6d2237e85cf01d6910cfb83954e76ba7352830534159897e8065780";
     *          keychain.add_ec_uncompressed_b16(&key, "P-256",
     *                      uncompressed_key_p256,  // 04 + x + y
     *                      "ab5473467e19346ceb0a0414e41da21d4d2445bc3025afe97c4e8dc8d513da39",
     *                      keydesc("P-256 uncompressed"));
     *          // x = a6da7392ec591e17abfd535964b99894d13befb221b3def2ebe3830eac8f0151
     *          // y = 812677c4d6d2237e85cf01d6910cfb83954e76ba7352830534159897e8065780
     *          // d = ab5473467e19346ceb0a0414e41da21d4d2445bc3025afe97c4e8dc8d513da39
     * @remarks
     *          04 || x || y
     *
     *          ex. P-256 65 bytes
     *          04 || x (32 bytes) || y (32 bytes)
     */
    return_t add_ec_uncompressed(crypto_key* cryptokey, uint32 nid, const binary_t& pubkey, const binary_t& privkey, keydesc&& desc);
    return_t add_ec_uncompressed(crypto_key* cryptokey, uint32 nid, const byte_t* pubkey, size_t pubsize, const byte_t* privkey, size_t privsize, keydesc&& desc);
    return_t add_ec_uncompressed(crypto_key* cryptokey, uint32 nid, encoding_t encoding, const char* pubkey, const char* privkey, keydesc&& desc);
    return_t add_ec_uncompressed_b64(crypto_key* cryptokey, uint32 nid, const char* pubkey, const char* privkey, keydesc&& desc);
    return_t add_ec_uncompressed_b64u(crypto_key* cryptokey, uint32 nid, const char* pubkey, const char* privkey, keydesc&& desc);
    return_t add_ec_uncompressed_b16(crypto_key* cryptokey, uint32 nid, const char* pubkey, const char* privkey, keydesc&& desc);
    return_t add_ec_uncompressed_b16rfc(crypto_key* cryptokey, uint32 nid, const char* pubkey, const char* privkey, keydesc&& desc);
    return_t add_ec_uncompressed(crypto_key* cryptokey, const char* curve, const binary_t& pubkey, const binary_t& privkey, keydesc&& desc);
    return_t add_ec_uncompressed(crypto_key* cryptokey, const char* curve, encoding_t encoding, const char* pubkey, const char* privkey, keydesc&& desc);
    return_t add_ec_uncompressed_b64(crypto_key* cryptokey, const char* curve, const char* pubkey, const char* privkey, keydesc&& desc);
    return_t add_ec_uncompressed_b64u(crypto_key* cryptokey, const char* curve, const char* pubkey, const char* privkey, keydesc&& desc);
    return_t add_ec_uncompressed_b16(crypto_key* cryptokey, const char* curve, const char* pubkey, const char* privkey, keydesc&& desc);
    return_t add_ec_uncompressed_b16rfc(crypto_key* cryptokey, const char* curve, const char* pubkey, const char* privkey, keydesc&& desc);

    /**
     * @brief   OKP
     * @param[in] cryptokey - (crypto_key*)
     * @param[in] nid - (uint32) NID_X25519, NID_X448, NID_ED25519, NID_ED448
     * @param[in] x - (const char*) "X25519", "X448", "Ed25519", "Ed448"
     * @param[in] d - (const char*)
     * @param[in] desc - (keydesc&&)
     */
    return_t add_okp(crypto_key* cryptokey, uint32 nid, encoding_t encoding, const char* x, const char* d, keydesc&& desc);
    return_t add_okp_b64(crypto_key* cryptokey, uint32 nid, const char* x, const char* d, keydesc&& desc);
    return_t add_okp_b64u(crypto_key* cryptokey, uint32 nid, const char* x, const char* d, keydesc&& desc);
    return_t add_okp_b16(crypto_key* cryptokey, uint32 nid, const char* x, const char* d, keydesc&& desc);
    return_t add_okp_b16rfc(crypto_key* cryptokey, uint32 nid, const char* x, const char* d, keydesc&& desc);
    return_t add_okp(crypto_key* cryptokey, const char* curve, encoding_t encoding, const char* x, const char* d, keydesc&& desc);
    return_t add_okp_b64(crypto_key* cryptokey, const char* curve, const char* x, const char* d, keydesc&& desc);
    return_t add_okp_b64u(crypto_key* cryptokey, const char* curve, const char* x, const char* d, keydesc&& desc);
    return_t add_okp_b16(crypto_key* cryptokey, const char* curve, const char* x, const char* d, keydesc&& desc);
    return_t add_okp_b16rfc(crypto_key* cryptokey, const char* curve, const char* x, const char* d, keydesc&& desc);

    /**
     * @brief   OCT
     */
    return_t add_oct(crypto_key* cryptokey, size_t size, keydesc&& desc);
    return_t add_oct(crypto_key* cryptokey, const binary_t& k, keydesc&& desc);
    return_t add_oct(crypto_key* cryptokey, const byte_t* k, size_t size, keydesc&& desc);
    return_t add_oct(crypto_key* cryptokey, jwa_t alg, const binary_t& k, keydesc&& desc);
    return_t add_oct(crypto_key* cryptokey, encoding_t encoding, const char* k, keydesc&& desc);
    return_t add_oct_b64(crypto_key* cryptokey, const char* k, keydesc&& desc);
    return_t add_oct_b64u(crypto_key* cryptokey, const char* k, keydesc&& desc);
    return_t add_oct_b16(crypto_key* cryptokey, const char* k, keydesc&& desc);
    return_t add_oct_b16rfc(crypto_key* cryptokey, const char* k, keydesc&& desc);

    /**
     * @brief   DH
     * @sa      Finite Field Diffie-Hellman Ephemeral
     * @remarks
     *          y = g^x mod p
     *            p : prime
     *            g : generator
     *            x : private key
     *            y : public key
     *
     * @example
     *          keychain.add_dh(&key, NID_ffdhe2048, keydesc("ffdhe2048"));
     *          keychain.add_dh(&key, NID_ffdhe3072, keydesc("ffdhe3072"));
     *          keychain.add_dh(&key, NID_ffdhe4096, keydesc("ffdhe4096"));
     *          keychain.add_dh(&key, NID_ffdhe6144, keydesc("ffdhe6144"));
     *          keychain.add_dh(&key, NID_ffdhe8192, keydesc("ffdhe8192"));
     */
    return_t add_dh(crypto_key* cryptokey, uint32 nid, keydesc&& desc);
    return_t add_dh(crypto_key* cryptokey, const char* curve, keydesc&& desc);

    return_t add_dh(crypto_key* cryptokey, uint32 nid, const binary_t& y, const binary_t& x, keydesc&& desc);
    return_t add_dh(crypto_key* cryptokey, uint32 nid, const binary_t& p, const binary_t& q, const binary_t& g, const binary_t& x, keydesc&& desc);
    return_t add_dh(crypto_key* cryptokey, uint32 nid, encoding_t encoding, const char* y, const char* x, keydesc&& desc);
    return_t add_dh_b64(crypto_key* cryptokey, uint32 nid, const char* y, const char* x, keydesc&& desc);
    return_t add_dh_b64u(crypto_key* cryptokey, uint32 nid, const char* y, const char* x, keydesc&& desc);
    return_t add_dh_b16(crypto_key* cryptokey, uint32 nid, const char* y, const char* x, keydesc&& desc);
    return_t add_dh_b16rfc(crypto_key* cryptokey, uint32 nid, const char* y, const char* x, keydesc&& desc);
    /**
     * @refer   GPT (y from pgq or pgx)
     * @remarks
     *          add_dh(key, NID_ffdhe2048, p, null, g, x, desc);           // ok (y from pgx)
     *          add_dh(key, NID_ffdhe2048, p, q, g, nullptr, desc);        // ok (y from pgq)
     *          add_dh(key, NID_ffdhe2048, p, nullptr, g, nullptr, desc);  // error
     */
    return_t add_dh(crypto_key* cryptokey, uint32 nid, encoding_t encoding, const char* p, const char* q, const char* g, const char* x, keydesc&& desc);
    return_t add_dh_b64(crypto_key* cryptokey, uint32 nid, const char* p, const char* q, const char* g, const char* x, keydesc&& desc);
    return_t add_dh_b64u(crypto_key* cryptokey, uint32 nid, const char* p, const char* q, const char* g, const char* x, keydesc&& desc);
    return_t add_dh_b16(crypto_key* cryptokey, uint32 nid, const char* p, const char* q, const char* g, const char* x, keydesc&& desc);
    return_t add_dh_b16rfc(crypto_key* cryptokey, uint32 nid, const char* p, const char* q, const char* g, const char* x, keydesc&& desc);

    /**
     * @brief DSA
     * @remarks
     *          y = g^x mod p
     *            p : prime
     *            g : generator
     *            x : private key
     *            y : public key
     * @example
     *          keychain.add_dsa(&key, nid_dsa, keydesc("DSA"));
     *          keychain.add_dsa_b16(&key, nid_dsa, y, x, p, q, g, keydesc("DSA private"));
     *          keychain.add_dsa_b16(&key, nid_dsa, y, nullptr, p, q, g, keydesc("DSA public"));
     */
    return_t add_dsa(crypto_key* cryptokey, uint32 nid, keydesc&& desc);
    return_t add_dsa(crypto_key* cryptokey, const char* name, keydesc&& desc);

    return_t add_dsa(crypto_key* cryptokey, uint32 nid, const binary_t& y, const binary_t& x, const binary_t& p, const binary_t& q, const binary_t& g, keydesc&& desc);
    /**
     * @remarks
     *          add_dsa(key, nid_dsa, y, x, nullptr, nullptr, nullptr, desc);        // ok
     *          add_dsa(key, nid_dsa, y, nullptr, nullptr, nullptr, nullptr, desc);  // ok
     *          add_dsa(key, nid_dsa, nullptr, x, p, nullptr, g, desc);              // ok (y from pgx)
     *          add_dsa(key, nid_dsa, nullptr, nullptr, p, q, g, desc);              // ok (y from pgq)
     *          add_dsa(key, nid_dsa, y, x, p, nullptr, g, desc);                    // ok (use y)
     *          add_dsa(key, nid_dsa, y, nullptr, p, q, g, desc);                    // ok (use y)
     *          add_dsa(key, nid_dsa, y, nullptr, p, nullptr, g, desc);              // ok (use y)
     *          add_dsa(key, nid_dsa, nullptr, nullptr, p, nullptr, g, desc);        // error
     */
    return_t add_dsa(crypto_key* cryptokey, uint32 nid, encoding_t, const char* y, const char* x, const char* p, const char* q, const char* g, keydesc&& desc);
    return_t add_dsa_b64(crypto_key* cryptokey, uint32 nid, const char* y, const char* x, const char* p, const char* q, const char* g, keydesc&& desc);
    return_t add_dsa_b64u(crypto_key* cryptokey, uint32 nid, const char* y, const char* x, const char* p, const char* q, const char* g, keydesc&& desc);
    return_t add_dsa_b16(crypto_key* cryptokey, uint32 nid, const char* y, const char* x, const char* p, const char* q, const char* g, keydesc&& desc);
    return_t add_dsa_b16rfc(crypto_key* cryptokey, uint32 nid, const char* y, const char* x, const char* p, const char* q, const char* g, keydesc&& desc);

    /*
     * @brief   ML-KEM, ML-DSA, SLH-DSA
     * @param[in] nid - (uint32)
     *              NID_ML_KEM_512, NID_ML_KEM_768, NID_ML_KEM_1024
     *              NID_ML_DSA_44, NID_ML_DSA_65, NID_ML_DSA_87
     *              NID_SLH_DSA_SHA2_128s, NID_SLH_DSA_SHA2_128f, NID_SLH_DSA_SHA2_192s, NID_SLH_DSA_SHA2_192f, NID_SLH_DSA_SHA2_256s, NID_SLH_DSA_SHA2_256f
     *              NID_SLH_DSA_SHAKE_128s, NID_SLH_DSA_SHAKE_128f, NID_SLH_DSA_SHAKE_192s, NID_SLH_DSA_SHAKE_192f, NID_SLH_DSA_SHAKE_256s, NID_SLH_DSA_SHAKE_256f
     * @param[in] name - (const char*)
     *              ML-KEM-512, ML-KEM-768, ML-KEM-1024
     *              ML-DSA-44, ML-DSA-65, ML-DSA-87
     *              SLH-DSA-SHA2-128s, SLH-DSA-SHA2-128f, SLH-DSA-SHA2-192s, SLH-DSA-SHA2-192f, SLH-DSA-SHA2-256s, SLH-DSA-SHA2-256f
     *              SLH-DSA-SHAKE-128s, SLH-DSA-SHAKE-128f, SLH-DSA-SHAKE-192s, SLH-DSA-SHAKE-192f, SLH-DSA-SHAKE-256s, SLH-DSA-SHAKE-256f
     * @pram    encoding_t fmt [in]
     *              encoding_base64
     *              encoding_base64url
     *              encoding_base16
     *              encoding_base16rfc
     * @param[in] encoding - (key_encoding_t)
     *              key_encoding_priv_pem
     *              key_encoding_encrypted_priv_pem
     *              key_encoding_pub_pem
     *              key_encoding_priv_der
     *              key_encoding_encrypted_priv_der
     *              key_encoding_pub_der
     *              key_encoding_priv_raw
     *              key_encoding_pub_raw
     * @param[in] key - (const binary_t&) ML-KEM, ML-DSA, SLH-DSA public key or private key
     * @remarks openssl-3.5 required
     *          ML-KEM, ML-DSA, SLH-DSA share same function body (except only kty)
     */
    return_t add_ossl3(crypto_key* cryptokey, uint32 nid, keydesc&& desc);
    return_t add_ossl3(crypto_key* cryptokey, const char* name, keydesc&& desc);

    return_t add_ossl3(crypto_key* cryptokey, uint32 nid, const binary_t& key, key_encoding_t encoding, keydesc&& desc);
    return_t add_ossl3(crypto_key* cryptokey, uint32 nid, const byte_t* key, size_t keysize, key_encoding_t encoding, keydesc&& desc);
    return_t add_ossl3(crypto_key* cryptokey, const char* name, const binary_t& key, key_encoding_t encoding, keydesc&& desc);
    return_t add_ossl3(crypto_key* cryptokey, const char* name, const byte_t* key, size_t keysize, key_encoding_t encoding, keydesc&& desc);

    return_t add_ossl3(crypto_key* cryptokey, uint32 nid, encoding_t fmt, const char* key, key_encoding_t encoding, keydesc&& desc);
    return_t add_ossl3(crypto_key* cryptokey, const char* name, encoding_t fmt, const char* key, key_encoding_t encoding, keydesc&& desc);

    return_t add_ossl3_b64(crypto_key* cryptokey, uint32 nid, const char* key, key_encoding_t encoding, keydesc&& desc);
    return_t add_ossl3_b64u(crypto_key* cryptokey, uint32 nid, const char* key, key_encoding_t encoding, keydesc&& desc);
    return_t add_ossl3_b16(crypto_key* cryptokey, uint32 nid, const char* key, key_encoding_t encoding, keydesc&& desc);
    return_t add_ossl3_b16rfc(crypto_key* cryptokey, uint32 nid, const char* key, key_encoding_t encoding, keydesc&& desc);

    return_t add_ossl3_b64(crypto_key* cryptokey, const char* name, const char* key, key_encoding_t encoding, keydesc&& desc);
    return_t add_ossl3_b64u(crypto_key* cryptokey, const char* name, const char* key, key_encoding_t encoding, keydesc&& desc);
    return_t add_ossl3_b16(crypto_key* cryptokey, const char* name, const char* key, key_encoding_t encoding, keydesc&& desc);
    return_t add_ossl3_b16rfc(crypto_key* cryptokey, const char* name, const char* key, key_encoding_t encoding, keydesc&& desc);

    /**
     * @brief   group
     * @example
     *          // the secp256r1 keys of kid1 and kid2 are different.
     *          keychain.add_ec2(&key, "secp256r1", keydesc(kid1"));
     *          keychain.add_group(&key, keydesc("kid2"), tls_group_t::secp256r1mlkem768, 2, NID_X9_62_prime256v1, nid_mlkem768);
     *
     *          keychain.add_group(&key, keydesc("kid3"), tls_group_t::x25519mlkem768, 2, NID_X25519, nid_mlkem768);
     *          keychain.add_group(&key, keydesc("kid4"), tls_group_t::secp384r1mlkem1024, 2, NID_secp384r1, nid_mlkem1024);
     */
    return_t add_group(crypto_key* cryptokey, const char* kid, uint16 group, uint8 count, ...);

   protected:
};

}  // namespace crypto
}  // namespace hotplace

#endif
