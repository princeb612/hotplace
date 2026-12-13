/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   bignumber.hpp
 * @author Soo Han and ChatGPT
 * @desc
 *
 * Revision History
 * Date         Name                Description
 * 2006-03-28   Soo Han & ChatGPT   prototype
 *
 */

#ifndef __HOTPLACE_SDK_BASE_SYSTEM_BIGNUMBER__
#define __HOTPLACE_SDK_BASE_SYSTEM_BIGNUMBER__

#include <functional>
#include <hotplace/sdk/base/basic/variant.hpp>
#include <hotplace/sdk/base/nostd/atoi.hpp>
#include <hotplace/sdk/base/nostd/cast.hpp>
#include <hotplace/sdk/base/nostd/exception.hpp>
#include <hotplace/sdk/base/system/endian.hpp>  // is_little_endian
#include <hotplace/sdk/base/system/types.hpp>
#include <iomanip>
#include <sstream>
#include <type_traits>

namespace hotplace {

namespace custom {

/**
 * @sa  bignumber
 */
template <typename T>
struct is_pure_integral {
   private:
    // remove cv-qualifier(const, volatile), reference
    using raw_type = typename std::remove_cv<typename std::remove_reference<T>::type>::type;

   public:
    static const bool value = is_integral<raw_type>::value && !std::is_pointer<typename std::remove_reference<T>::type>::value && !std::is_same<raw_type, bool>::value &&
                              !std::is_same<raw_type, wchar_t>::value;
};

// clang-format off

template <typename T> using is_pure_integral_t = typename std::enable_if<is_pure_integral<T>::value>::type;
template <typename T> using is_pure_signed_integral = typename std::enable_if<is_pure_integral<T>::value && is_integral<T>::is_signed>::type;
template <typename T> using is_pure_unsigned_integral = typename std::enable_if<is_pure_integral<T>::value && !is_integral<T>::is_signed>::type;

// clang-format on

template <typename T, bool is_enum_v = std::is_enum<T>::value>
struct bn_underlying_type {
    using type = T;
};

template <typename T>
struct bn_underlying_type<T, true> {
    using type = typename std::underlying_type<T>::type;
};

}  // namespace custom

/*
 * @brief   big number
 * @refer   ChatGPT (+, -, *, /, mod, gcd, modinv, modpow, sqrt, <<, >>)
 * @remarks
 *          int8     -128 ~ 127
 *          int16    -32768 ~ 32767
 *          int32    -2147483648 ~ 2147483647
 *          int64    -9223372036854775808 ~ 9223372036854775807
 *          int128   -170141183460469231731687303715884105728 ~ 170141183460469231731687303715884105727
 *          uint8    0 ~ 255
 *          uint16   0 ~ 65535
 *          uint32   0 ~ 4294967295
 *          uint64   0 ~ 18446744073709551615
 *          uint128  0 ~ 340282366920938463463374607431768211455
 *
 *          int128(MSVC), bigint, int512, ...
 *          sizeof(limb) = 4
 *
 *          std::vector<uint32> stream;
 *          bignumber value;
 *          while(value > 0) {
 *              stream.push_back(value % base2p32);
 *              value /= base2p32;
 *          }
 *          sign = (stream.back() < 0x80000000) ? 1 : -1;
 *
 *          // example
 *          // bignumber b = (bignumber(1) << 63) - bignumber(1);
 *          // 9223372036854775807 (0x7fffffffffffffff)
 *          // std::vector<uint32> _limbs;
 *          // _limbs[0] = 0xffffffff;
 *          // _limbs[1] = 0x7fffffff;
 *          // _sign = 1;
 * @example
 *          // operator + - * / %
 *          {
 *              bignumber n1(123456789012345678LL);
 *              bignumber n2(9876543210LL);
 *              _test_case.assert((n1 + n2).str() == "123456798888888888", __FUNCTION__, "add");
 *              _test_case.assert((n1 - n2).str() == "123456779135802468", __FUNCTION__, "sub");
 *              _test_case.assert((n1 * n2).str() == "1219326311248285312223746380", __FUNCTION__, "mult");
 *              _test_case.assert((n1 / n2).str() == "12499999", __FUNCTION__, "div");
 *              _test_case.assert((n1 % n2).str() == "8763888888", __FUNCTION__, "mod");
 *          }
 *
 *          // bitshift
 *          {
 *              bits = 256;
 *              bignumber intmin = -(bignumber(1) << (bits - 1));                 // int256.min
 *              bignumber intmax =  (bignumber(1) << (bits - 1)) - bignumber(1);  // int256.max
 *              bignumber uintmax = (bignumber(1) << bits) - bignumber(1);        // uint256.max
 *              _logger->writeln("int256.min = %s",   intmin.str().c_str());
 *              _logger->writeln("int256.max = %s",   intmax.str().c_str());
 *              _logger->writeln("uint256.max = %s", uintmin.str().c_str());
 *          }
 *
 *          // bitwise AND OR XOR
 *          {
 *              auto bit_and = n1 & n2;
 *              auto bit_or  = n1 | n2;
 *              auto bit_xor = n1 ^ n2;
 *              _logger->writeln("AND %s, bit_and.hex().c_str());
 *              _logger->writeln("OR  %s, bit_or .hex().c_str());
 *              _logger->writeln("XOR %s, bit_xor.hex().c_str());
 *          }
 */
class HOTPLACE_BASE_API bignumber {
    static constexpr uint64 base2p32 = 0x100000000;  // intuitive 2^32

   public:
    bignumber();
    bignumber(const bignumber& other);
    bignumber(bignumber&& other);

    template <typename T, typename custom::is_pure_integral_t<T>* = nullptr>
    bignumber(T value) {
        set(value);
    }

    bignumber(const variant_t& vt);
    /**
     * @brief   big-endian byte order stream
     */
    bignumber(const byte_t* p, size_t n, bool isunsigned = true);
    /**
     * @brief   base16 hex-stream
     */
    bignumber(const binary_t& b);
    /**
     * @brief   numeric, hexdecimal string
     * @example
     *          bignumber bn("1");
     *          bignumber bn("18446744073709551615");
     *          bignumber bn("0x7fffffffffffffff");
     *          bignumber bn("0xffffffffffffffff");  // uint128.max
     *
     *          // larger than c++ types
     *          bignumber bn("340282366920938463463374607431768211456");
     *          bignumber bn("0x10000000000000000");
     */
    bignumber(const std::string& value);
    ~bignumber();

    bignumber& operator=(const bignumber& other);
    bignumber& operator=(bignumber&& other);

    template <typename T, typename custom::is_pure_integral_t<T>* = nullptr>
    bignumber& operator=(T value) {
        set(value);
        return *this;
    }

    bignumber& operator=(const variant_t& vt);
    bignumber& operator=(const binary_t& base16hexstream);
    bignumber& operator=(const char* value);
    bignumber& operator=(const std::string& value);

    /**
     * @brief   add
     */
    bignumber operator+(const bignumber& other) const;
    bignumber& operator+=(const bignumber& other);

    /**
     * @brief   subtract
     */
    bignumber operator-(const bignumber& other) const;
    bignumber& operator-=(const bignumber& other);

    /**
     * @brief   multiply
     */
    bignumber operator*(const bignumber& other) const;
    bignumber& operator*=(const bignumber& other);

    /**
     * @brief   divide
     */
    bignumber operator/(const bignumber& other) const;
    bignumber& operator/=(const bignumber& other);

    /**
     * @brief   module
     */
    bignumber operator%(const bignumber& other) const;
    bignumber& operator%=(const bignumber& other);

    /**
     * @brief   AND
     */
    bignumber operator&(const bignumber& other) const;
    bignumber& operator&=(const bignumber& other);

    /**
     * @brief   OR
     */
    bignumber operator|(const bignumber& other) const;
    bignumber& operator|=(const bignumber& other);

    /**
     * @brief   XOR
     */
    bignumber operator^(const bignumber& other) const;
    bignumber& operator^=(const bignumber& other);

    /**
     * @brief   NOT
     */
    bignumber operator~() const;

    /**
     * @brief   compare
     * @example
     *          bignumber bn("340282366920938463463374607431768211456");  // uint128.max + 1
     *          bignumber bn2("0x100000000000000000000000000000000");
     *          _test_case.assert(bn == bn2, __FUNCTION__, "compare");
     */
    bool operator<(const bignumber& other) const;
    bool operator<=(const bignumber& other) const;
    bool operator>(const bignumber& other) const;
    bool operator>=(const bignumber& other) const;

    bool operator==(const bignumber& other) const;
    bool operator!=(const bignumber& other) const;

    /**
     * @brief   bitshift
     */
    bignumber operator<<(const bignumber& shift) const;
    bignumber& operator<<=(const bignumber& shift);

    bignumber operator>>(const bignumber& shift) const;
    bignumber& operator>>=(const bignumber& shift);

    /**
     * @example
     *          bn = -bn;
     */
    bignumber& operator-();

    /**
     * @brief   ++bn, --bn
     */
    bignumber& operator++();
    bignumber& operator--();
    /**
     * @brief   bn++, bn--
     */
    bignumber operator++(int);
    bignumber operator--(int);

    explicit operator bool() const;
    explicit operator uint8() const;
    explicit operator uint16() const;
    explicit operator uint32() const;

    /**
     * @brief   bignumber to bytestream (BE) and vice versa.
     */
    HOTPLACE_BASE_API friend binary_t& operator<<(binary_t& lhs, const bignumber& rhs);
    HOTPLACE_BASE_API friend std::string& operator<<(std::string& lhs, const bignumber& rhs);
    HOTPLACE_BASE_API friend binary_t& operator>>(const bignumber& lhs, binary_t& rhs);
    HOTPLACE_BASE_API friend std::string& operator>>(const bignumber& lhs, std::string& rhs);

    template <typename T, typename custom::is_pure_signed_integral<T>* = nullptr>
    bignumber& set(T value) {
        _v.clear();

        using calc_type = typename custom::bn_underlying_type<T>::type;
        calc_type target_value = static_cast<calc_type>(value);

        if (target_value >= 0) {
            _sign = 1;
        } else {
            _sign = -1;
            target_value = -target_value;
        }

        uint64 temp = static_cast<uint64>(target_value);

        while (temp) {
            _v.push_back(temp % base2p32);
            temp /= base2p32;
        }

        if (_v.empty()) {
            _sign = 1;
        }

        return *this;
    }
    template <typename T, typename custom::is_pure_unsigned_integral<T>* = nullptr>
    bignumber& set(T value) {
        _sign = 1;
        _v.clear();

        uint64 temp = static_cast<uint64>(value);

        while (temp) {
            _v.push_back(temp % base2p32);
            temp /= base2p32;
        }
        trim();

        return *this;
    }

    // #ifdef __SIZEOF_INT128__
    //     bignumber& set(int128 value);
    //     bignumber& setu(uint128 value);
    // #else
    //     bignumber& set(int64 value);
    //     bignumber& setu(uint64 value);
    // #endif
    bignumber& set(const variant_t& vt);
    bignumber& set(const byte_t* p, size_t n, bool isunsigned = true);
    bignumber& set(const binary_t& base16hexstream);
    bignumber& set(const std::string& value);
    bignumber& set(const char* value);

    static bignumber add(const bignumber& lhs, const bignumber& rhs);
    static bignumber sub(const bignumber& lhs, const bignumber& rhs);
    static bignumber mult_simple(const bignumber& lhs, const bignumber& rhs);
    static bignumber mult(const bignumber& lhs, const bignumber& rhs);
    static bignumber div(const bignumber& lhs, const bignumber& rhs);
    static bignumber mod(const bignumber& lhs, const bignumber& rhs);
    static std::pair<bignumber, bignumber> divide(const bignumber& lhs, const bignumber& rhs);
    static bignumber bitwise_and(const bignumber& lhs, const bignumber& rhs);
    static bignumber bitwise_or(const bignumber& lhs, const bignumber& rhs);
    static bignumber bitwise_xor(const bignumber& lhs, const bignumber& rhs);
    static bignumber bitwise_not(const bignumber& other);

    static bignumber gcd(const bignumber& lhs, const bignumber& rhs);
    /**
     * @brief a^-1 mod m, however only when gcd(a, m) = 1
     */
    static bignumber modinv(bignumber a, bignumber m);
    /**
     * @brief base^exp mod m
     */
    static bignumber modpow(bignumber base, bignumber exp, const bignumber& m);
    /**
     * @brief square root
     */
    static bignumber sqrt(const bignumber& other);
    /**
     * @brief pow 2^100=1267650600228229401496703205376
     */
    static bignumber pow(bignumber base, bignumber exp);
    /* 2^n */
    static const bignumber& pow2(size_t n);
    /* 10^n */
    static const bignumber& pow10(size_t n);
    /* is 2^n */
    static bool ispow2(const bignumber& bn);

    bignumber& add(const bignumber& other);
    bignumber& sub(const bignumber& other);
    bignumber& mult(const bignumber& other);
    bignumber& div(const bignumber& other);
    bignumber& mod(const bignumber& other);
    bignumber& abs();
    bignumber& neg();
    bignumber& bitwise_and(const bignumber& other);
    bignumber& bitwise_or(const bignumber& other);
    bignumber& bitwise_xor(const bignumber& other);
    bignumber& bitwise_not();
    bignumber& sqrt();

    /**
     * @brief   decimal string
     * @example
     *          bignumber bn("0xffffffffffffffffffffffffffffffff");  // uint128.max
     *          bn = -bn;
     *          bn.str(); // "-340282366920938463463374607431768211455"
     */
    std::string str() const;
    /**
     * @brief   hexdecimal string
     * @example
     *          bignumber bn("340282366920938463463374607431768211456");  // uint128.max + 1
     *          bn.hex(); // "0x100000000000000000000000000000000"
     */
    std::string hex() const;
    /**
     * @brief   capacity
     * @remarks number of internal limb (uint32)
     */
    size_t capacity() const;
    size_t unsigned_byte_capacity() const;
    size_t signed_byte_capacity() const;
    /**
     * @brief   dump (debugging purpose)
     */
    template <typename F>  // void(const binary_t&)
    void dump(F func) const {
        binary_t out;
        for (size_t i = _v.size(); i > 0; --i) {
            size_t idx = i - 1;
            auto x = _v[idx];
            if (is_little_endian()) {
                x = hton32(x);
            }
            for (int j = 0; j < 4; j++) {
                out.push_back((x >> (8 * j)) & 0xFF);
            }
        }
        func(out);
    }
    /**
     * @brief   base16 hexdecimal stream
     * @param[out] base16hexstream - (binary_t&) Receives the base-16 encoded stream.
     * @param[in] trimzero - (bool optional) true
     * @return  sign 1 positive, -1 negative
     */
    int get(binary_t& base16hexstream, bool trimzero = true) const;

    /*
     * @return T
     * @example
     *          auto i8 = bn.t_bntoi<int8>();
     *          auto i128 = bn.t_bntoi<int128>();
     * @sa      str(), hex()
     */
    template <typename T>
    T t_bntoi() const {
        T value = 0;
        size_t tsize = sizeof(T);
        bignumber bn = normalize(*this, tsize << 3, std::is_signed<T>::value);

        binary_t bin;
        bn >> bin;  // base16, BE
        size_t size = bin.size();
        if (size > tsize) {
            bin.erase(bin.begin(), bin.begin() + size - tsize);
        } else if (size < tsize) {
            auto n = tsize - size;
            while (n--) {
                bin.insert(bin.begin(), 0);
            }
        }
        if (is_big_endian()) {
            value = *(T*)bin.data();
        } else if (is_little_endian()) {
            value = *(T*)bin.data();
            if (tsize > 1) {
                value = convert_endian(value);
            }
        }
        if (bn < 0) {
            value = static_cast<T>(0 - value);  // value = -value
        }
        return value;
    }

    static int compare(const bignumber& lhs, const bignumber& rhs);

   protected:
    bignumber leftshift(const bignumber& v, const bignumber& shift) const;
    bignumber rightshift(const bignumber& v, const bignumber& shift) const;

    void trim();

    static int abscmp(const bignumber& lhs, const bignumber& rhs);
    static bignumber absadd(const bignumber& lhs, const bignumber& rhs);
    static bignumber abssub(const bignumber& lhs, const bignumber& rhs);

#ifdef __SIZEOF_INT128__
    bignumber bn_mod(uint128 bits) const;
    bignumber bn_half(uint128 bits) const;
    bignumber normalize(const bignumber& other, uint128 bits, bool sign) const;
#else
    bignumber bn_mod(uint64 bits) const;
    bignumber bn_half(uint64 bits) const;
    bignumber normalize(const bignumber& other, uint64 bits, bool sign) const;
#endif

   private:
    /**
     * | uint32.max + 1          | sign  1, vector {0, 1},                 |
     * | "4294967296"            | sign  1, vector {0, 1},                 |
     * | "-4294967296"           | sign -1, vector {0, 1},                 |
     * | uint64.max + 1          | sign  1, vector {0, 0, 1}               |
     * | "18446744073709551616"  | sign  1, vector {0, 0, 1}               |
     * | "-18446744073709551616" | sign -1, vector {0, 0, 1}               |
     * |  0x123456789abcdef      | sign  1, vector {0x89abcdef, 0x1234567} |
     * | -0x123456789abcdef      | sign -1, vector {0x89abcdef, 0x1234567} |
     */
    std::vector<uint32> _v;
    int _sign;
};

template <>
inline bignumber variant::as<bignumber>() const {
    if ((_vt.type == vartype_t::TYPE_BIGNUMBER) && _vt.data.bstr) {
        return bignumber(_vt.data.bstr, _vt.size);
    }
    return bignumber();
}

}  // namespace hotplace

#endif
