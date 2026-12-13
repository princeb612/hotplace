/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   binary.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_BASE_BASIC_BINARY__
#define __HOTPLACE_SDK_BASE_BASIC_BINARY__

#include <string.h>

#include <functional>
#include <hotplace/sdk/base/basic/types.hpp>
#include <hotplace/sdk/base/nostd/traits.hpp>
#include <hotplace/sdk/base/system/endian.hpp>
#include <hotplace/sdk/base/system/ieee754.hpp>
#include <hotplace/sdk/base/system/uint.hpp>

namespace hotplace {

namespace detail {
inline void erase_secure(binary_t& data) noexcept {
    volatile byte_t* p = data.data();
    for (size_t i = 0; i < data.size(); ++i) {
        p[i] = 0;
    }
    data.clear();
}
}  // namespace detail

/**
 * @sample
 *          binary_t bin;
 *          binary_push(bin, 0xff);
 *          uint16 ui16 = 0x1234;
 *          binary_append(bin, ui16, hton16);
 *          uint32 ui32 = 0x1234;
 *          binary_append(bin, ui32, hton32);
 *          // 00000000 : FF 12 34 00 00 12 34 -- -- -- -- -- -- -- -- -- | ..4...4
 *
 *          bin.clear();
 *          binary_append(bin, "We don't playing because we grow old; we grow old because we stop playing.");
 *          // 00000000 : 57 65 20 64 6F 6E 27 74 20 70 6C 61 79 69 6E 67 | We don't playing
 *          // 00000010 : 20 62 65 63 61 75 73 65 20 77 65 20 67 72 6F 77 |  because we grow
 *          // 00000020 : 20 6F 6C 64 3B 20 77 65 20 67 72 6F 77 20 6F 6C |  old; we grow ol
 *          // 00000030 : 64 20 62 65 63 61 75 73 65 20 77 65 20 73 74 6F | d because we sto
 *          // 00000040 : 70 20 70 6C 61 79 69 6E 67 2E -- -- -- -- -- -- | p playing.
 *
 *          bin.clear();
 *          uint128 ui128 = t_htoi<uint128>("0123456789abcdef");
 *          binary_append(bin, ui128, hton128);
 *          // 00000000 : 00 00 00 00 00 00 00 00 01 23 45 67 89 AB CD EF | .........#Eg....
 *
 */
HOTPLACE_BASE_API return_t binary_push(binary_t& target, byte_t value);

/*
 * @brief   int8~int128, uint8~uint128
 * @example
 *          binary_append(bin, i8);
 *          binary_append(bin, ui8);
 *          binary_append(bin, i16);
 *          binary_append(bin, ui16);
 *          binary_append(bin, i16, hton16);
 *          binary_append(bin, ui16, hton16);
 *          binary_append(bin, i32);
 *          binary_append(bin, ui32);
 *          binary_append(bin, i32, hton32);
 *          binary_append(bin, ui32, hton32);
 *          binary_append(bin, i64);
 *          binary_append(bin, ui64);
 *          binary_append(bin, i64, hton64);
 *          binary_append(bin, ui64, hton64);
 *          #if defined __SIZEOF_INT128__
 *          binary_append(bin, i128);
 *          binary_append(bin, ui128);
 *          binary_append(bin, i128, hton128);
 *          binary_append(bin, ui128, hton128);
 *          #endif
 */

template <typename T, typename transformer_t, typename = typename std::enable_if<custom::is_integral<T>::value>::type>
return_t binary_append(binary_t& target, T value, transformer_t func) {
    using make_unsigned_t = typename custom::make_unsigned<T>::type;

    make_unsigned_t unsigned_value = static_cast<make_unsigned_t>(value);
    make_unsigned_t final_value = (func) ? func(unsigned_value) : unsigned_value;

    const byte_t* p = reinterpret_cast<const byte_t*>(&final_value);
    target.insert(target.end(), p, p + sizeof(T));
    return errorcode_t::success;
}

template <typename T, typename = typename std::enable_if<custom::is_integral<T>::value>::type>
return_t binary_append(binary_t& target, T value) {
    using make_unsigned_t = typename custom::make_unsigned<T>::type;

    make_unsigned_t final_value = static_cast<make_unsigned_t>(value);
    const byte_t* p = reinterpret_cast<const byte_t*>(&final_value);

    target.insert(target.end(), p, p + sizeof(T));
    return errorcode_t::success;
}

template <typename T, typename = typename std::enable_if<std::is_same<T, float>::value>::type>
return_t binary_append(binary_t& target, T value, uint32 (*func)(uint32) = nullptr) {
    auto final_value = binary32_from_fp32(value);
    return binary_append(target, final_value, func);
}

template <typename T, typename = typename std::enable_if<std::is_same<T, double>::value>::type>
return_t binary_append(binary_t& target, T value, uint64 (*func)(uint64) = nullptr) {
    auto final_value = binary64_from_fp64(value);
    return binary_append(target, final_value, func);
}

HOTPLACE_BASE_API return_t binary_append(binary_t& target, const std::string& value);
HOTPLACE_BASE_API return_t binary_append(binary_t& target, const binary_t& value);
HOTPLACE_BASE_API return_t binary_append(binary_t& target, const char* buf);
HOTPLACE_BASE_API return_t binary_append(binary_t& target, const char* buf, size_t size);
HOTPLACE_BASE_API return_t binary_append(binary_t& target, const byte_t* buf, size_t size);
HOTPLACE_BASE_API return_t binary_append(binary_t& target, const byte_t* buf, size_t from, size_t to);

HOTPLACE_BASE_API return_t binary_append24(binary_t& target, uint32 value, uint32 (*func)(uint32) = nullptr);
HOTPLACE_BASE_API return_t binary_append48(binary_t& target, uint64 value, uint64 (*func)(uint64) = nullptr);

/**
 * @brief   append
 * @param[out] target - (binary_t&)
 * @param[in] bnlen - (uint32) Number of bytes to append, limited to sizeof(T)
 *          in case of (len == sizeof(T)) it works like binary_append
 * @param[in] value - (T)
 * @param[in] func - (transformer_t optional) hton16, ..., hton128
 * @sample
 *          uint32 ui32 = 0x12345678;
 *
 *          // narrow
 *          // 00000000 : 56 78 -- -- -- -- -- -- -- -- -- -- -- -- -- -- | Vx
 *          binary_t bin;
 *          binary_append_n<uint32>(bin, sizeof(uint16), ui32, hton32);
 *
 *          // wide
 *          // 00000000 : 00 00 00 00 12 34 56 78 -- -- -- -- -- -- -- -- | .....4Vx
 *          binary_append_n<uint32>(bin, sizeof(uint64), ui32, hton32);
 *          bin.clear();
 *
 *          uint128 ui128 = t_htoi<uint128>("0123456789abcdef");
 *          binary_append2(bin, 8, ui128, hton128); // append
 *          // 00000000 : 01 23 45 67 89 AB CD EF -- -- -- -- -- -- -- -- | .#Eg....
 */
template <typename T, typename transformer_t, typename = typename std::enable_if<custom::is_integral<T>::value>::type>
return_t binary_append_n(binary_t& target, uint32 bnlen, T value, transformer_t func) {
    using make_unsigned_t = typename custom::make_unsigned<T>::type;

    make_unsigned_t unsigned_value = static_cast<make_unsigned_t>(value);
    make_unsigned_t final_value = (func) ? func(unsigned_value) : unsigned_value;

    uint32 tsize = sizeof(T);
    size_t toffset = 0;
    if (bnlen < tsize) {
        toffset = tsize - bnlen;
        tsize = bnlen;
    }

    // 1. accurately secure the total required capacity in advance (to prevent double reallocation).
    target.reserve(target.size() + bnlen);

    // 2. if upper byte padding (0x00) is required, you must insert additional data using padding.
    if (bnlen > tsize) {
        target.insert(target.end(), bnlen - tsize, byte_t(0));
    }

    // 3. actual value byte range insert (no zero-initialization)
    const byte_t* p = reinterpret_cast<const byte_t*>(&final_value) + toffset;
    target.insert(target.end(), p, p + tsize);

    return errorcode_t::success;
}

template <typename T, typename = typename std::enable_if<custom::is_integral<T>::value>::type>
return_t binary_append_n(binary_t& target, uint32 bnlen, T value) {
    using make_unsigned_t = typename custom::make_unsigned<T>::type;

    make_unsigned_t final_value = static_cast<make_unsigned_t>(value);

    uint32 tsize = sizeof(T);
    size_t toffset = 0;
    if (bnlen < tsize) {
        toffset = tsize - bnlen;
        tsize = bnlen;
    }

    target.reserve(target.size() + bnlen);

    if (bnlen > tsize) {
        target.insert(target.end(), bnlen - tsize, byte_t(0));
    }

    const byte_t* p = reinterpret_cast<const byte_t*>(&final_value) + toffset;
    target.insert(target.end(), p, p + tsize);

    return errorcode_t::success;
}

/**
 * @brief   overwrite (resize and fill)
 */
template <typename T, typename transformer_t, typename = typename std::enable_if<custom::is_integral<T>::value>::type>
return_t binary_load(binary_t& target, size_t bnlen, T value, transformer_t func) {
    using make_unsigned_t = typename custom::make_unsigned<T>::type;

    make_unsigned_t unsigned_value = static_cast<make_unsigned_t>(value);
    make_unsigned_t final_value = (func) ? func(unsigned_value) : unsigned_value;
    target.clear();
    target.resize(bnlen);
    if (0 != bnlen) {
        size_t tsize = sizeof(T);
        size_t toffset = 0;
        if (bnlen < tsize) {
            toffset = tsize - bnlen;
            tsize = bnlen;
        }
        memcpy(target.data() + (bnlen - tsize), reinterpret_cast<const byte_t*>(&final_value) + toffset, tsize);
    }
    return errorcode_t::success;
}

template <typename T, typename = typename std::enable_if<custom::is_integral<T>::value>::type>
return_t binary_load(binary_t& target, size_t bnlen, T value) {
    using make_unsigned_t = typename custom::make_unsigned<T>::type;

    make_unsigned_t final_value = static_cast<make_unsigned_t>(value);

    target.resize(bnlen, 0);
    if (0 != bnlen) {
        size_t tsize = sizeof(T);
        size_t toffset = 0;
        if (bnlen < tsize) {
            toffset = tsize - bnlen;
            tsize = bnlen;
        }
        memcpy(target.data() + (bnlen - tsize), reinterpret_cast<const byte_t*>(&final_value) + toffset, tsize);
    }
    return errorcode_t::success;
}

HOTPLACE_BASE_API return_t binary_load(binary_t& target, size_t limit, const byte_t* data, size_t len);

HOTPLACE_BASE_API return_t binary_fill(binary_t& target, size_t count, const byte_t& value);

static inline binary_t& operator<<(binary_t& lhs, uint8 rhs) {
    lhs.push_back(rhs);
    return lhs;
}

static inline binary_t& operator<<(binary_t& lhs, uint16 rhs) {
    binary_append(lhs, rhs, hton16);
    return lhs;
}

static inline binary_t& operator<<(binary_t& lhs, uint24_t rhs) {
    lhs.insert(lhs.end(), rhs.data, rhs.data + rhs.capacity());
    return lhs;
}

static inline binary_t& operator<<(binary_t& lhs, uint32 rhs) {
    binary_append(lhs, rhs, hton32);
    return lhs;
}

static inline binary_t& operator<<(binary_t& lhs, uint48_t rhs) {
    lhs.insert(lhs.end(), rhs.data, rhs.data + rhs.capacity());
    return lhs;
}

static inline binary_t& operator<<(binary_t& lhs, uint64 rhs) {
    binary_append(lhs, rhs, hton64);
    return lhs;
}

#if defined __SIZEOF_INT128__
static inline binary_t& operator<<(binary_t& lhs, uint128 rhs) {
    binary_append(lhs, rhs, hton128);
    return lhs;
}
#endif

static inline binary_t& operator<<(binary_t& lhs, char* rhs) {
    if (nullptr != rhs) {
        const size_t len = strlen(rhs);
        if (0 != len) {
            lhs.insert(lhs.end(), rhs, rhs + len);
        }
    }
    return lhs;
}

static inline binary_t& operator<<(binary_t& lhs, const std::string& rhs) {
    if (false == rhs.empty()) {
        lhs.insert(lhs.end(), rhs.begin(), rhs.end());
    }
    return lhs;
}

static inline binary_t& operator<<(binary_t& lhs, const binary_t& rhs) {
    if (false == rhs.empty()) {
        lhs.insert(lhs.end(), rhs.begin(), rhs.end());
    }
    return lhs;
}

/**
 * @brief   util
 */
HOTPLACE_BASE_API std::string to_string(const binary_t& bin);

/**
 * @brief   util
 */
HOTPLACE_BASE_API binary_t to_binary(const std::string& source);

/**
 * @brief   binary to integer
 * @remarks
 *          bin.clear();
 *          binary_append(bin, uint32(1), hton32);
 *          ui32 = t_binary_to_integer<uint32>(bin);
 *          _test_case.assert(1 == ui32, __FUNCTION__, "bin32 to uint32");
 *
 *          bin.clear();
 *          binary_append(bin, uint32(1), hton32);
 *          ui64 = t_binary_to_integer<uint64>(bin);
 *          _test_case.assert(1 == ui64, __FUNCTION__, "bin32 to uint64");
 *
 *          bin.clear();
 *          binary_append(bin, uint8(1));
 *          ui32 = t_binary_to_integer<uint32>(bin);
 *          _test_case.assert(1 == ui32, __FUNCTION__, "bin8 to uint32");
 */
template <typename T>
T t_binary_to_integer(const byte_t* bstr, size_t size, return_t& errorcode) {
    T value = 0;
    __try2 {
        if (nullptr == bstr) {
            errorcode = errorcode_t::invalid_parameter;
            __leave2;
        }

        size_t tsize = sizeof(T);
        if (tsize <= size) {
            memcpy(&value, bstr, tsize);  // value = *reinterpret_cast<const T*>(bstr);
        } else {
            binary_t bin;
            binary_load(bin, tsize, bstr, size);
            memcpy(&value, bin.data(), tsize);  // value = *reinterpret_cast<const T*>(bin.data());
        }

        if (tsize > 1) {
            value = convert_endian(value);  // host endian
        }
    }
    __finally2 {}
    return value;
}

template <typename T>
T t_binary_to_integer(const byte_t* bstr, size_t size) {
    return_t errorcode = errorcode_t::success;
    return t_binary_to_integer<T>(bstr, size, errorcode);
}

template <typename T>
T t_binary_to_integer(const binary_t& bin, return_t& errorcode) {
    return t_binary_to_integer<T>(bin.data(), bin.size(), errorcode);
}

template <typename T>
T t_binary_to_integer(const binary_t& bin) {
    return_t errorcode = errorcode_t::success;
    return t_binary_to_integer<T>(bin, errorcode);
}

}  // namespace hotplace

#endif
