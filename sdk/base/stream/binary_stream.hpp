/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   binary_stream.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_BASE_STREAM_BINARYSTREAM__
#define __HOTPLACE_SDK_BASE_STREAM_BINARYSTREAM__

#include <stdarg.h>
#include <string.h>

#include <hotplace/sdk/base/nostd/binary.hpp>
#include <hotplace/sdk/base/system/uint.hpp>
#include <type_traits>

namespace hotplace {

class HOTPLACE_BASE_API binary_stream {
   public:
    binary_stream();
    binary_stream(const binary_t& other);
    binary_stream(binary_t&& other);
    virtual ~binary_stream() = default;

    binary_stream& operator=(const binary_t& other);
    binary_stream& operator=(binary_t&& other);

    binary_stream& set_endian(bool bigendian);
    const bool is_bigendian() const;

    template <typename T, typename std::enable_if<custom::is_integral<T>::value && false == std::is_enum<T>::value && false == std::is_same<T, bool>::value &&
                                                      (sizeof(T) <= sizeof(uint64)),
                                                  int>::type = 0>
    binary_stream& insert(size_t pos, T value) {
        if (pos <= _bin.size()) {
            reserve(pos + sizeof(value));
            binary_t temp;
            using unsigned_type = typename custom::make_unsigned<T>::type;
            binary_append(temp, value, _bigendian ? convert_endian<unsigned_type> : nullptr);
            _bin.insert(_bin.begin() + pos, temp.begin(), temp.end());
        }
        return *this;
    }

    template <typename T, typename std::enable_if<custom::is_integral<T>::value && false == std::is_enum<T>::value && false == std::is_same<T, bool>::value &&
                                                      (sizeof(T) <= sizeof(uint64)),
                                                  int>::type = 0>
    return_t read(size_t& pos, T& value) const {
        if (pos > _bin.size() || sizeof(T) > (_bin.size() - pos)) {
            return errorcode_t::out_of_range;
        }

        using unsigned_type = typename custom::make_unsigned<T>::type;
        unsigned_type raw = 0;
        memcpy(&raw, _bin.data() + pos, sizeof(T));
        if (_bigendian) {
            raw = convert_endian<unsigned_type>(raw);
        }
        memcpy(&value, &raw, sizeof(T));
        pos += sizeof(T);
        return errorcode_t::success;
    }

    return_t read24(size_t& pos, uint32& value) const;
    return_t read48(size_t& pos, uint64& value) const;
    return_t read(size_t& pos, size_t n, binary_t& value) const;
    return_t read(size_t& pos, size_t n, byte_t* value, size_t size) const;

    binary_stream& insert24(size_t pos, uint32 value);
    binary_stream& insert48(size_t pos, uint64 value);
    binary_stream& insert(size_t pos, const binary_t& value);

    template <typename T, typename std::enable_if<custom::is_integral<T>::value && false == std::is_enum<T>::value && false == std::is_same<T, bool>::value &&
                                                      (sizeof(T) <= sizeof(uint64)),
                                                  int>::type = 0>
    binary_stream& append(T value) {
        using unsigned_type = typename custom::make_unsigned<T>::type;
        binary_append(_bin, value, _bigendian ? convert_endian<unsigned_type> : nullptr);
        return *this;
    }

    binary_stream& append24(uint32 value);
    binary_stream& append48(uint64 value);
    binary_stream& append(const byte_t* p, size_t len);
    binary_stream& append(const std::string& value);
    binary_stream& append(const binary_t& value);

    binary_stream& insert_n(size_t pos, size_t n, byte_t val);
    binary_stream& append_n(size_t n, byte_t val);
    binary_stream& erase(size_t pos, size_t len);

    void clear();
    binary_t& get();
    const binary_t& get() const;
    const size_t size() const;
    const bool empty() const;

   protected:
    bool reserve(size_t boundary);

   private:
    binary_t _bin;
    bool _bigendian;
};

}  // namespace hotplace

#endif
