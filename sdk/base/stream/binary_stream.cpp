/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   binary_stream.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 *
 */

#include <ctype.h>
#include <string.h>

#include <hotplace/sdk/base/stream/binary_stream.hpp>

namespace hotplace {

binary_stream::binary_stream() : _bigendian(true) {}

binary_stream::binary_stream(const binary_t& other) : _bigendian(true) { _bin = other; }

binary_stream::binary_stream(binary_t&& other) : _bigendian(true) { _bin = std::move(other); }

binary_stream& binary_stream::operator=(const binary_t& other) {
    _bin = other;
    return *this;
}

binary_stream& binary_stream::operator=(binary_t&& other) {
    _bin = std::move(other);
    return *this;
}

binary_stream& binary_stream::set_endian(bool bigendian) {
    _bigendian = bigendian;
    return *this;
}

const bool binary_stream::is_bigendian() const { return _bigendian; }

bool binary_stream::reserve(size_t boundary) {
    bool ret = false;
    if (_bin.size() < boundary) {
        _bin.reserve(boundary);
        ret = true;
    }
    return ret;
}

return_t binary_stream::read24(size_t& pos, uint32& value) const {
    if (pos > _bin.size() || 3 > (_bin.size() - pos)) {
        return errorcode_t::out_of_range;
    }

    uint24_t raw;
    memcpy(raw.data, _bin.data() + pos, sizeof(raw.data));
    if (!_bigendian) {
        byte_t first = raw.data[0];
        raw.data[0] = raw.data[2];
        raw.data[2] = first;
    }

    value = static_cast<uint32>(raw);
    pos += 3;
    return errorcode_t::success;
}

return_t binary_stream::read48(size_t& pos, uint64& value) const {
    if (pos > _bin.size() || 6 > (_bin.size() - pos)) {
        return errorcode_t::out_of_range;
    }

    uint48_t raw;
    memcpy(raw.data, _bin.data() + pos, sizeof(raw.data));
    if (!_bigendian) {
        for (size_t i = 0; i < 3; ++i) {
            byte_t byte = raw.data[i];
            raw.data[i] = raw.data[5 - i];
            raw.data[5 - i] = byte;
        }
    }

    value = static_cast<uint64>(raw);
    pos += 6;
    return errorcode_t::success;
}

return_t binary_stream::read(size_t& pos, size_t n, binary_t& value) const {
    if (pos > _bin.size() || n > (_bin.size() - pos)) {
        return errorcode_t::out_of_range;
    }
    if (&value == &_bin) {
        return errorcode_t::invalid_parameter;
    }

    binary_t result;
    if (0 != n) {
        result.assign(_bin.begin() + pos, _bin.begin() + pos + n);
    }
    value.swap(result);
    pos += n;
    return errorcode_t::success;
}

return_t binary_stream::read(size_t& pos, size_t n, byte_t* value, size_t size) const {
    if (n > size) {
        return errorcode_t::insufficient_buffer;
    }
    if (0 != n && nullptr == value) {
        return errorcode_t::invalid_pointer;
    }
    if (pos > _bin.size() || n > (_bin.size() - pos)) {
        return errorcode_t::out_of_range;
    }

    if (0 != n) {
        memmove(value, _bin.data() + pos, n);
    }
    pos += n;
    return errorcode_t::success;
}

binary_stream& binary_stream::insert24(size_t pos, uint32 value) {
    if (pos <= _bin.size()) {
        reserve(pos + 3);
        binary_t temp;
        binary_append24(temp, value, _bigendian ? convert_endian<uint32> : nullptr);
        _bin.insert(_bin.begin() + pos, temp.begin(), temp.end());
    }
    return *this;
}

binary_stream& binary_stream::insert48(size_t pos, uint64 value) {
    if (pos <= _bin.size()) {
        reserve(pos + 6);
        binary_t temp;
        binary_append48(temp, value, _bigendian ? convert_endian<uint64> : nullptr);
        _bin.insert(_bin.begin() + pos, temp.begin(), temp.end());
    }
    return *this;
}

binary_stream& binary_stream::insert(size_t pos, const binary_t& value) {
    if (pos <= _bin.size()) {
        reserve(pos + value.size());
        if (&value == &_bin) {
            binary_t temp(value);
            _bin.insert(_bin.begin() + pos, temp.begin(), temp.end());
        } else {
            _bin.insert(_bin.begin() + pos, value.begin(), value.end());
        }
    }
    return *this;
}

binary_stream& binary_stream::append24(uint32 value) {
    binary_append24(_bin, value, _bigendian ? convert_endian<uint32> : nullptr);
    return *this;
}

binary_stream& binary_stream::append48(uint64 value) {
    binary_append48(_bin, value, _bigendian ? convert_endian<uint64> : nullptr);
    return *this;
}

binary_stream& binary_stream::append(const byte_t* p, size_t len) {
    binary_append(_bin, p, len);
    return *this;
}

binary_stream& binary_stream::append(const std::string& value) {
    binary_append(_bin, value);
    return *this;
}

binary_stream& binary_stream::append(const binary_t& value) {
    binary_append(_bin, value);
    return *this;
}

binary_stream& binary_stream::insert_n(size_t pos, size_t n, byte_t val) {
    if (pos <= _bin.size()) {
        reserve(pos + n);
        _bin.insert(_bin.begin() + pos, n, val);
    }
    return *this;
}

binary_stream& binary_stream::append_n(size_t n, byte_t val) {
    _bin.insert(_bin.end(), n, val);
    return *this;
}

binary_stream& binary_stream::erase(size_t pos, size_t len) {
    if ((pos <= _bin.size()) && (len <= (_bin.size() - pos))) {
        _bin.erase(_bin.begin() + pos, _bin.begin() + pos + len);
    }
    return *this;
}

void binary_stream::clear() { _bin.clear(); }

binary_t& binary_stream::get() { return _bin; }

const binary_t& binary_stream::get() const { return _bin; }

const size_t binary_stream::size() const { return _bin.size(); }

const bool binary_stream::empty() const { return _bin.empty(); }

}  // namespace hotplace
