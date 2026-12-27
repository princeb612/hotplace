/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   encoder_stream.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 * 2026-05-21   Soo Han, Kim        prototype (base16, base64)
 * 2026-06-05   Soo Han and Gemini  huffman coding
 *
 */

#include <hotplace/sdk/base/encoding/base16.hpp>
#include <hotplace/sdk/base/encoding/base64.hpp>
#include <hotplace/sdk/base/encoding/encoder_stream.hpp>
#include <hotplace/sdk/base/encoding/http_huffman_coding.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>

namespace hotplace {

encoder_stream::encoder_stream(encoding_t enc, bool use_bigendian) : _encoding(enc), _use_bigendian(use_bigendian), _maxsize(1 << 15), _finalized(false) {}

encoder_stream& encoder_stream::set_maxsize(size_t size) {
    _maxsize = size;
    return *this;
}

size_t encoder_stream::get_maxsize() const { return _maxsize; }

encoding_t encoder_stream::get_encoding() const { return _encoding; }

encoder_stream& encoder_stream::set_endian(bool use_bigendian) {
    _use_bigendian = use_bigendian;
    return *this;
}

bool encoder_stream::is_bigendian() const { return _use_bigendian; }

return_t encoder_stream::write(const byte_t* data, size_t size) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == data) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (_finalized) {
            ret = errorcode_t::premature_state;
            __leave2;
        }

        // Stage the write so an encoding error or output-limit violation cannot
        // leave a partially consumed input chunk in the stream.
        std::string buffer;
        binary_t bin;
        encbuf_t encbuf = _encbuf;
        bitbuf_t bitbuf = _bitbuf;

        auto unitsize = encbuf.unitsize(get_encoding());
        switch (get_encoding()) {
            case encoding_t::encoding_base16: {
                base16_encode(data, size, buffer, encoding_notrunc);
            } break;
            case encoding_t::encoding_base16rfc: {
                std::string input;
                input.assign((char*)data, size);
                buffer += base16_encode_rfc(input);
            } break;
            case encoding_t::encoding_base64:
            case encoding_t::encoding_base64url: {
                size_t pos = 0;
                bool input_consumed = false;
                if (encbuf.len > 0) {
                    auto need = encbuf.free_space(_encoding);
                    if (size >= need) {
                        memcpy(encbuf.buf + encbuf.len, data, need);
                        encbuf.len += need;
                        ret = base64_encode(encbuf.buf, unitsize, buffer, _encoding, encoding_notrunc);
                        if (errorcode_t::success != ret) {
                            __leave2;
                        }
                        encbuf.reset();
                        pos += need;
                    } else {
                        memcpy(encbuf.buf + encbuf.len, data, size);
                        encbuf.len += (uint8)size;
                        input_consumed = true;
                    }
                }
                if (!input_consumed) {
                    size_t remain = size - pos;
                    size_t remainder = remain % unitsize;
                    size_t processlen = remain - remainder;
                    if (processlen > 0) {
                        ret = base64_encode(data + pos, processlen, buffer, _encoding, encoding_notrunc);
                        if (errorcode_t::success != ret) {
                            __leave2;
                        }
                        pos += processlen;
                    }
                    if (remainder > 0) {
                        memcpy(encbuf.buf, data + pos, remainder);
                        encbuf.len = (uint8)remainder;
                    }
                }
            } break;
            case encoding_t::encoding_h2hcodes: {
                auto* huff = http_huffman_coding::get_instance();
                for (size_t i = 0; i < size; ++i) {
                    uint8 sym = data[i];
                    const auto& cache = huff->get_encode_cache(sym);
                    uint32 bits = cache.bit_code;
                    uint8 len = cache.bit_len;
                    for (int8 b = len - 1; b >= 0; --b) {
                        bitbuf.buf <<= 1;
                        if ((bits >> b) & 1) bitbuf.buf |= 1;
                        ++bitbuf.len;
                        if (8 == bitbuf.len) {
                            bin.push_back((char)bitbuf.buf);
                            bitbuf.reset();
                        }
                    }
                }
            } break;
            default: {
                ret = errorcode_t::not_supported;
                __leave2;
            } break;
        }

        // _maxsize is the maximum final encoded output size. Include bytes
        // that would be emitted by finalization, without consuming live state.
        std::string final_buffer = buffer;
        binary_t final_bin = bin;
        encbuf_t final_encbuf = encbuf;
        bitbuf_t final_bitbuf = bitbuf;
        switch (get_encoding()) {
            case encoding_t::encoding_base64:
            case encoding_t::encoding_base64url: {
                if (final_encbuf.len > 0) {
                    ret = base64_encode(final_encbuf.buf, final_encbuf.len, final_buffer, _encoding, encoding_notrunc);
                    if (errorcode_t::success != ret) {
                        __leave2;
                    }
                    final_encbuf.reset();
                }
            } break;
            case encoding_t::encoding_h2hcodes: {
                if (final_bitbuf.len > 0) {
                    uint8 shift = 8 - final_bitbuf.len;
                    final_bitbuf.buf <<= shift;
                    final_bitbuf.buf |= ((1 << shift) - 1);
                    final_bin.push_back((char)final_bitbuf.buf);
                    final_bitbuf.reset();
                }
            } break;
            default:
                break;
        }

        size_t remaining = _maxsize;
        if (_buffer.size() > remaining) {
            ret = errorcode_t::exceed;
            __leave2;
        }
        remaining -= _buffer.size();
        if (final_buffer.size() > remaining) {
            ret = errorcode_t::exceed;
            __leave2;
        }
        remaining -= final_buffer.size();
        if (_bin.size() > remaining) {
            ret = errorcode_t::exceed;
            __leave2;
        }
        remaining -= _bin.size();
        if (final_bin.size() > remaining) {
            ret = errorcode_t::exceed;
            __leave2;
        }

        // Commit only the newly encoded bytes; do not copy the accumulated
        // output buffer on every small streaming write.
        _buffer += buffer;
        _bin.insert(_bin.end(), bin.begin(), bin.end());
        _encbuf = encbuf;
        _bitbuf = bitbuf;
    }
    __finally2 {}
    return ret;
}

return_t encoder_stream::flush() {
    if (_finalized) {
        return errorcode_t::success;
    }

    return_t ret = errorcode_t::success;
    switch (get_encoding()) {
        case encoding_t::encoding_base16: {
            // do nothing
        } break;
        case encoding_t::encoding_base64:
        case encoding_t::encoding_base64url: {
            if (_encbuf.len > 0) {
                ret = base64_encode(_encbuf.buf, _encbuf.len, _buffer, _encoding, encoding_notrunc);
                if (errorcode_t::success == ret) {
                    _encbuf.reset();
                }
            }
        } break;
        case encoding_t::encoding_h2hcodes: {
            if (_bitbuf.len > 0) {
                uint8 shift = 8 - _bitbuf.len;
                uint8 value = _bitbuf.buf << shift;
                value |= ((1 << shift) - 1);
                _bin.push_back((char)value);
                _bitbuf.reset();
            }
        } break;
        default: {
            // do nothing
        } break;
    }
    if (errorcode_t::success == ret) {
        _finalized = true;
    }
    return ret;
}

encoder_stream& encoder_stream::clear() {
    _buffer.clear();
    _bin.clear();
    _encbuf.reset();
    _bitbuf.reset();
    _finalized = false;
    return *this;
}

std::string encoder_stream::str() {
    flush();
    return _buffer;
}

binary_t encoder_stream::bin() {
    flush();
    return _bin;
}

encoder_stream& encoder_stream::operator<<(bool value) {
    uint8 b = value ? 1 : 0;
    return *this << b;  // unit8 is_integral
}

encoder_stream& encoder_stream::operator<<(const char* value) {
    if (value) {
        write((byte_t*)value, strlen(value));
    }
    return *this;
}

encoder_stream& encoder_stream::operator<<(const std::string& value) {
    write((byte_t*)value.c_str(), value.size());
    return *this;
}

encoder_stream& encoder_stream::operator<<(const binary_t& value) {
    write(value.data(), value.size());
    return *this;
}

encoder_stream& encoder_stream::operator<<(const basic_stream& value) {
    write(value.data(), value.size());
    return *this;
}

}  // namespace hotplace
