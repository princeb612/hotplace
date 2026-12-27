/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http_header_compression_stream.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Stateful convenience wrapper that binds an HPACK or QPACK dynamic table
 *         to the corresponding encoder and accumulates encoded instructions or fields.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_COMPRESSION_HTTPHEADERCOMPRESSIONSTREAM__
#define __HOTPLACE_SDK_NET_HTTP_COMPRESSION_HTTPHEADERCOMPRESSIONSTREAM__

#include <hotplace/sdk/net/http/hpack/hpack_dynamic_table.hpp>
#include <hotplace/sdk/net/http/hpack/hpack_encoder.hpp>
#include <hotplace/sdk/net/http/qpack/qpack_dynamic_table.hpp>
#include <hotplace/sdk/net/http/qpack/qpack_encoder.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   Stateful HPACK/QPACK header compression stream.
 * @details The template pairs a dynamic-table type with its encoder. Keep the dynamic
 *          table alive for the lifetime of the stream and share it with the corresponding
 *          connection-side decoder/encoder state as required by the protocol.
 * @sample
 *          // HPACK encoding
 *          {
 *              hpack_stream hp;
 *              hpack_dynamic_table session_encoder;
 *              hp
 *                  .set_dyntable(&session_encoder)
 *                  .set_encode_flags(hpack_indexing | hpack_huffman)
 *                  .begin()
 *                  .encode_header(name1, value1)
 *                  .encode_header(name2, value2);
 *              _logger->dump(hp.get_binary());
 *          }
 *          // QPACK encoding
 *          {
 *              qpack_stream qp;
 *              qpack_dynamic_table session_encoder;
 *              qp
 *                  .set_dyntable(&session_encoder)
 *                  .set_encode_flags(qpack_indexing | qpack_huffman)
 *                  .begin()
 *                  .encode_header(name1, value1)
 *                  .encode_header(name2, value2);
 *              _logger->dump(qp.get_binary());
 *          }
 *          // HPACK decoding
 *          {
 *              hpack_stream hp;
 *              hpack_dynamic_table session_decoder;
 *              size_t pos = 0;
 *              hp.set_dyntable(&session_decoder);
 *              while (pos < streamsize) {
 *                  hp.decode_header(stream, streamsize, pos, name, value);
 *                  // do something
 *              }
 *              // keep the index until the decoder process is finished
 *              // insert into dynamic table
 *              hp.commit();
 *          }
 *          // QPACK decoding
 *          {
 *              qpack_stream qp;
 *              qpack_dynamic_table session_decoder;
 *              size_t pos = 0;
 *              qp.set_dyntable(&session_decoder);
 *              while (pos < streamsize) {
 *                  qp.decode_header(stream, streamsize, pos, name, value);
 *                  // do something
 *              }
 *              // keep the index until the decoder process is finished
 *              // insert into dynamic table
 *              qp.commit();
 *          }
 */
template <typename DYNAMIC_T, typename ENCODER_T>
class http_header_compression_stream {
   public:
    http_header_compression_stream()
        : _dyntable(nullptr), _flags(hpack_indexing | hpack_huffman), _autocommit(false), _decode_status(errorcode_t::success), _decode_status_valid(false) {}
    ~http_header_compression_stream() {}

    /**
     * @brief   Attach the connection's dynamic table to this compression stream.
     * @param[in] dyntable - (DYNAMIC_T*)
     * @remarks reduce repetition of the following values : dyntable, binary, flags
     */
    http_header_compression_stream<DYNAMIC_T, ENCODER_T>& set_dyntable(DYNAMIC_T* dyntable) {
        _dyntable = dyntable;
        return *this;
    }

    /**
     * @brief   get
     */
    DYNAMIC_T* get_dyntable() { return _dyntable; }

    /**
     * @brief   set flags for encoding
     */
    http_header_compression_stream<DYNAMIC_T, ENCODER_T>& set_encode_flags(uint32 flags) {
        _flags = flags;
        return *this;
    }
    /**
     * @brief   Encode one name/value field using the configured encoder flags.
     * @param[in] name - (const std::string&)
     * @param[in] value - (const std::string&)
     * @param[in] flags - (uint32 optional) if zero, follows set_encode_flags
     * @sample
     *          hpack_stream hp;
     *          hpack_dynamic_table dyntable;
     *          hp
     *              .set_dyntable(&dyntable)
     *              .set_encode_flags(hpack_indexing | hpack_huffman)
     *              .encode_header(name1, value1)
     *              .encode_header(name2, value2);
     *              .encode_header("content-length", "123", hpack_wo_indexing | hpack_huffman);
     */
    http_header_compression_stream<DYNAMIC_T, ENCODER_T>& encode_header(const std::string& name, const std::string& value, uint32 flags = 0) {
        if (_dyntable) {
            ENCODER_T encoder;
            encoder.encode_header(_dyntable, _bin, name, value, flags ? flags : _flags);
        }
        return *this;
    }

    http_header_compression_stream<DYNAMIC_T, ENCODER_T>& set_capacity(uint32 capacity) {
        if (_dyntable) {
            ENCODER_T encoder;
            encoder.set_capacity(_dyntable, _bin, capacity);
        }
        return *this;
    }

    /**
     * @brief   Decode the next name/value field and advance the source cursor.
     * @param[in] source - (const byte_t*)
     * @param[in] size - (size_t)
     * @param[in,out] pos - (size_t&)
     * @param[out] name - (std::string&)
     * @param[out] value - (std::string&)
     * @sample
     *          pos = 0;
     *          hp.set_dyntable(dyntable);
     *          while (pos < bin.size()) {
     *              hp.decode_header(stream, streamsize, pos, name, value);
     *              // do something
     *          }
     *          // keep the index until the decoder process is finished
     *          // insert into dynamic table
     *          hp.commit();
     */
    http_header_compression_stream<DYNAMIC_T, ENCODER_T>& decode_header(const byte_t* source, size_t size, size_t& pos, std::string& name, std::string& value) {
        _decode_status_valid = true;
        if (nullptr == _dyntable) {
            _decode_status = errorcode_t::invalid_parameter;
            name.clear();
            value.clear();
        } else {
            ENCODER_T encoder;
            _decode_status = encoder.decode(_dyntable, source, size, pos, name, value);
            if ((errorcode_t::success == _decode_status) && _autocommit) {
                commit();
            }
        }
        return *this;
    }

    /**
     * @brief   Return the result of the most recent decode_header call.
     * @return  error code (see error.hpp); valid after decode_header().
     */
    return_t get_decode_status() const { return _decode_status; }

    /**
     * @brief   Whether decode_header() has been called on this stream.
     */
    bool has_decode_status() const { return _decode_status_valid; }

    http_header_compression_stream<DYNAMIC_T, ENCODER_T>& autocommit(bool enable = true) {
        _autocommit = enable;
        return *this;
    }

    http_header_compression_stream<DYNAMIC_T, ENCODER_T>& begin() {
        _bin.clear();
        return *this;
    }
    http_header_compression_stream<DYNAMIC_T, ENCODER_T>& commit() {
        if (_dyntable) {
            _dyntable->commit();
        }
        return *this;
    }
    http_header_compression_stream<DYNAMIC_T, ENCODER_T>& clear() {
        _bin.clear();
        return *this;
    }

    http_header_compression_stream<DYNAMIC_T, ENCODER_T>& duplicate(size_t index) {
        if (_dyntable) {
            ENCODER_T encoder;
            encoder.duplicate(_dyntable, _bin, index);
        }
        return *this;
    }
    http_header_compression_stream<DYNAMIC_T, ENCODER_T>& ack(uint32 streamid) {
        if (_dyntable) {
            ENCODER_T encoder;
            encoder.ack(_dyntable, _bin, streamid);
        }
        return *this;
    }
    http_header_compression_stream<DYNAMIC_T, ENCODER_T>& cancel(uint32 streamid) {
        if (_dyntable) {
            ENCODER_T encoder;
            encoder.cancel(_dyntable, _bin, streamid);
        }
        return *this;
    }
    http_header_compression_stream<DYNAMIC_T, ENCODER_T>& increment(size_t inc) {
        if (_dyntable) {
            ENCODER_T encoder;
            encoder.increment(_dyntable, _bin, inc);
        }
        return *this;
    }
    http_header_compression_stream<DYNAMIC_T, ENCODER_T>& pack(uint32 flags = 0) {
        if (_dyntable) {
            ENCODER_T encoder;
            encoder.pack(_dyntable, _bin, flags);
        }
        return *this;
    }

    /**
     * @brief   Return the accumulated encoded bytes or control instructions.
     */
    binary_t& get_binary() { return _bin; }

   private:
    DYNAMIC_T* _dyntable;
    uint32 _flags;
    binary_t _bin;
    bool _autocommit;
    return_t _decode_status;
    bool _decode_status_valid;
};

typedef http_header_compression_stream<hpack_dynamic_table, hpack_encoder> hpack_stream;
typedef http_header_compression_stream<qpack_dynamic_table, qpack_encoder> qpack_stream;

}  // namespace net
}  // namespace hotplace

#endif
