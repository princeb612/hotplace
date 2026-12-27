/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_frame.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Base HTTP/2 frame representation with common frame-header serialization,
 *         stream metadata, and HPACK header-block helpers.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2FRAME__
#define __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2FRAME__

#include <hotplace/sdk/base/system/shared_instance.hpp>
#include <hotplace/sdk/net/http/compression/http_header_compression_stream.hpp>
#include <hotplace/sdk/net/http/http2/types.hpp>
#include <hotplace/sdk/net/http/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Base representation of an HTTP/2 frame.
 * @details Derived frame classes implement frame-specific payload parsing and writing.
 *          The base class handles the 9-byte frame header, stream identifier, payload
 *          length, and shared HPACK header-block operations.
 * @example
 *          http2_frame frame(h2_frame_t::settings);
 *          frame.set_stream_id(0);
 *          binary_t wire;
 *          frame.write(wire);
 */
class HOTPLACE_NET_API http2_frame {
   public:
    http2_frame();
    http2_frame(h2_frame_t type);
    http2_frame(const http2_frame& other);
    virtual ~http2_frame();

    /** @brief Return the complete serialized frame size, including its frame header. */
    uint32 get_frame_size() const;
    /** @brief Return the frame payload size in bytes. */
    size_t get_payload_size() const;
    uint8 get_type() const;
    uint8 get_flags() const;
    uint32 get_stream_id() const;

    http2_frame& set_type(h2_frame_t type);
    http2_frame& set_flags(uint8 flags);
    http2_frame& set_stream_id(uint32 id);

    http2_frame& load_hpack(hpack_stream& hp);
    http2_frame& set_hpack_dyntable(hpack_dynamic_table* session);
    hpack_dynamic_table* get_hpack_dyntable();

    /** @brief Parse one frame from the input buffer and advance pos. */
    virtual return_t read(const byte_t* stream, size_t size, size_t& pos);
    /** @brief Serialize this frame, including its common header, into frame. */
    virtual return_t write(binary_t& frame);
    virtual void dump(stream_t* s);
    /**
     * @brief   read header
     * @param[in] buf - (const byte_t*) binary stream
     * @param[in] size - (size_t) size of binary stream
     * @param[in] v - (std::function<void(const std::string&, const std::string&)>)
     * @param[in,out] header_field_seen - (bool* optional) preserve field state across header-block fragments
     */
    virtual return_t read_compressed_header(const byte_t* buf, size_t size, std::function<void(const std::string&, const std::string&)> v,
                                            bool* header_field_seen = nullptr);
    virtual return_t read_compressed_header(const binary_t& b, std::function<void(const std::string&, const std::string&)> v, bool* header_field_seen = nullptr);
    /**
     * @brief   write header
     * @param[out] frag - (binary_t&)
     * @param[in] name - (const std::string&)
     * @param[in] value - (const std::string&)
     * @param[in] flags - (uint32 optional) hpack_indexing | hpack_huffman
     * @return  error code (see error.hpp)
     * @remarks HEADERS, CONTINUATION, PUSH_PROMISE fragment
     */
    virtual return_t write_compressed_header(binary_t& frag, const std::string& name, const std::string& value, uint32 flags = hpack_indexing | hpack_huffman);
    virtual return_t write_compressed_header(http_header* header, binary_t& frag, uint32 flags = hpack_indexing | hpack_huffman);

    http2_frame& operator=(const http2_frame& other);

    void addref();
    void release();

   protected:
    virtual return_t do_read_header(const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_read_body(const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_header(binary_t& frame, const binary_t& body);
    virtual return_t do_write_body(binary_t& frame);
    return_t set_payload_size(size_t size);

   private:
    size_t _payload_size;
    uint8 _type;
    uint8 _flags;
    uint32 _stream_id;

    hpack_dynamic_table* _hpack_dyntable;
    t_shared_reference<http2_frame> _shared;
};

extern const char constexpr_frame_length[];
extern const char constexpr_frame_type[];
extern const char constexpr_frame_flags[];
extern const char constexpr_frame_stream_identifier[];
extern const char constexpr_frame_pad_length[];
extern const char constexpr_frame_data[];
extern const char constexpr_frame_padding[];
extern const char constexpr_frame_stream_dependency[];
extern const char constexpr_frame_weight[];
extern const char constexpr_frame_fragment[];
extern const char constexpr_frame_priority[];
extern const char constexpr_frame_error_code[];
extern const char constexpr_frame_promised_stream_id[];
extern const char constexpr_frame_opaque[];
extern const char constexpr_frame_last_stream_id[];
extern const char constexpr_frame_debug_data[];
extern const char constexpr_frame_window_size_increment[];
extern const char constexpr_frame_exclusive[];
extern const char constexpr_frame_identifier[];
extern const char constexpr_frame_value[];
extern const char constexpr_frame_origin_len[];
extern const char constexpr_frame_origin[];
extern const char constexpr_frame_alt_svc_field_value[];

}  // namespace net
}  // namespace hotplace

#endif
