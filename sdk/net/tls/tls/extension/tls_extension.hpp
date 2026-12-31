/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Base class for TLS handshake extensions, including the common wire header,
 *         body boundaries, parent-handshake association, and reference-counted lifetime.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSION__
#define __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSION__

#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/base/system/types.hpp>
#include <hotplace/sdk/crypto/basic/crypto_key.hpp>
#include <hotplace/sdk/crypto/basic/types.hpp>
#include <hotplace/sdk/net/tls/tls/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Common wire codec and lifecycle for one TLS handshake extension.
 *
 * Associates the extension with its parent handshake and tracks the four-byte
 * type/length header, body size, and stream offsets. read() and write() run
 * the extension hooks around the header/body codec; concrete extensions
 * supply their own body parser and serializer. Instances use explicit
 * addref()/release() ownership.
 */
class HOTPLACE_NET_API tls_extension {
   public:
    tls_extension(tls_handshake* hs);
    tls_extension(tls_extension_type_t type, tls_handshake* hs);
    virtual ~tls_extension();

    static tls_extension* read(tls_handshake* handshake, tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);

    virtual return_t read(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t write(tls_direction_t dir, binary_t& bin);

    tls_handshake* get_handshake();
    /** Rebind a queued extension to the handshake that will serialize it. */
    void set_handshake(tls_handshake* handshake);
    void set_type(tls_extension_type_t type);
    tls_extension_type_t get_type() const;
    const range_t& get_header_range() const;
    size_t offsetof_header() const;
    size_t offsetof_body() const;
    uint16 get_body_size() const;
    size_t get_extsize() const;
    size_t endpos_extension() const;

    void addref();
    void release();

   protected:
    virtual return_t do_preprocess(tls_direction_t dir);
    virtual return_t do_postprocess(tls_direction_t dir);
    virtual return_t do_read_header(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_header(tls_direction_t dir, binary_t& bin, const binary_t& body);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    t_shared_reference<tls_extension> _shared;

    tls_handshake* _hs;
    tls_extension_type_t _type;
    range_t _header_range;  // range(header)
    uint16 _bodysize;       // size(payload)
    size_t _size;           // size(header) + size(payload)
};

}  // namespace net
}  // namespace hotplace

#endif
