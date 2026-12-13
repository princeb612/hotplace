/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_frame_builder.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Factory for constructing the concrete HTTP/2 frame class selected by
 *         a frame type and optionally associating its connection HPACK table.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2FRAMEBUILDER__
#define __HOTPLACE_SDK_NET_HTTP_HTTP2_HTTP2FRAMEBUILDER__

#include <hotplace/sdk/net/http/http2/http2_frame.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Builder for concrete HTTP/2 frame objects.
 * @details Select the frame type and optional HPACK dynamic table, then call build()
 *          to create the matching derived frame object.
 * @example
 *          http2_frame_builder builder;
 *          http2_frame* frame = builder.set(h2_frame_t::settings).build();
 *          if (nullptr != frame) {
 *              binary_t wire;
 *              frame->write(wire);
 *              frame->release();
 *          }
 */
class HOTPLACE_NET_API http2_frame_builder {
   public:
    http2_frame_builder();

    /** @brief Select the protocol-defined HTTP/2 frame type. */
    http2_frame_builder& set(h2_frame_t type);
    /** @brief Select a frame type from its wire value. */
    http2_frame_builder& set(uint8 type);
    /** @brief Associate the HPACK dynamic table for header-bearing frames. */
    http2_frame_builder& set(hpack_dynamic_table* table);
    /** @brief Construct and return the selected reference-counted frame object. */
    http2_frame* build();

   protected:
    uint8 get_type();
    hpack_dynamic_table* get_hpack_dynamic_table();

   private:
    uint8 _type;
    hpack_dynamic_table* _table;
};

}  // namespace net
}  // namespace hotplace

#endif
