/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   hpack_static_table.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Immutable RFC 7541 Appendix A static table used by HPACK field indexing.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_HPACK_HPACKSTATICTABLE__
#define __HOTPLACE_SDK_NET_HTTP_HPACK_HPACKSTATICTABLE__

#include <hotplace/sdk/net/http/compression/http_static_table.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Shared HPACK static table.
 * @details Provides the protocol-defined static name/value entries through a singleton
 *          instance. The table is read-only and shared by HPACK encoders and decoders.
 */
class HOTPLACE_NET_API hpack_static_table : public http_static_table {
   public:
    /** @brief Return the shared HPACK static-table instance. */
    static hpack_static_table* get_instance();

   protected:
    hpack_static_table();
    virtual void load();

   private:
    static hpack_static_table _instance;
};

}  // namespace net
}  // namespace hotplace

#endif
