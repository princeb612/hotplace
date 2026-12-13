/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   qpack_static_table.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Immutable RFC 9204 Appendix A static table used by QPACK field indexing.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_QPACK_QPACKSTATICTABLE__
#define __HOTPLACE_SDK_NET_HTTP_QPACK_QPACKSTATICTABLE__

#include <hotplace/sdk/net/http/compression/http_static_table.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Shared QPACK static table.
 * @details Provides the protocol-defined QPACK static entries through a singleton
 *          instance. The table is read-only and shared by QPACK encoders and decoders.
 */
class HOTPLACE_NET_API qpack_static_table : public http_static_table {
   public:
    /** @brief Return the shared QPACK static-table instance. */
    static qpack_static_table* get_instance();

   protected:
    qpack_static_table();
    virtual void load();

   private:
    static qpack_static_table _instance;
};

}  // namespace net
}  // namespace hotplace

#endif
