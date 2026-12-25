/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   network_protocol_session.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Ownership container for subordinate Network Session data.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_SERVER_NETWORKPROTOCOLSESSION__
#define __HOTPLACE_SDK_NET_SERVER_NETWORKPROTOCOLSESSION__

#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/net/server/types.hpp>
#include <vector>

namespace hotplace {
namespace net {

/**
 * @brief Standalone collection for subordinate Network Session data.
 * @details Child-data ownership and lifetime are independent of the shared Protocol
 *          definition and its stateless parser interface.
 */
class HOTPLACE_NET_API network_protocol_session {
   public:
    network_protocol_session();
    virtual ~network_protocol_session();

    /** Transfer ownership of data on success. */
    virtual return_t add_session_data(network_session_data* data);
    /** Detach and destroy the exact data object after releasing the collection lock. */
    virtual return_t remove_session_data(network_session_data* data);
    /** Destroy all child data objects. */
    virtual return_t clear_session_data();

   protected:
   private:
    typedef std::vector<network_session_data*> session_data_list_t;
    critical_section _lock;
    session_data_list_t* _session_data;
};

}  // namespace net
}  // namespace hotplace

#endif
