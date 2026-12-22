/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   network_protocol_group.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Registry of protocol interpreters keyed by stable protocol identifier.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_SERVER_NETWORKPROTOCOLGROUP__
#define __HOTPLACE_SDK_NET_SERVER_NETWORKPROTOCOLGROUP__

#include <hotplace/sdk/net/server/network_protocol.hpp>
#include <map>
#include <string>

namespace hotplace {
namespace net {

class HOTPLACE_NET_API network_protocol_group {
   public:
    network_protocol_group();
    virtual ~network_protocol_group();

    /**
     * @brief   Register a protocol by its stable ID and retain one reference.
     * @details Re-adding the same object is idempotent; a different object with the same ID returns already_exist.
     * @param[in] protocol - (network_protocol*)
     * @return success, already_exist, or invalid_parameter
     */
    virtual return_t add(network_protocol* protocol);
    /**
     * @brief   operator <<
     * @param[in] protocol - (network_protocol*)
     * @remarks
     *          add method replacement wo checking return code
     */
    virtual network_protocol_group& operator<<(network_protocol* protocol);
    /**
     * @brief   find
     * @param[in] protocol_id - (const std::string&)
     * @param[out] ptr_protocol - (network_protocol**) Receives a referenced matching protocol, or null when not found; call release.
     * @return  error code (see error.hpp)
     */
    virtual return_t find(const std::string& protocol_id, network_protocol** ptr_protocol);
    /**
     * @brief   operator[protocol_id]
     * @example
     *          network_protocol* protocol = protocol_group["http"];
     *          if (nullptr != protocol)
     *          {
     *              //...
     *              protocol->release(); // decrease reference counter
     *          }
     */
    virtual network_protocol* operator[](const std::string& protocol_id);
    /**
     * @brief   Unregister the exact registered protocol object and release the registry reference.
     * @details Returns not_found when the object is not the registered instance for its ID.
     * @param[in] protocol - (network_protocol*)
     * @return success, not_found, or invalid_parameter
     */
    virtual return_t remove(network_protocol* protocol);
    /**
     * @brief   remove all protocols
     * @return  error code (see error.hpp)
     */
    virtual return_t clear();
    /**
     * @brief is protocol absent
     */
    virtual bool empty();

    /**
     * @brief   Find the first registered protocol that recognizes the supplied bytes.
     * @param[in] stream - (void*)
     * @param[in] stream_size - (size_t)
     * @param[out] ptr_protocol - (network_protocol**) referenced, use release to free (important)
     * @return  error code (see error.hpp)
     * @remarks
     *          if input stream is too short, return errorcode_t::more_data
     */
    virtual return_t is_kind_of(void* stream, size_t stream_size, network_protocol** ptr_protocol);

    /**
     * @brief   increase reference counter
     */
    int addref();
    /**
     * @brief   decrease reference counter. if reference counter 0, delete object.
     */
    int release();

   protected:
   private:
    t_shared_reference<network_protocol_group> _shared;

    typedef std::map<std::string, network_protocol*> protocol_map_t;

    critical_section _lock;
    protocol_map_t _protocols;
};

}  // namespace net
}  // namespace hotplace
#endif
