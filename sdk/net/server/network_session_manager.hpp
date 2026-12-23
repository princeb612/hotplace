/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   network_session_manager.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Session lookup, registration, and retirement ownership.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_SERVER_NETWORKSESSIONMANAGER__
#define __HOTPLACE_SDK_NET_SERVER_NETWORKSESSIONMANAGER__

#include <hotplace/sdk/net/server/network_session.hpp>
#include <hotplace/sdk/net/server/types.hpp>
#include <map>
#include <vector>

namespace hotplace {
namespace net {

/**
 * @brief Manager for stream, UDP, DTLS-cookie, and QUIC network sessions.
 * @details Maintains lookup maps for connected sockets and datagram peers. Ownership
 *          depends on the operation: connected() returns the manager-owned pointer while
 *          registered; find() and datagram lookup methods return an additional reference;
 *          ready_to_close() transfers the manager-owned reference to its caller.
 */
class HOTPLACE_NET_API network_session_manager {
   public:
    network_session_manager();
    ~network_session_manager();

    void set_server_conf(server_conf* conf);
    server_conf* get_server_conf();

    /**
     * @brief   [TCP/TLS] new network_session
     * @param[in] event_socket - (handle_t)
     * @param[in] sockaddr - (sockaddr_storage_t*)
     * @param[in] svr_socket - (server_socket*)
     * @param[in] socket_handle - (socket_context_t*)
     * @param[out] ptr_session_object - (network_session**) borrowed; manager owns the initial reference while registered
     * @return  error code (see error.hpp)
     */
    return_t connected(handle_t event_socket, sockaddr_storage_t* sockaddr, server_socket* svr_socket, socket_context_t* socket_handle,
                       network_session** ptr_session_object);
    /**
     * @brief   [TCP/TLS] find a network session
     * @param[in] event_socket - (handle_t)
     * @param[out] ptr_session_object - (network_session**) referenced, call release
     * @return  error code (see error.hpp)
     * @example
     *          network_session* session = session_manager.find (event_socket);
     *          if (nullptr != session)
     *          {
     *              session->release (); // decrease reference counter
     *          }
     */
    return_t find(handle_t event_socket, network_session** ptr_session_object);
    /**
     * @brief   [TCP/TLS] operator[socket]
     * @return  error code (see error.hpp)
     * @remarks
     * @example
     *          network_session* session = session_manager[event_socket];
     *          if (nullptr != session)
     *          {
     *              session->release (); // decrease reference counter
     *          }
     */
    network_session* operator[](handle_t event_socket);
    /**
     * @brief   [TCP/TLS] remove from session list
     * @param[in] event_socket - (handle_t)
     * @param[out] ptr_session_object - (network_session**) receives the manager-owned reference; caller must release once
     * @return  error code (see error.hpp)
     */
    return_t ready_to_close(handle_t event_socket, network_session** ptr_session_object);

    /**
     * @brief   [UDP] handle udp data without cookie secret
     * @remarks Returns a caller-owned reference; release it after use.
     */
    return_t get_dgram_session(network_session** ptr_session_object, handle_t listen_sock, server_socket* svr_socket, socket_context_t* socket_handle);
    /**
     * @brief   [DTLS] handle dtls session
     * @remarks Returns a caller-owned reference; release it after use.
     */
    return_t get_dgram_cookie_session(network_session** ptr_session_object, handle_t listen_sock, const sockaddr_storage_t* sockaddr, server_socket* svr_socket,
                                      socket_context_t* socket_handle);
    /** Remove and retire only the expected DTLS peer Session; a stale caller cannot remove a replacement. */
    return_t ready_to_close_dgram(const sockaddr_storage_t* sockaddr, network_session* expected_session, network_session** ptr_session_object);
    /**
     * @brief   [DTLS] find DTLS session
     * @remarks
     *          network_session* session_object = nullptr;
     *          ret = session_manager.find(&sa, &session_object); // refcount++
     *          if (errorcode_t::success == ret) {
     *              // do something
     *              session_object->release(); // refcount--
     *          } else {
     *              // do something
     *          }
     */
    // return_t dgram_find(const sockaddr_storage_t* sockaddr, network_session** ptr_session_object);

    /** @brief Find or create the QUIC session associated with the listening socket context. */
    return_t get_quic_session(network_session** ptr_session_object, handle_t listen_sock, server_socket* svr_socket, socket_context_t* socket_handle);

    /**
     * @brief Manager-owned references transferred out during server shutdown.
     * @details sessions contains stream Sessions or the shared UDP listener Session;
     *          datagram_sessions contains peer-keyed DTLS Sessions. The caller owns
     *          each transferred reference and must retire its context and release it.
     */
    struct retirement_batch_t {
        std::map<handle_t, network_session*> sessions;
        std::map<binary_t, network_session*> datagram_sessions;
    };

    /** Close manager/Session operation admission without transferring manager ownership. */
    void close_operation_admission();
    /** Snapshot referenced stream Sessions for readiness unbind while manager ownership remains intact; the output vector must be empty. */
    return_t snapshot_stream_sessions(std::vector<network_session*>& sessions);
    /** Transfer manager references once; repeated calls preserve the caller-owned batch across close retries. */
    void take_all_for_retirement(retirement_batch_t& batch);
    /** Begin Session retirement after the Network Server has quiesced listener/accept and Multiplexer admission. */
    void begin_retirement(retirement_batch_t& batch);

   protected:
    void shutdown();

   private:
    typedef std::map<handle_t, network_session*> network_session_map_t;
    typedef std::map<binary_t, network_session*> dgram_session_map_t;
    typedef std::map<binary_t, network_session*> quic_session_map_t;

    critical_section _session_lock;
    network_session_map_t _session_map;
    dgram_session_map_t _dgram_session_map;
    server_conf* _server_conf;
    bool _datagram_retiring_all;
    bool _admission_closed;
};

}  // namespace net
}  // namespace hotplace

#endif
