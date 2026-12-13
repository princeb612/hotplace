/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   sslkeylog_importer.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *          Imports NSS SSLKEYLOGFILE entries and supplies matching secrets to TLS sessions.
 *          Entries are indexed by the ClientHello random and applied through a session hook.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_SSLKEYLOGIMPORTER__
#define __HOTPLACE_SDK_NET_TLS_SSLKEYLOGIMPORTER__

#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/crypto/basic/types.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   Process-wide importer for NSS SSLKEYLOGFILE entries.
 * @details Supports TLS 1.2 CLIENT_RANDOM and the TLS 1.3 handshake-traffic,
 *          application-traffic, and exporter secret labels shown in the example below.
 *          Imported values are associated with a connection by its ClientHello random.
 */
class HOTPLACE_NET_API sslkeylog_importer {
   public:
    /** @return The process-wide importer instance, after initializing its label table. */
    static sslkeylog_importer* get_instance();

    /**
     * @brief Import one line in the NSS key-log text format.
     * @details The line consists of a supported label, a ClientHello random in hex,
     *          and the corresponding secret in hex, separated by spaces.
     * @example
     *          auto sslkeylog = sslkeylog_importer::get_instance();
     *          sslkeylog->attach(&session);
     *          // TLS 1.3
     *          keylog << "SERVER_HANDSHAKE_TRAFFIC_SECRET RANDOM(64-letter) value";
     *          keylog << "CLIENT_HANDSHAKE_TRAFFIC_SECRET RANDOM(64-letter) value";
     *          keylog << "EXPORTER_SECRET RANDOM(64-letter) value";
     *          keylog << "SERVER_TRAFFIC_SECRET_0 RANDOM(64-letter) value";
     *          keylog << "CLIENT_TRAFFIC_SECRET_0 RANDOM(64-letter) value";
     *          // TLS 1.2
     *          keylog << "CLIENT_RANDOM RANDOM(64-letter) value";
     */
    sslkeylog_importer& operator<<(const std::string& secret);

    /**
     * @brief Attach the importer to a TLS session.
     * @details Enables use of the imported pre-master/master or traffic secrets and
     *          installs a session-status hook that loads entries matching ClientHello random.
     * @param[in] session - (tls_session*) Session to receive imported secrets; must not be null.
     */
    return_t attach(tls_session* session);

    /** Remove all currently imported key-log entries. */
    void clear();

   protected:
    sslkeylog_importer();
    void load();

    return_t add(const std::string& secret);
    static return_t session_status_changed(tls_session* session, uint32 status);

    typedef std::map<tls_secret_t, binary_t> secret_map_t;
    typedef std::map<binary_t, secret_map_t> keylogs_t;
    keylogs_t _keylogs;

    critical_section _lock;
    static sslkeylog_importer _instance;
    std::map<std::string, tls_secret_t> _table;
    std::map<tls_secret_t, std::string> _rtable;
};

}  // namespace net
}  // namespace hotplace

#endif
