/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   sslkeylog_exporter.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *          Exports selected TLS session secrets in the NSS SSLKEYLOGFILE line format.
 *          The application supplies a callback that receives each formatted key-log line.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_SSLKEYLOGEXPORTER__
#define __HOTPLACE_SDK_NET_TLS_SSLKEYLOGEXPORTER__

#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/crypto/basic/types.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief   Process-wide exporter for TLS session secrets.
 * @details The exporter does not own a log file. It formats supported secrets with the
 *          session's ClientHello random and forwards each line to the registered callback.
 *          Supported entries are TLS 1.2 CLIENT_RANDOM and the selected TLS 1.3
 *          handshake, application-traffic, and exporter secrets.
 * @sample
 *          auto sslkeylog = sslkeylog_exporter::get_instance();
 *          auto lambda = [&](const char* line) -> void { _logger->writeln(line); };
 *          sslkeylog->set(lambda);
 */
class HOTPLACE_NET_API sslkeylog_exporter {
    friend class tls_protection;

   public:
    /** @return The process-wide exporter instance. */
    static sslkeylog_exporter* get_instance();

    /**
     * @brief Register the callback used for formatted key-log lines.
     * @param[in] func - (std::function<void(const char*)>) Callback receiving one complete, null-terminated line.
     * @return This exporter, allowing call chaining.
     */
    sslkeylog_exporter& set(std::function<void(const char*)> func);
    /**
     * @brief Forward a key-log line to the registered callback.
     * @details Does nothing when the callback or line is null.
     * @see SSL_CTX_set_keylog_callback
     */
    void log(const char* line);

   protected:
    sslkeylog_exporter();

    /**
     * @brief Export one supported secret from a TLS session.
     * @details Internal entry point used by tls_protection when a supported secret
     *          becomes available. The ClientHello random is used as the key-log index.
     */
    return_t log(tls_session* session, tls_secret_t secret);

    static sslkeylog_exporter _instance;
    std::function<void(const char*)> _keylog_hook;
};

}  // namespace net
}  // namespace hotplace

#endif
