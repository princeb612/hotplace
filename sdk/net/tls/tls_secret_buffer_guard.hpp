/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_secret_buffer_guard.hpp
 * @brief  Lightweight-session cleanup for temporary TLS secret buffers.
 * @details When enabled, the guard securely erases each watched buffer at scope exit.
 *          watch_range() registers a selector for every element in a container, allowing
 *          temporary secret fields to be wiped before their owning storage is released.
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLSSECRETBUFFERGUARD__
#define __HOTPLACE_SDK_NET_TLS_TLSSECRETBUFFERGUARD__

#include <functional>
#include <hotplace/sdk/base/nostd/binary.hpp>
#include <vector>

namespace hotplace {
namespace detail {

inline void secure_clear_tls_buffer(binary_t& buffer) noexcept { erase_secure(buffer); }

/**
 * @brief Scope guard for temporary TLS secret buffers.
 * @details Pass the lightweight-session setting to the constructor, then register each
 *          temporary buffer with watch() or a range with watch_range(). Copying is disabled
 *          so one guard owns one cleanup registration set.
 * @example
 *          detail::tls_secret_buffer_guard guard(lightweight_session);
 *          guard.watch(temporary_secret);
 */
class tls_secret_buffer_guard {
   public:
    /** Enable cleanup when the owning session is configured for lightweight retention. */
    explicit tls_secret_buffer_guard(bool enabled) : _enabled(enabled) {}
    tls_secret_buffer_guard(const tls_secret_buffer_guard&) = delete;
    tls_secret_buffer_guard& operator=(const tls_secret_buffer_guard&) = delete;

    /** Register one binary buffer for secure erasure when the guard is destroyed. */
    void watch(binary_t& buffer) {
        if (_enabled) {
            _buffers.push_back(&buffer);
        }
    }

    template <typename Container, typename Selector>
    /** Register a container and selector that identifies each binary secret to erase. */
    void watch_range(Container& values, Selector selector) {
        if (_enabled) {
            _range_wipers.emplace_back([&values, selector]() {
                for (auto& value : values) {
                    secure_clear_tls_buffer(selector(value));
                }
            });
        }
    }

    ~tls_secret_buffer_guard() noexcept {
        if (_enabled) {
            for (auto* buffer : _buffers) {
                if (nullptr != buffer) {
                    secure_clear_tls_buffer(*buffer);
                }
            }
            for (auto& wipe_range : _range_wipers) {
                wipe_range();
            }
        }
    }

   private:
    bool _enabled;
    std::vector<binary_t*> _buffers;
    std::vector<std::function<void()>> _range_wipers;
};

}  // namespace detail
}  // namespace hotplace

#endif
