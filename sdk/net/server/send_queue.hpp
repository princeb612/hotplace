/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   send_queue.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Typed outbound FIFO container for Network stream stages.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_SERVER_SENDQUEUE__
#define __HOTPLACE_SDK_NET_SERVER_SENDQUEUE__

#include <list>
#include <utility>

namespace hotplace {
namespace net {

/**
 * @brief Typed outbound FIFO container.
 * @details The owning stream serializes access and protects active asynchronous
 *          send leases. This type supplies container operations while each
 *          stream retains its own payload type and transport-specific flushing.
 */
template <typename T>
class send_queue : public std::list<T> {
   public:
    using container_type = std::list<T>;
    using value_type = typename container_type::value_type;
    using size_type = typename container_type::size_type;
    using iterator = typename container_type::iterator;
    using const_iterator = typename container_type::const_iterator;

    using container_type::emplace;
    using container_type::insert;
    using container_type::splice;

    send_queue() = default;
    ~send_queue() = default;

    /*
     * Queue mutation primitives. Synchronization and active-lease protection
     * remain the responsibility of the owning stream.
     */
    void append(const value_type& value) { container_type::push_back(value); }
    void append(value_type&& value) { container_type::push_back(std::move(value)); }

    template <typename... Args>
    iterator emplace(const_iterator position, Args&&... args) {
        return container_type::emplace(position, std::forward<Args>(args)...);
    }

    iterator insert(const_iterator position, const value_type& value) { return container_type::insert(position, value); }
    iterator insert(const_iterator position, value_type&& value) { return container_type::insert(position, std::move(value)); }

    iterator remove(const_iterator position) { return container_type::erase(position); }
    iterator remove(const_iterator first, const_iterator last) { return container_type::erase(first, last); }
    bool remove_front() {
        if (container_type::empty()) {
            return false;
        }
        container_type::pop_front();
        return true;
    }

    void splice(const_iterator position, send_queue& source) { container_type::splice(position, source); }
    void splice(const_iterator position, container_type& source) { container_type::splice(position, source); }
};

}  // namespace net
}  // namespace hotplace

#endif
