/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_container.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *          Ordered, reference-counted containers for TLS records, handshakes, extensions,
 *          and QUIC packets or frames. A flag optionally enforces one item per entity type;
 *          TLS collections may also retain the first insertion or builder failure.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLSCONTAINER__
#define __HOTPLACE_SDK_NET_TLS_TLSCONTAINER__

#include <hotplace/sdk/base/error.hpp>
#include <hotplace/sdk/base/nostd/exception.hpp>
#include <hotplace/sdk/base/syntax.hpp>
#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/base/system/error.hpp>
#include <hotplace/sdk/base/types.hpp>
#include <hotplace/sdk/net/tls/types.hpp>

namespace hotplace {
namespace net {
/** Flags controlling the uniqueness policy of a TLS entity container. */
enum tls_container_flag_t {
    distinct_type_in_container = (1 << 0),
};

/**
 * @brief Generic ordered container for reference-counted TLS/QUIC entities.
 * @details Items are stored in insertion order. When `distinct_type_in_container` is
 *          enabled, a type-indexed dictionary supports lookup by entity type and rejects
 *          a second item of an existing type. `upref` controls whether `add()` acquires
 *          an additional reference before the entity is stored. With sticky errors enabled,
 *          the first insertion/builder failure blocks later additions until `clear()`.
 * @remarks The standard TLS/QUIC record and packet collections permit repeated types;
 *          handshake, extension, and frame collections commonly enable distinct types.
 */
template <typename TYPE_PTR, typename ENTITY_TYPE>
class t_tls_container {
   public:
    /** Construct a container with optional type uniqueness and sticky failure tracking. */
    t_tls_container(uint32 flags = 0, bool sticky_error = false) : _flags(flags), _sticky_error(sticky_error), _returncode(errorcode_t::success) {}
    t_tls_container(const t_tls_container& other) : _flags(0), _sticky_error(false), _returncode(errorcode_t::success) { *this = other; }
    t_tls_container(t_tls_container&& other) : _flags(0), _sticky_error(false), _returncode(errorcode_t::success) { *this = std::move(other); }
    virtual ~t_tls_container() { clear(); }

    /**
     * @brief Append an entity to the container.
     * @param[in] item - (TYPE_PTR) Entity to store; null pointers are ignored.
     * @param[in] upref - (bool) If true, increment the entity reference count before storing it.
     * @remarks With `upref=false`, the passed reference is transferred to the container
     *          and is released even when insertion is rejected. With `upref=true`, the
     *          acquired reference is undone on rejection and the caller retains its reference.
     * @return error code (see error.hpp); `success` when accepted, or `not_available` when its type is already
     *         present in a distinct-type container.
     */
    return_t add(TYPE_PTR item, bool upref = false) {
        return_t ret = errorcode_t::success;
        if (item) {
            if (upref) {
                item->addref();
            }

            critical_section_guard guard(_lock);
            if (_sticky_error && (errorcode_t::success != _returncode)) {
                item->release();
                return _returncode;
            }

            if (distinct_type_in_container & get_flags()) {
                // tls_handshake, tls_extension
                auto type = item->get_type();
                auto iter = _dictionary.find(type);
                if (_dictionary.end() != iter) {
                    // keep the older
                    item->release();
                    ret = errorcode_t::not_available;
                } else {
                    _dictionary.insert({type, item});
                    _members.push_back(item);
                }
            } else {
                // tls_record
                // auto type = item->get_type();
                _members.push_back(item);
            }
            if (_sticky_error && (errorcode_t::success != ret)) {
                _returncode = ret;
            }
        }
        return ret;
    }
    return_t operator<<(TYPE_PTR item) { return add(item); }
    /**
     * @brief Visit stored entities in insertion order.
     * @param[in] func - (std::function<return_t(TYPE_PTR)>) Callback invoked for each stored entity.
     * @details Iteration stops when the callback returns a value other than `success`;
     *          that callback result is returned to the caller. A sticky collection error
     *          is returned before invoking the callback.
     * @example
     *          container.for_each([](auto item) -> return_t {
     *              return process(item);
     *          });
     */
    return_t for_each(std::function<return_t(TYPE_PTR)> func) {
        return_t ret = errorcode_t::success;
        critical_section_guard guard(_lock);
        if (_sticky_error && (errorcode_t::success != _returncode)) {
            return _returncode;
        }
        if (func) {
            for (const auto& item : _members) {
                ret = func(item);
                if (errorcode_t::success != ret) {
                    break;
                }
            }
        }
        return ret;
    }
    /**
     * @brief Find an entity by type in a distinct-type container.
     * @param[in] type - (ENTITY_TYPE) Entity type used as the dictionary key.
     * @param[in] upref - (bool) If true, increment the returned entity's reference count.
     * @return The matching entity, or null when no matching type is present.
     */
    TYPE_PTR get(ENTITY_TYPE type, bool upref) {
        critical_section_guard guard(_lock);
        TYPE_PTR obj = nullptr;
        auto iter = _dictionary.find(type);
        if (_dictionary.end() != iter) {
            obj = iter->second;
            if (upref) {
                obj->addref();
            }
        }
        return obj;
    }
    /**
     * @brief Return the entity at an insertion-order index.
     * @param[in] index - (size_t) Zero-based position in the container.
     * @param[in] upref - (bool) If true, increment the returned entity's reference count.
     * @throws exception with `out_of_range` when index is outside the container.
     */
    TYPE_PTR getat(size_t index, bool upref = false) {
        critical_section_guard guard(_lock);
        TYPE_PTR obj = nullptr;
        if (index < _members.size()) {
            obj = _members[index];
            if (upref) {
                obj->addref();
            }
        } else {
            throw exception(errorcode_t::out_of_range);
        }
        return obj;
    }
    TYPE_PTR operator[](size_t index) { return getat(index); }
    bool empty() const { return _members.empty(); }
    size_t size() const { return _members.size(); }
    /** Release all stored entities and clear both the ordered list and type index. */
    void clear() {
        critical_section_guard guard(_lock);
        for (auto& item : _members) {
            item->release();
        }
        _members.clear();
        _dictionary.clear();
        _returncode = errorcode_t::success;
    }
    /**
     * @brief Find every insertion-order index whose entity has the requested type.
     * @param[in] type - (ENTITY_TYPE) Entity type to match.
     * @param[out] indexes - (std::vector<size_t>&) Receives the matching zero-based indexes; cleared before searching.
     * @param[out] size - (size_t&) Receives the current number of stored entities.
     * @return True when at least one match exists.
     */
    bool find(ENTITY_TYPE type, std::vector<size_t>& indexes, size_t& size) {
        indexes.clear();
        critical_section_guard guard(_lock);
        size_t i = 0;
        for (auto& item : _members) {
            if (type == item->get_type()) indexes.push_back(i);
            ++i;
        }
        size = _members.size();
        return false == indexes.empty();
    }
    /**
     * @brief Move the first entity matching a caller-defined type projection to the end.
     * @param[in] type - (ENTITY_TYPE) Type value to match against the projection.
     * @param[in] func - (F&&) Projection that returns an entity's type.
     * @details The projection is evaluated for each entity; the container's relative
     *          order is preserved by rotation. Returns true only when an item moved.
     */
    template <typename F>
    bool move_to_back(ENTITY_TYPE type, F&& func) {
        bool ret = false;
        critical_section_guard guard(_lock);
        auto it = std::find_if(_members.begin(), _members.end(), [&type, &func](const TYPE_PTR item) -> bool { return type == std::forward<F>(func)(item); });
        if (_members.end() != it) {
            if (_members.end() - 1 != it) {
                std::rotate(it, it + 1, _members.end());
                ret = true;
            }
        }
        return ret;
    }

    /** Return the first stored insertion/builder failure, or success. */
    return_t get_returncode() const {
        critical_section_guard guard(_lock);
        return _returncode;
    }
    /** Store the first failure when sticky-error behavior is enabled; success does not clear it. */
    return_t set_returncode(return_t ret) {
        critical_section_guard guard(_lock);
        if (_sticky_error && (errorcode_t::success == _returncode) && (errorcode_t::success != ret)) {
            _returncode = ret;
        }
        return _returncode;
    }

    /** Return the current container uniqueness flags. */
    uint32 get_flags() const { return _flags; }

    /**
     * @brief Replace the container's uniqueness flags.
     * @details Clearing `distinct_type_in_container` allows multiple entities of the
     *          same type, which is useful for wire sequences that permit repetitions.
     *
     * sketch
     *
     *  // special case - 2 NST in 1 CRYPTO FRAME
     *  // see quic_packet_publisher
     *  quic_packet_publisher publisher;
     *  publisher.get_handshakes().get_container().set_flags(0);  // turn off distinct_type_in_container
     *  publisher.get_handshakes().add(new tls_handshake_new_session_ticket(session));
     *  publisher.get_handshakes().add(new tls_handshake_new_session_ticket(session));
     *  publisher.publish(...);
     *  // published binary layout
     *  //   1-RTT
     *  //     CRYPTO
     *  //       New Session Ticket
     *  //       New Session Ticket
     */
    void set_flags(uint32 flags) { _flags = flags; }

    /** Copy entities and acquire one reference for each copied member. */
    t_tls_container& operator=(const t_tls_container& other) {
        if (this != &other) {
            uint32 flags = 0;
            bool sticky_error = false;
            return_t returncode = errorcode_t::success;
            std::map<ENTITY_TYPE, TYPE_PTR> dictionary;
            std::vector<TYPE_PTR> members;
            {
                critical_section_guard guard(other._lock);
                flags = other._flags;
                sticky_error = other._sticky_error;
                returncode = other._returncode;
                dictionary = other._dictionary;
                members = other._members;
                for (auto& member : members) {
                    member->addref();
                }
            }
            clear();
            {
                critical_section_guard guard(_lock);
                _flags = flags;
                _sticky_error = sticky_error;
                _returncode = returncode;
                _dictionary.swap(dictionary);
                _members.swap(members);
            }
        }
        return *this;
    }
    /** Transfer the member list and type index from the source container. */
    t_tls_container& operator=(t_tls_container&& other) {
        if (this != &other) {
            uint32 flags = 0;
            bool sticky_error = false;
            return_t returncode = errorcode_t::success;
            std::map<ENTITY_TYPE, TYPE_PTR> dictionary;
            std::vector<TYPE_PTR> members;
            {
                critical_section_guard guard(other._lock);
                flags = other._flags;
                sticky_error = other._sticky_error;
                returncode = other._returncode;
                dictionary = std::move(other._dictionary);
                members = std::move(other._members);
                other._returncode = errorcode_t::success;
            }
            clear();
            {
                critical_section_guard guard(_lock);
                _flags = flags;
                _sticky_error = sticky_error;
                _returncode = returncode;
                _dictionary.swap(dictionary);
                _members.swap(members);
            }
        }
        return *this;
    }

   protected:
   private:
    uint32 _flags;
    bool _sticky_error;
    return_t _returncode;
    mutable critical_section _lock;
    std::map<ENTITY_TYPE, TYPE_PTR> _dictionary;
    std::vector<TYPE_PTR> _members;
};

/** Convenience container that enables `distinct_type_in_container` by default. */
template <typename TYPE_PTR, typename ENTITY_TYPE>
class t_tls_distinct_container : public t_tls_container<TYPE_PTR, ENTITY_TYPE> {
   public:
    t_tls_distinct_container(bool sticky_error = false) : t_tls_container<TYPE_PTR, ENTITY_TYPE>(distinct_type_in_container, sticky_error) {}
    virtual ~t_tls_distinct_container() {}
};

}  // namespace net
}  // namespace hotplace

#endif
