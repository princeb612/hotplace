/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   binaries.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_BASE_BASIC_BINARIES__
#define __HOTPLACE_SDK_BASE_BASIC_BINARIES__

#include <string.h>

#include <functional>
#include <hotplace/sdk/base/basic/types.hpp>
#include <hotplace/sdk/base/nostd/binary.hpp>
#include <hotplace/sdk/base/nostd/range_set.hpp>

namespace hotplace {

enum binary_flag_t : uint32 {
    bin_trunc = 0x1,        // truncate
    bin_wait_fin = 0x2,     // require FIN and complete byte coverage before consume
    bin_set_fin = 0x4,      // set fin
    bin_keep_entry = 0x80,  // keep entry
};

/**
 * @remarks
 *          t_binaries<tls_secret_t> secrets;
 *          // assign
 *          openssl_digest dgst;
 *          binary_t empty_hash;
 *          dgst.digest(hashalg, empty, empty_hash);
 *          secrets.assign(tls_secret_t::empty_hash, empty_hash);
 *          // get
 *          empty_hash = get_secrets().get(tls_secret_t::empty_hash);
 *          // append
 *          secrets.append(tls_secret_t::fragment, stream + pos, fragment_len);
 *          // erase
 *          secrets.erase(tls_secret_t::fragment);
 */
/**
 * @brief Store binary entries assembled from sequential or offset-based fragments.
 * @details Offset-based writes track received byte ranges independently of arrival order.
 *          Ranges are inclusive byte intervals internally. When an entry is reserved with
 *          bin_wait_fin, every destructive consume overload requires both a recorded FIN
 *          final size and complete coverage of [0, final_size). peek() can inspect the
 *          contiguous prefix without removing bytes, and its callback overload retains a
 *          per-entry parse cursor.
 */
template <typename T, typename TAG = uint8>
class t_binaries {
   public:
    t_binaries() {}

    /**
     * @brief   assign
     * @param[in] id - (T)
     * @param[in] stream - (const byte_t*)
     * @param[in] size - (size_t)
     * @param[in] flags - (uint32 optional) bin_set_fin
     * @remarks An empty input replaces the entry with an empty value. A null
     *          stream with a nonzero size is ignored.
     */
    void assign(T id, const byte_t* stream, size_t size, uint32 flags = 0) {
        if ((nullptr == stream) && size) {
            return;
        }

        critical_section_guard guard(_lock);
        auto& entry = _map[id];
        entry.clear();
        if (size) {
            entry.part.add(0, size - 1);
            entry.bin.insert(entry.bin.end(), stream, stream + size);
        }
        entry.flags |= (flags & bin_set_fin);
        if (bin_set_fin & flags) {
            entry.finsize = size;
        }
    }
    /**
     * @param[in] id - (T)
     * @param[in] bin - (const binary_t&)
     * @param[in] flags - (uint32 optional)
     */
    void assign(T id, const binary_t& bin, uint32 flags = 0) { assign(id, bin.data(), bin.size(), flags); }
    void assign(T id, binary_t&& bin, uint32 flags = 0) {
        critical_section_guard guard(_lock);
        auto& entry = _map[id];
        entry.clear();
        auto size = bin.size();
        if (size) {
            entry.part.add(0, size - 1);
        }
        entry.bin = std::move(bin);
        entry.flags |= (flags & bin_set_fin);
        if (bin_set_fin & flags) {
            entry.finsize = size;
        }
    }

    /**
     * @brief Append bytes to the current end of an entry.
     * @param[in] id Entry identifier.
     * @param[in] stream Input bytes; may be null only when size is zero.
     * @param[in] size Input size.
     * @param[in] flags bin_set_fin records the resulting final size.
     * @return errorcode_t::success when accepted (including an empty no-op),
     *         or errorcode_t::invalid_parameter for invalid input, size overflow,
     *         data beyond an established final size, or a conflicting final size.
     */
    return_t append(T id, const byte_t* stream, size_t size, uint32 flags = 0) {
        if ((nullptr == stream) && size) {
            return errorcode_t::invalid_parameter;
        }
        critical_section_guard guard(_lock);
        auto& entry = _map[id];
        auto offset = entry.bin.size();
        if (size > (static_cast<size_t>(-1) - offset)) {
            return errorcode_t::invalid_parameter;
        }
        auto end = offset + size;
        if ((bin_set_fin & entry.flags) && (end > entry.finsize)) {
            return errorcode_t::invalid_parameter;
        }
        if (bin_set_fin & flags) {
            if ((bin_set_fin & entry.flags) && (entry.finsize != end)) {
                return errorcode_t::invalid_parameter;
            }
            if (entry.bin.size() > end) {
                return errorcode_t::invalid_parameter;
            }
        }
        if (size) {
            entry.part.add(offset, end - 1);
            entry.bin.insert(entry.bin.end(), stream, stream + size);
        }
        if (bin_set_fin & flags) {
            entry.flags |= bin_set_fin;
            entry.finsize = end;
        }
        return errorcode_t::success;
    }
    /**
     * @param[in] id Entry identifier.
     * @param[in] bin Bytes to append.
     * @return The result from the pointer/size overload.
     */
    return_t append(T id, const binary_t& bin) { return append(id, bin.data(), bin.size()); }

    /**
     * @brief   write
     * @param[in] id - (T)
     * @param[in] offset - (size_t)
     * @param[in] stream - (const byte_t*)
     * @param[in] size - (size_t)
     * @param[in] flags - (uint32 optional) bin_set_fin; may be supplied with size zero to record FIN.
     * @remarks Repeated FIN is accepted only when the final size agrees. Writes outside an
     *          established final size and conflicting overlapping bytes are rejected.
     */
    return_t write(T id, size_t offset, const byte_t* stream, size_t size, uint32 flags = 0) {
        return_t ret = errorcode_t::success;
        if ((nullptr == stream) && size) {
            return errorcode_t::invalid_parameter;
        }
        if (size > (static_cast<size_t>(-1) - offset)) {
            return errorcode_t::invalid_parameter;
        }

        critical_section_guard guard(_lock);
        auto& entry = _map[id];
        auto end = offset + size;
        bool set_fin = (bin_set_fin & flags) ? true : false;

        if ((bin_set_fin & entry.flags) && (end > entry.finsize)) {
            return errorcode_t::invalid_parameter;
        }
        if (set_fin) {
            if ((bin_set_fin & entry.flags) && (entry.finsize != end)) {
                return errorcode_t::invalid_parameter;
            }
            if (entry.bin.size() > end) {
                return errorcode_t::invalid_parameter;
            }
        }

        if (size) {
            auto ranges = entry.part.merge();
            auto last = end - 1;
            for (const auto& range : ranges) {
                auto begin_overlap = (offset > range.begin) ? offset : range.begin;
                auto end_overlap = (last < range.end) ? last : range.end;
                if (begin_overlap <= end_overlap) {
                    auto length = end_overlap - begin_overlap + 1;
                    if (0 != memcmp(&entry.bin[begin_overlap], stream + (begin_overlap - offset), length)) {
                        return errorcode_t::invalid_parameter;
                    }
                }
            }

            auto binsize = entry.bin.size();
            if (binsize < end) {
                entry.bin.resize(end);
            }
            memcpy(&entry.bin[offset], stream, size);
            entry.part.add(offset, last);
        } else if (false == set_fin) {
            ret = errorcode_t::do_nothing;
        }

        if (set_fin) {
            entry.flags |= bin_set_fin;
            entry.finsize = end;
        }
        return ret;
    }
    /**
     * @param[in] id - (T)
     * @param[in] offset - (size_t)
     * @param[in] bin - (const binary_t&)
     * @param[in] flags - (uint32 optional)
     */
    return_t write(T id, size_t offset, const binary_t& bin, uint32 flags = 0) { return write(id, offset, bin.data(), bin.size(), flags); }

    /**
     * @brief Return the contiguous prefix length beginning at offset zero.
     * @details This non-destructive view is suitable for incremental protocol parsing.
     */
    size_t contiguous_size(T id) {
        size_t ret = 0;
        critical_section_guard guard(_lock);
        auto iter = _map.find(id);
        if (_map.end() != iter) {
            ret = contiguous_size(iter->second);
        }
        return ret;
    }

    /**
     * @brief Check whether destructive consumption is currently permitted.
     */
    bool is_ready_to_consume(T id) {
        bool ret = false;
        critical_section_guard guard(_lock);
        auto iter = _map.find(id);
        if (_map.end() != iter) {
            ret = ready_to_consume(iter->second);
        }
        return ret;
    }

    /**
     * @brief   get
     * @param[in] id - (T)
     */
    const binary_t& get(T id) { return _map[id].bin; }

    /**
     * @brief   get (const)
     * @param[in] id - (T)
     * @return  const binary_t&; an empty binary when the id is not present
     */
    const binary_t& get(T id) const {
        static const binary_t empty;
        auto iter = _map.find(id);
        return (_map.end() != iter) ? iter->second.bin : empty;
    }

    /**
     * @brief   erase
     * @param[in] id - (T)
     */
    void erase(T id) {
        critical_section_guard guard(_lock);
        auto iter = _map.find(id);
        if (_map.end() != iter) {
            auto& entry = iter->second;
            if (bin_keep_entry & entry.flags) {
                entry.clear();
            } else {
                _map.erase(iter);
            }
        }
    }

    /**
     * @brief Erase entries selected by a predicate after overwriting their active bytes.
     * @details The predicate receives each entry ID while the container lock is held.
     *          It must not call back into this container. Entries marked bin_keep_entry
     *          are securely cleared but remain present.
     */
    template <typename F>
    void erase_secure_if(F predicate) {
        critical_section_guard guard(_lock);
        for (auto iter = _map.begin(); iter != _map.end();) {
            if (predicate(iter->first)) {
                auto& entry = iter->second;
                detail::erase_secure(entry.bin);
                if (bin_keep_entry & entry.flags) {
                    entry.clear();
                    ++iter;
                } else {
                    iter = _map.erase(iter);
                }
            } else {
                ++iter;
            }
        }
    }

    /**
     * @brief Erase an entry after overwriting its active bytes.
     * @details Use for key material that must not remain in the released vector storage.
     */
    void erase_secure(T id) {
        critical_section_guard guard(_lock);
        auto iter = _map.find(id);
        if (_map.end() != iter) {
            auto& entry = iter->second;
            detail::erase_secure(entry.bin);
            if (bin_keep_entry & entry.flags) {
                entry.clear();
            } else {
                _map.erase(iter);
            }
        }
    }

    /**
     * @brief   move an entry from one id to another
     * @param[in] from - (T)
     * @param[in] to - (T)
     * @remarks The complete entry, including tag and flags, is transferred.
     *          An existing destination entry is replaced. The source id is
     *          removed even when bin_keep_entry is set; that flag moves with
     *          the entry and applies to the destination id.
     */
    return_t moveto(T from, T to) {
        return_t ret = errorcode_t::success;
        __try2 {
            critical_section_guard guard(_lock);
            if (from == to) {
                __leave2;
            }

            auto from_iter = _map.find(from);
            if (_map.end() == from_iter) {
                ret = errorcode_t::not_found;
                __leave2;
            }

            auto to_iter = _map.find(to);
            if (_map.end() == to_iter) {
                _map.emplace(to, std::move(from_iter->second));
            } else {
                to_iter->second = std::move(from_iter->second);
            }
            _map.erase(from_iter);
        }
        __finally2 {}
        return ret;
    }

    /**
     * @brief   clear
     */
    void clear() { _map.clear(); }

    /**
     * @brief   is fragmented
     * @param[in] id - (T)
     */
    bool is_fragmented(T id) {
        bool ret = false;
        critical_section_guard guard(_lock);
        auto iter = _map.find(id);
        if (_map.end() != iter) {
            ret = !is_complete(iter->second);
        }
        return ret;
    }

    /**
     * @brief Append bytes or replace the current entry.
     * @param[in] id Entry identifier.
     * @param[in] stream Input bytes; may be null only when size is zero.
     * @param[in] size Input size.
     * @param[in] flags bin_trunc selects replacement; bin_set_fin records the final size.
     * @return For non-truncating calls, the result from append(); for
     *         bin_trunc, success after assign() dispatch. Neither result
     *         indicates whether the accumulated entry is complete.
     * @remarks Use is_fragmented() or consume() to determine whether all
     *          required bytes are available. An empty input with bin_trunc
     *          replaces the entry with an empty value.
     */
    return_t produce(T id, const byte_t* stream, size_t size, uint32 flags = 0) {
        if (bin_trunc & flags) {
            assign(id, stream, size, flags);
            return errorcode_t::success;
        }
        return append(id, stream, size, flags);
    }
    /**
     * @brief   produce
     * @param[in] id - (T)
     * @param[in] bin - (const binary_t&)
     * @param[in] flags - (uint32 optional) bin_trunc, bin_set_fin
     */
    return_t produce(T id, const binary_t& bin, uint32 flags = 0) {
        if (bin_trunc & flags) {
            assign(id, bin, flags);
            return errorcode_t::success;
        }
        return append(id, bin);
    }
    /**
     * @brief Write bytes at an offset.
     * @param[in] id Entry identifier.
     * @param[in] offset Destination offset.
     * @param[in] stream Input bytes.
     * @param[in] size Input size.
     * @param[in] flags bin_set_fin records the final size.
     * @return The result from write(), including do_nothing for an empty input.
     */
    return_t produce(T id, size_t offset, const byte_t* stream, size_t size, uint32 flags = 0) { return write(id, offset, stream, size, flags); }
    /**
     * @brief   produce
     * @param[in] id - (T)
     * @param[in] offset - (size_t)
     * @param[in] bin - (const binary_t&)
     * @param[in] flags - (uint32 optional) bin_trunc, bin_set_fin
     */
    return_t produce(T id, size_t offset, const binary_t& bin, uint32 flags = 0) { return write(id, offset, bin.data(), bin.size(), flags); }
    /**
     * @brief   peek
     * @param[in] id - (T)
     * @param[out] bin - (binary_t&)
     */
    return_t peek(T id, binary_t& bin) {
        return_t ret = errorcode_t::success;
        __try2 {
            critical_section_guard guard(_lock);
            auto iter = _map.find(id);
            if (_map.end() == iter) {
                ret = errorcode_t::not_found;
                __leave2;
            } else {
                bin = iter->second.bin;
            }
        }
        __finally2 {}
        return ret;
    }

    /**
     * @brief Inspect the contiguous prefix without removing bytes.
     * @param[in] id Entry identifier.
     * @param[in] func Callback receiving a snapshot of the contiguous prefix and
     *                 the persistent parse cursor.
     * @remarks The callback may advance the cursor after successfully processing
     *          complete protocol units. It must not call back into this container.
     */
    template <typename F>
    return_t peek(T id, F func) {
        return_t ret = errorcode_t::success;
        __try2 {
            critical_section_guard guard(_lock);
            auto iter = _map.find(id);
            if (_map.end() == iter) {
                ret = errorcode_t::not_found;
                __leave2;
            }
            auto& entry = iter->second;
            auto available = contiguous_size(entry);
            if (entry.pos > available) {
                ret = errorcode_t::more_data;
                __leave2;
            }
            binary_t prefix;
            if (available) {
                prefix.assign(entry.bin.begin(), entry.bin.begin() + available);
            }
            ret = func(prefix, entry.pos);
        }
        __finally2 {}
        return ret;
    }

    /**
     * @brief   consume
     * @param[in] id - (T)
     * @param[out] bin - (binary_t&)
     * @return errorcode_t::more_data while a bin_wait_fin entry lacks FIN or complete range coverage.
     */
    return_t consume(T id, binary_t& bin) {
        return_t ret = errorcode_t::success;
        __try2 {
            critical_section_guard guard(_lock);
            auto iter = _map.find(id);
            if (_map.end() == iter) {
                ret = errorcode_t::not_found;
                __leave2;
            } else {
                auto& entry = iter->second;
                if (false == ready_to_consume(entry)) {
                    ret = errorcode_t::more_data;
                    __leave2;
                }
                bin = std::move(entry.bin);
                if (bin_keep_entry & entry.flags) {
                    entry.clear();
                } else {
                    _map.erase(iter);
                }
            }
        }
        __finally2 {}
        return ret;
    }
    /**
     * @brief   consume
     * @param[in] id - (T)
     * @param[in] size - (size_t)
     */
    return_t consume(T id, size_t size) {
        return_t ret = errorcode_t::success;
        __try2 {
            critical_section_guard guard(_lock);
            auto iter = _map.find(id);
            if (_map.end() == iter) {
                ret = errorcode_t::not_found;
                __leave2;
            } else {
                auto& entry = iter->second;
                auto& bin = entry.bin;
                if (size > bin.size()) {
                    ret = errorcode_t::out_of_range;
                    __leave2;
                }
                if ((bin_wait_fin & entry.flags) && (false == ready_to_consume(entry))) {
                    ret = errorcode_t::more_data;
                    __leave2;
                }
                if ((bin_set_fin & entry.flags) && (size > entry.finsize)) {
                    ret = errorcode_t::out_of_range;
                    __leave2;
                }
                bin.erase(bin.begin(), bin.begin() + size);
                shift_ranges(entry, size);
                entry.pos = (entry.pos > size) ? (entry.pos - size) : 0;
                if (bin_set_fin & entry.flags) {
                    entry.finsize -= size;
                }
            }
        }
        __finally2 {}
        return ret;
    }
    /**
     * @brief   consume
     * @param[in] id - (T)
     * @param[in] func - (F) Callback receiving the queued binary and the number of bytes to consume.
     * @param[in] flags - (uint32 optional)
     */
    template <typename F>
    return_t consume(T id, F func, uint32 flags = 0) {
        return_t ret = errorcode_t::success;
        __try2 {
            critical_section_guard guard(_lock);
            auto iter = _map.find(id);
            if (_map.end() == iter) {
                ret = errorcode_t::not_found;
                __leave2;
            } else {
                auto& entry = iter->second;
                if ((false == ready_to_consume(entry)) || ((false == (bin_wait_fin & entry.flags)) && (false == is_complete(entry)))) {
                    ret = errorcode_t::more_data;
                    __leave2;
                }

                ret = func(entry.bin, entry.pos);
                if (errorcode_t::success == ret) {
                    bool consumed = (entry.bin.size() == entry.pos);
                    if (consumed) {
                        if (bin_keep_entry & entry.flags) {
                            entry.clear();
                        } else {
                            _map.erase(iter);
                        }
                    }
                }
            }
        }
        __finally2 {}
        return ret;
    }

    /**
     * @brief   reserve
     * @param[in] id - (T)
     * @param[in] tag - (const TAG&)
     * @param[in] flags - (uint32 optional) bin_wait_fin
     * @remarks bin_wait_fin prevents every destructive consume overload until
     *          FIN has fixed the final size and all bytes in [0, final_size) are present.
     */
    bool reserve(T id, const TAG& tag, uint32 flags = 0) {
        bool ret = false;
        critical_section_guard guard(_lock);
        auto iter = _map.find(id);
        if (_map.end() == iter) {
            auto& entry = _map[id];
            entry.tag = tag;
            entry.flags = bin_keep_entry | (flags & bin_wait_fin);
            ret = true;
        }
        return ret;
    }

    /**
     * @brief   exist
     * @param[in] id - (T)
     */
    bool exist(T id) const {
        bool ret = false;
        critical_section_guard guard(_lock);
        auto iter = _map.find(id);
        if (_map.end() != iter) {
            ret = true;
        }
        return ret;
    }

    /**
     * @brief   tag
     * @param[in] id - (T)
     * @param[in] tag - (const TAG&)
     */
    return_t set_tag(uint64 id, const TAG& tag) {
        return_t ret = errorcode_t::success;
        critical_section_guard guard(_lock);
        auto iter = _map.find(id);
        if (_map.end() == iter) {
            ret = errorcode_t::not_found;
        } else {
            iter->second.tag = tag;
        }
        return ret;
    }

    /**
     * @brief   tag
     * @param[in] id - (T)
     * @param[out] tag - (TAG&)
     */
    return_t get_tag(uint64 id, TAG& tag) const {
        return_t ret = errorcode_t::success;
        critical_section_guard guard(_lock);
        auto iter = _map.find(id);
        if (_map.end() == iter) {
            ret = errorcode_t::not_found;
        } else {
            tag = iter->second.tag;
        }
        return ret;
    }
    /**
     * @param[in] func - (F) Callback invoked for each stored ID and binary value.
     */
    template <typename F>
    void for_each(F func) {
        if (func) {
            critical_section_guard guard(_lock);
            for (const auto& pair : _map) {
                func(pair.first, pair.second);
            }
        }
    }

   protected:
   private:
    struct entry_t {
        TAG tag;
        uint32 flags;
        size_t finsize;
        size_t pos;
        t_range_set<size_t> part;
        binary_t bin;

        entry_t() : tag(TAG()), flags(0), finsize(0), pos(0) {}
        void clear() {
            // keep the tag
            flags &= (bin_keep_entry | bin_wait_fin);
            finsize = 0;
            pos = 0;
            part.clear();
            bin.clear();
        }
    };

    static bool is_complete(entry_t& entry) {
        auto expected = (bin_set_fin & entry.flags) ? entry.finsize : entry.bin.size();
        if (entry.bin.size() != expected) {
            return false;
        }
        if (0 == expected) {
            return entry.part.merge().empty();
        }
        auto ranges = entry.part.merge();
        return (1 == ranges.size()) && (0 == ranges[0].begin) && ((expected - 1) == ranges[0].end);
    }

    static bool ready_to_consume(entry_t& entry) {
        if (bin_wait_fin & entry.flags) {
            return ((bin_set_fin & entry.flags) && is_complete(entry));
        }
        return true;
    }

    static size_t contiguous_size(entry_t& entry) {
        size_t ret = 0;
        auto ranges = entry.part.merge();
        if ((false == ranges.empty()) && (0 == ranges[0].begin)) {
            ret = ranges[0].end + 1;
        }
        return ret;
    }

    static void shift_ranges(entry_t& entry, size_t consumed) {
        auto ranges = entry.part.merge();
        entry.part.clear();
        for (const auto& range : ranges) {
            if (range.end < consumed) {
                continue;
            }
            auto begin = (range.begin < consumed) ? 0 : range.begin - consumed;
            auto end = range.end - consumed;
            entry.part.add(begin, end);
        }
    }

    mutable critical_section _lock;
    std::map<T, entry_t> _map;
};

}  // namespace hotplace

#endif
