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
#include <hotplace/sdk/base/nostd/range_set.hpp>

namespace hotplace {

enum binary_flag_t : uint32 {
    bin_trunc = 0x1,        // truncate
    bin_wait_fin = 0x2,     // wait until the fin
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
template <typename T, typename TAG = uint8>
class t_binaries {
   public:
    t_binaries() {}

    /**
     * @brief   assign
     * @param   T id [in]
     * @param   const byte_t* stream [in]
     * @param   size_t size [in]
     * @param   uint32 flags [inopt] bin_set_fin
     */
    void assign(T id, const byte_t* stream, size_t size, uint32 flags = 0) {
        if (stream && size) {
            critical_section_guard guard(_lock);
            auto& entry = _map[id];
            entry.clear();
            entry.part.add(0, size);
            entry.bin.insert(entry.bin.end(), stream, stream + size);
            entry.flags |= (flags & bin_set_fin);
            if (bin_set_fin & flags) {
                entry.finsize = entry.bin.size();
            }
        }
    }
    /**
     * @param   T id [in]
     * @param   const binary_t& bin [in]
     * @param   uint32 flags [inopt]
     */
    void assign(T id, const binary_t& bin, uint32 flags = 0) { assign(id, bin.data(), bin.size(), flags); }
    void assign(T id, binary_t&& bin, uint32 flags = 0) {
        critical_section_guard guard(_lock);
        auto& entry = _map[id];
        entry.clear();
        auto size = bin.size();
        entry.part.add(0, size);
        entry.bin = std::move(bin);
        entry.flags |= (flags & bin_set_fin);
        if (bin_set_fin & flags) {
            entry.finsize = size;
        }
    }

    /**
     * @brief   append
     * @param   T id [in]
     * @param   const byte_t* stream [in]
     * @param   size_t size [in]
     * @param   uint32 flags [inopt] bin_set_fin
     */
    void append(T id, const byte_t* stream, size_t size, uint32 flags = 0) {
        if (stream && size) {
            critical_section_guard guard(_lock);
            auto& entry = _map[id];
            auto binsize = entry.bin.size();
            entry.part.add(binsize, binsize + size);
            entry.bin.insert(entry.bin.end(), stream, stream + size);
            entry.flags |= (flags & bin_set_fin);
            if (bin_set_fin & flags) {
                entry.finsize = entry.bin.size();
            }
        }
    }
    /**
     * @param   T id [in]
     * @param   const binary_t& bin [in]
     */
    void append(T id, const binary_t& bin) { append(id, bin.data(), bin.size()); }

    /**
     * @brief   write
     * @param   T id [in]
     * @param   size_t offset [in]
     * @param   const byte_t* stream [in]
     * @param   size_t size [in]
     * @param   uint32 flags [inopt] bin_set_fin
     */
    return_t write(T id, size_t offset, const byte_t* stream, size_t size, uint32 flags = 0) {
        return_t ret = errorcode_t::success;
        if (stream && size) {
            critical_section_guard guard(_lock);
            auto& entry = _map[id];
            entry.part.add(offset, offset + size);
            auto binsize = entry.bin.size();
            if (binsize < (offset + size)) {
                entry.bin.resize(offset + size);
            }
            memcpy(&entry.bin[offset], stream, size);
            entry.flags |= (flags & bin_set_fin);
            if (bin_set_fin & flags) {
                entry.finsize = offset + size;
            }
        } else {
            ret = errorcode_t::do_nothing;
        }
        return ret;
    }
    /**
     * @param   T id [in]
     * @param   size_t offset [in]
     * @param   const binary_t& bin [in]
     * @param   uint32 flags [inopt]
     */
    return_t write(T id, size_t offset, const binary_t& bin, uint32 flags = 0) { return write(id, offset, bin.data(), bin.size(), flags); }

    /**
     * @brief   get
     * @param   T id [in]
     */
    const binary_t& get(T id) { return _map[id].bin; }

    /**
     * @brief   get (const)
     * @param   T id [in]
     * @return  const binary_t&; an empty binary when the id is not present
     */
    const binary_t& get(T id) const {
        static const binary_t empty;
        auto iter = _map.find(id);
        return (_map.end() != iter) ? iter->second.bin : empty;
    }

    /**
     * @brief   erase
     * @param   T id [in]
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
     * @brief Erase an entry after overwriting its active bytes.
     * @details Use for key material that must not remain in the released vector storage.
     */
    void erase_secure(T id) {
        critical_section_guard guard(_lock);
        auto iter = _map.find(id);
        if (_map.end() != iter) {
            auto& entry = iter->second;
            volatile byte_t* data = entry.bin.data();
            for (size_t i = 0; i < entry.bin.size(); ++i) {
                data[i] = 0;
            }
            if (bin_keep_entry & entry.flags) {
                entry.clear();
            } else {
                _map.erase(iter);
            }
        }
    }

    /**
     * @brief   move an entry from one id to another
     * @param   T from [in]
     * @param   T to [in]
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
     * @param   T id [in]
     */
    bool is_fragmented(T id) {
        bool ret = false;
        critical_section_guard guard(_lock);
        auto iter = _map.find(id);
        if (_map.end() != iter) {
            auto& entry = iter->second;
            auto res = entry.part.merge();
            auto parts = res.size();
            if (1 < parts) {
                ret = true;
            } else if (1 == parts) {
                bool check = ((0 == res[0].begin) && (entry.bin.size() == res[0].end));
                if (bin_set_fin & entry.flags) {
                    check = (check && (entry.bin.size() == entry.finsize));
                }
                ret = !check;
            }
        }
        return ret;
    }

    /**
     * @brief   produce
     * @param   T id [in]
     * @param   const byte_t* stream [in]
     * @param   size_t size [in]
     * @param   uint32 flags [inopt] bin_trunc, bin_set_fin
     */
    return_t produce(T id, const byte_t* stream, size_t size, uint32 flags = 0) {
        return_t ret = errorcode_t::success;
        if (bin_trunc & flags) {
            assign(id, stream, size, flags);
        } else {
            append(id, stream, size, flags);
        }
        return ret;
    }
    /**
     * @brief   produce
     * @param   T id [in]
     * @param   const binary_t& bin [in]
     * @param   uint32 flags [inopt] bin_trunc, bin_set_fin
     */
    return_t produce(T id, const binary_t& bin, uint32 flags = 0) {
        return_t ret = errorcode_t::success;
        if (bin_trunc & flags) {
            assign(id, bin, flags);
        } else {
            append(id, bin.data(), bin.size(), flags);
        }
        return ret;
    }
    /**
     * @brief   produce
     * @param   T id [in]
     * @param   size_t offset [in]
     * @param   const byte_t* stream [in]
     * @param   size_t size [in]
     * @param   uint32 flags [inopt] bin_trunc, bin_set_fin
     */
    return_t produce(T id, size_t offset, const byte_t* stream, size_t size, uint32 flags = 0) { return write(id, offset, stream, size, flags); }
    /**
     * @brief   produce
     * @param   T id [in]
     * @param   size_t offset [in]
     * @param   const binary_t& bin [in]
     * @param   uint32 flags [inopt] bin_trunc, bin_set_fin
     */
    return_t produce(T id, size_t offset, const binary_t& bin, uint32 flags = 0) { return write(id, offset, bin.data(), bin.size(), flags); }
    /**
     * @brief   peek
     * @param   T id [in]
     * @param   binary_t& bin [out]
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
     * @brief   consume
     * @param   T id [in]
     * @param   binary_t& bin [out]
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
                bin = std::move(iter->second.bin);
                auto& entry = iter->second;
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
     * @param   T id [in]
     * @param   size_t size [in]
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
                auto& bin = iter->second.bin;
                if (size > bin.size()) {
                    ret = errorcode_t::out_of_range;
                    __leave2;
                } else {
                    bin.erase(bin.begin(), bin.begin() + size);
                }
            }
        }
        __finally2 {}
        return ret;
    }
    /**
     * @brief   consume
     * @param   T id [in]
     * @param   return_t(const binary_t&, size_t&) [in]
     * @param   uint32 flags [inopt]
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
                bool test = is_fragmented(id);
                if (test) {
                    ret = errorcode_t::more_data;
                    __leave2;
                }

                auto& entry = iter->second;

                ret = func(entry.bin, entry.pos);
                if (errorcode_t::success == ret) {
                    test = (entry.bin.size() == entry.pos);
                    if (test) {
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
     * @param   T id [in]
     * @param   const TAG& tag [in]
     * @param   uint32 flags [inopt] bin_wait_fin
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
     * @param   T id [in]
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
     * @param   T id [in]
     * @param   const TAG& tag [in]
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
     * @param   T id [in]
     * @param   TAG& tag [out]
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
     * @param   void(const T&, const binary_t&) [in]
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
            flags &= bin_keep_entry;
            finsize = 0;
            pos = 0;
            part.clear();
            bin.clear();
        }
    };

    mutable critical_section _lock;
    std::map<T, entry_t> _map;
};

}  // namespace hotplace

#endif
