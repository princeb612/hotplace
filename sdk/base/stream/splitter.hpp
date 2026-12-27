/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   splitter.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_BASE_STREAM_SPLITTER__
#define __HOTPLACE_SDK_BASE_STREAM_SPLITTER__

#include <hotplace/sdk/base/stream/split.hpp>
#include <hotplace/sdk/base/system/critical_section.hpp>

namespace hotplace {
namespace io {

/**
 * @brief   splitter
 * @sa      dtls_record_publisher
 * @example
 *          // input
 *          //   group stream1 size 100
 *          //   group stream2 size 210
 *          //   group stream3 size 30
 *          //   segment size 80
 *          // output
 *          //   segment #0 group #0 "group1" fragment offset   0 fragment size 80
 *          //   segment #1 group #0 "group1" fragment offset  80 fragment size 20
 *          //   segment #1 group #1 "group2" fragment offset   0 fragment size 60
 *          //   segment #2 group #1 "group2" fragment offset  60 fragment size 80
 *          //   segment #3 group #1 "group2" fragment offset 140 fragment size 70
 *          //   segment #3 group #2 "group3" fragment offset   0 fragment size 10
 *          //   segment #4 group #2 "group3" fragment offset  10 fragment size 20
 *          splitter<std::string> spl;
 *          spl.set_segment_size(80);
 *          spl.add(std::move(stream1), std::move(std::string("group1")));
 *          spl.add(std::move(stream2), std::move(std::string("group2")));
 *          spl.add(std::move(stream3), std::move(std::string("group3")));
 *          int segment = -1;
 *          int group = -1;
 *          auto lambda = [&](uint32 flags, const byte_t* stream, size_t size, size_t fragoffset, size_t fragsize, const std::string& desc) -> void {
 *              if (splitter_flag_t::splitter_new_segment & flags) {
 *                  ++segment;
 *              }
 *              if (splitter_flag_t::splitter_new_group & flags) {
 *                  ++group;
 *              }
 *              _logger->writeln(R"(segment #%i group #%i "%s" fragment offset %3zi fragment size %zi)", segment, group, desc.c_str(), fragoffset, fragsize);
 *          };
 *          spl.run(lambda);
 */
template <typename DESCRIPTOR_T>
class splitter {
   public:
    splitter();

    /**
     * @brief add
     * @param[in] stream - (binary_t&&)
     * @param[in] desc - (DESCRIPTOR_T&&)
     * @param[in] flags - (uint32 optional) see splitter_flag_t; splitter_noalloc is ignored for this owning overload
     */
    void add(binary_t&& stream, DESCRIPTOR_T&& desc, uint32 flags = 0);
    /**
     * @brief add
     * @param[in] stream - (const byte_t*)
     * @param[in] size - (size_t)
     * @param[in] desc - (DESCRIPTOR_T&&)
     * @param[in] flags - (uint32 optional) see splitter_flag_t
     */
    void add(const byte_t* stream, size_t size, DESCRIPTOR_T&& desc, uint32 flags = 0);
    /**
     * @brief set size
     */
    void set_segment_size(size_t segmentsize);
    /*
     * @brief get size
     */
    size_t get_segment_size();
    /**
     * @brief split
     * @param[in] func - (std::function<void(uint32, const byte_t*, size_t, size_t, size_t, const DESCRIPTOR_T&)>)
     *              uint32 flags
     *              const byte_t* stream
     *              size_t size
     *              size_t fragment_offset
     *              size_t fragment_size
     *              const DESCRIPTOR_T& desc
     */
    return_t run(std::function<void(uint32, const byte_t*, size_t, size_t, size_t, const DESCRIPTOR_T& desc)> func);

   protected:
    struct item_t {
        binary_t bin;          // allocated
        const byte_t* stream;  // borrowed by splitter_noalloc
        size_t size;
        DESCRIPTOR_T desc;
        uint32 flags;

        item_t() : stream(nullptr), size(0), flags(0) {}
    };
    critical_section _lock;
    std::list<item_t> _list;
    size_t _segment_size;
};

template <typename DESCRIPTOR_T>
splitter<DESCRIPTOR_T>::splitter() : _segment_size(128) {}

template <typename DESCRIPTOR_T>
void splitter<DESCRIPTOR_T>::add(binary_t&& stream, DESCRIPTOR_T&& desc, uint32 flags) {
    item_t item;
    item.bin = std::move(stream);
    item.desc = std::move(desc);
    // This overload owns the moved buffer; splitter_noalloc applies only to the pointer overload.
    item.flags = flags & ~splitter_noalloc;

    critical_section_guard guard(_lock);
    _list.push_back(std::move(item));
}

template <typename DESCRIPTOR_T>
void splitter<DESCRIPTOR_T>::add(const byte_t* stream, size_t size, DESCRIPTOR_T&& desc, uint32 flags) {
    item_t item;
    if (splitter_noalloc & flags) {
        item.stream = stream;
        item.size = size;
    } else {
        binary_t bin;
        bin.insert(bin.end(), stream, stream + size);
        item.bin = std::move(bin);
    }
    item.desc = std::move(desc);
    item.flags = flags;

    critical_section_guard guard(_lock);
    _list.push_back(std::move(item));
}

template <typename DESCRIPTOR_T>
void splitter<DESCRIPTOR_T>::set_segment_size(size_t splitsize) {
    // return_t ret = errorcode_t::success;
    critical_section_guard guard(_lock);
    if (splitsize <= 1) {
        _segment_size = 2;
    } else {
        _segment_size = splitsize;
    }
}

template <typename DESCRIPTOR_T>
size_t splitter<DESCRIPTOR_T>::get_segment_size() {
    return _segment_size;
}

template <typename DESCRIPTOR_T>
return_t splitter<DESCRIPTOR_T>::run(std::function<void(uint32, const byte_t*, size_t, size_t, size_t, const DESCRIPTOR_T& desc)> func) {
    return_t ret = errorcode_t::success;

    critical_section_guard guard(_lock);

    size_t pre = 0;
    // size_t group = 0;
    for (const auto& item : _list) {
        const byte_t* blockstream = nullptr;
        size_t blocksize = 0;
        if (splitter_noalloc & item.flags) {
            blockstream = item.stream;
            blocksize = item.size;
        } else {
            blockstream = item.bin.data();
            blocksize = item.bin.size();
        }
        auto lambda = [this, &func, &pre, &item](const byte_t* stream, size_t size, size_t fragoffset, size_t fragsize) -> void {
            uint32 flags = 0;
            if (0 == pre) {
                flags |= splitter_new_segment;
            }
            if (0 == fragoffset) {
                flags |= splitter_new_group;
            }
            func(flags, stream, size, fragoffset, fragsize, item.desc);

            pre += fragsize;
            pre %= get_segment_size();
        };

        split(blockstream, blocksize, get_segment_size(), pre, lambda);
    }
    _list.clear();

    return ret;
}

}  // namespace io
}  // namespace hotplace

#endif
