/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   read_queue.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   read_queue implementation.
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/nostd/list.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/net/server/read_queue.hpp>
#include <new>

namespace hotplace {
namespace net {

read_queue::read_queue() {}

read_queue::~read_queue() {
    /* The queue owns one reference per node and retires any bytes still buffered. */
    critical_section_guard guard(_read_lock);
    for (netstream_data* buffer_object : _read_queue) {
        buffer_object->release();
    }
    _read_queue.clear();
}

return_t read_queue::produce(byte_t* buf_read, size_t size_buf_read, const sockaddr_storage_t* addr) {
    /*
     * A zero-byte stream read contributes no input. A zero-length Datagram is
     * still a complete message, however, and its source address distinguishes
     * it from an empty stream append.
     */
    if ((0 == size_buf_read) && (nullptr == addr)) {
        return errorcode_t::success;
    }
    if ((size_buf_read > 0) && (nullptr == buf_read)) {
        return errorcode_t::invalid_parameter;
    }

    return_t ret = errorcode_t::success;
    netstream_data* buffer_object = nullptr;
    try {
        buffer_object = new netstream_data;
        if (size_buf_read) {
            ret = buffer_object->assign(buf_read, size_buf_read);
        }
        if (errorcode_t::success == ret) {
            if (addr) {
                buffer_object->set_sockaddr(addr);
            }

            critical_section_guard guard(_read_lock);
            _read_queue.push_back(buffer_object);
            buffer_object = nullptr;  // Queue now owns the node reference.
        }
    } catch (const std::bad_alloc&) {
        ret = errorcode_t::out_of_memory;
    } catch (...) {
        ret = errorcode_t::unexpected;
    }

    if (buffer_object) {
        buffer_object->release();
    }
    return ret;
}

bool read_queue::ready() {
    size_t count = 0;

    critical_section_guard guard(_read_lock);
    count = _read_queue.size();

    return count > 0;
}

return_t read_queue::consume(netstream_data** ptr_buffer_object) {
    return_t ret = errorcode_t::success;

    if (nullptr == ptr_buffer_object) {
        ret = errorcode_t::invalid_parameter;
    } else {
        *ptr_buffer_object = nullptr;

        t_chain<netstream_data> single_link;

        critical_section_guard guard(_read_lock);

        if (true == _read_queue.empty()) {
            ret = errorcode_t::empty;
        } else {
            while (false == _read_queue.empty()) {
                single_link.add(_read_queue.front());
                _read_queue.pop_front();
            }
        }

        *ptr_buffer_object = single_link.get_head();
    }

    return ret;
}

void read_queue::clear_locked() {
    for (netstream_data* buffer_object : _read_queue) {
        buffer_object->release();
    }
    _read_queue.clear();
}

void read_queue::clear() {
    critical_section_guard guard(_read_lock);
    clear_locked();
}

return_t read_queue::copy_to(basic_stream* target) {
    if (nullptr == target) {
        return errorcode_t::invalid_parameter;
    }

    critical_section_guard guard(_read_lock);
    if (_read_queue.empty()) {
        return errorcode_t::empty;
    }
    for (netstream_data* buffer_object : _read_queue) {
        return_t ret = target->write(buffer_object->content(), buffer_object->size());
        if (errorcode_t::success != ret) {
            return ret;
        }
    }
    return errorcode_t::success;
}

}  // namespace net
}  // namespace hotplace
