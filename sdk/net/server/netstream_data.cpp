/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   netstream_data.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   netstream_data implementation.
 *
 * Revision History
 * Date         Name                Description
 */

#include <cstdlib>
#include <cstring>
#include <hotplace/sdk/net/server/netstream_data.hpp>

namespace hotplace {
namespace net {

netstream_data::netstream_data() : _ptr(nullptr), _size(0), _next(nullptr), _priority(0), _addr(nullptr) { _instance.make_share(this); }

netstream_data::~netstream_data() {
    if (_ptr) {
        free(_ptr);
    }
    if (_addr) {
        free(_addr);
    }
}

return_t netstream_data::assign(byte_t* ptr, size_t size) {
    return_t ret = errorcode_t::success;

    void* p = malloc(size);

    if (nullptr == p) {
        ret = errorcode_t::out_of_memory;
    } else {
        memcpy(p, ptr, size);

        if (nullptr != _ptr) {
            free(_ptr);
        }
        _ptr = (byte_t*)p;
        _size = size;
    }

    return ret;
}

size_t netstream_data::size() const { return _size; }

byte_t* netstream_data::content() { return _ptr; }

netstream_data* netstream_data::next() { return _next; }

void netstream_data::set_next(netstream_data* next) { _next = next; }

int netstream_data::get_priority() const { return _priority; }

void netstream_data::set_priority(int priority) { _priority = priority; }

int netstream_data::addref() { return _instance.addref(); }

int netstream_data::release() { return _instance.delref(); }

void netstream_data::set_sockaddr(const sockaddr_storage_t* cliaddr) {
    // store recvfrom sockaddr
    if (cliaddr) {
        if (cliaddr->ss_family) {
            if (nullptr == _addr) {
                _addr = (sockaddr_storage_t*)malloc(sizeof(sockaddr_storage_t));
            }
            if (_addr) {
                memcpy(_addr, cliaddr, sizeof(sockaddr_storage_t));
            }
        }
    }
}

void netstream_data::get_sockaddr(sockaddr_storage_t* cliaddr) {
    if (cliaddr && _addr) {
        // get recvfrom sockaddr
        memcpy(cliaddr, _addr, sizeof(sockaddr_storage_t));
    }
}

const sockaddr_storage_t* netstream_data::get_sockaddr() { return _addr; }

}  // namespace net
}  // namespace hotplace
