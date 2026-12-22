/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   netstream_base.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   netstream_base implementation.
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/net/server/netstream_base.hpp>

namespace hotplace {
namespace net {

netstream_base::netstream_base() {}

netstream_base::~netstream_base() {}

return_t netstream_base::produce(byte_t* buf_read, size_t size_buf_read, const sockaddr_storage_t* addr) {
    (void)buf_read;
    (void)size_buf_read;
    (void)addr;
    return errorcode_t::invalid_context;
}

bool netstream_base::ready() { return false; }

return_t netstream_base::consume(netstream_data** ptr_buffer_object) {
    if (nullptr == ptr_buffer_object) {
        return errorcode_t::invalid_parameter;
    }
    *ptr_buffer_object = nullptr;
    return errorcode_t::invalid_context;
}

return_t netstream_base::copy_to(basic_stream* target) {
    (void)target;
    return errorcode_t::invalid_context;
}

}  // namespace net
}  // namespace hotplace
