/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   network_protocol_dispatcher.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/nostd/list.hpp>
#include <hotplace/sdk/base/nostd/memory.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/net/basic/server_socket.hpp>
#include <hotplace/sdk/net/server/network_protocol_dispatcher.hpp>
#include <hotplace/sdk/net/server/network_protocol_group.hpp>
#include <hotplace/sdk/net/server/network_stream.hpp>
#include <hotplace/sdk/net/server/protocol_stream.hpp>
#include <hotplace/sdk/net/server/read_queue.hpp>
#include <new>
#include <utility>

namespace hotplace {
namespace net {

return_t network_protocol_dispatcher::write(protocol_stream* from, network_stream* target) {
    if (nullptr == from || nullptr == target) {
        return errorcode_t::invalid_parameter;
    }
    if (from->get_send_queue().empty()) {
        return errorcode_t::empty;
    }
    /* Output is already serialized by the owning Network Session. */
    return target->enqueue_send_queue(&from->get_send_queue());
}

return_t network_protocol_dispatcher::select_protocol(network_stream* source, network_protocol_group* protocol_group, network_protocol** protocol) {
    if (nullptr == source || nullptr == protocol_group || nullptr == protocol) {
        return errorcode_t::invalid_parameter;
    }
    *protocol = nullptr;

    basic_stream buffer;
    return_t ret = source->get_read_queue().copy_to(&buffer);
    if (errorcode_t::success == ret) {
        ret = protocol_group->is_kind_of(buffer.data(), buffer.size(), protocol);
        if ((errorcode_t::success == ret) && (nullptr == *protocol)) {
            ret = errorcode_t::unexpected;
        }
    }
    return ret;
}

return_t network_protocol_dispatcher::read_protocol(network_protocol* protocol, network_stream* from, protocol_stream* target) {
    if (nullptr == protocol || nullptr == from || nullptr == target) {
        return errorcode_t::invalid_parameter;
    }
    return dispatch_protocol(from, protocol, target, nullptr);
}

return_t network_protocol_dispatcher::read_protocol_once(network_protocol* protocol, network_stream* from, protocol_stream* target,
                                                         network_protocol_parse_result_t* parse_result) {
    if (parse_result) {
        *parse_result = network_protocol_parse_result_t();
    }
    if (nullptr == protocol || nullptr == from || nullptr == target) {
        return errorcode_t::invalid_parameter;
    }
    read_queue& input = from->get_read_queue();
    critical_section_guard guard(input._read_lock);
    if (input._read_queue.empty()) {
        return errorcode_t::empty;
    }
    return do_writep(from, nullptr, protocol, target, parse_result, nullptr);
}

return_t network_protocol_dispatcher::read(network_protocol_group* protocol_group, network_stream* from, protocol_stream* target,
                                           network_protocol_extstate_provider* extstate_provider) {
    if (nullptr == from || nullptr == target || nullptr == protocol_group) {
        return errorcode_t::invalid_parameter;
    }
    return dispatch(from, protocol_group, target, extstate_provider);
}

return_t network_protocol_dispatcher::read_once(network_protocol_group* protocol_group, network_stream* from, protocol_stream* target,
                                                network_protocol_parse_result_t* parse_result, network_protocol_extstate_provider* extstate_provider) {
    if (nullptr == from || nullptr == target || nullptr == protocol_group) {
        return errorcode_t::invalid_parameter;
    }
    if (parse_result) {
        *parse_result = network_protocol_parse_result_t();
    }
    read_queue& input = from->get_read_queue();
    critical_section_guard guard(input._read_lock);
    if (input._read_queue.empty()) {
        return errorcode_t::empty;
    }
    if (protocol_group->empty()) {
        return do_write(from, target);
    }
    return do_writep(from, protocol_group, nullptr, target, parse_result, extstate_provider);
}

return_t network_protocol_dispatcher::dispatch(network_stream* from, network_protocol_group* protocol_group, protocol_stream* target,
                                               network_protocol_extstate_provider* extstate_provider) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == from || nullptr == target || nullptr == protocol_group) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        read_queue& input = from->get_read_queue();
        critical_section_guard guard(input._read_lock);
        if (input._read_queue.empty()) {
            ret = errorcode_t::empty;
        } else if (protocol_group->empty()) {
            ret = do_write(from, target);
        } else {
            auto queued_bytes = [&input]() -> size_t {
                size_t total = 0;
                for (netstream_data* item : input._read_queue) {
                    total += item->size();
                }
                return total;
            };
            for (;;) {
                size_t before = queued_bytes();
                ret = do_writep(from, protocol_group, nullptr, target, nullptr, extstate_provider);
                size_t after = queued_bytes();
                /* more_data means either an incomplete unit or a completed
                 * unit with a retained successor. Continue only on progress. */
                if ((errorcode_t::more_data != ret) || (after >= before)) {
                    break;
                }
            }
        }
    }
    __finally2 {}

    return ret;
}

return_t network_protocol_dispatcher::dispatch_protocol(network_stream* from, network_protocol* protocol, protocol_stream* target,
                                                        network_protocol_extstate_provider* extstate_provider) {
    if (nullptr == from || nullptr == protocol || nullptr == target) {
        return errorcode_t::invalid_parameter;
    }

    read_queue& input = from->get_read_queue();
    critical_section_guard guard(input._read_lock);
    if (input._read_queue.empty()) {
        return errorcode_t::empty;
    }

    auto queued_bytes = [&input]() -> size_t {
        size_t total = 0;
        for (netstream_data* item : input._read_queue) {
            total += item->size();
        }
        return total;
    };
    return_t ret = errorcode_t::success;
    for (;;) {
        size_t before = queued_bytes();
        ret = do_writep(from, nullptr, protocol, target, nullptr, extstate_provider);
        size_t after = queued_bytes();
        if ((errorcode_t::more_data != ret) || (after >= before)) {
            break;
        }
    }
    return ret;
}

return_t network_protocol_dispatcher::do_write(read_queue* from, protocol_stream* target) {
    return_t ret = errorcode_t::success;

    __try2 {
        critical_section_guard guard(from->_read_lock);

        netstream_data* buffer_object = nullptr;
        while (false == from->_read_queue.empty()) {
            buffer_object = from->_read_queue.front();

            ret = target->get_read_queue().produce(buffer_object->content(), buffer_object->size(), buffer_object->get_sockaddr());
            if (errorcode_t::success != ret) {
                break;
            }

            buffer_object->release();
            from->_read_queue.pop_front();
        }
    }
    __finally2 {}
    return ret;
}

return_t network_protocol_dispatcher::do_writep(network_stream* from, network_protocol_group* protocol_group, network_protocol* selected_protocol,
                                                protocol_stream* target, network_protocol_parse_result_t* parse_result,
                                                network_protocol_extstate_provider* extstate_provider) {
    if (nullptr == from) {
        return errorcode_t::invalid_parameter;
    }
    return from->dispatch_protocol_read(protocol_group, selected_protocol, target, extstate_provider, parse_result);
}

}  // namespace net
}  // namespace hotplace
