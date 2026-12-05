/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_records.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/nostd/enumclass.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/net/tls/dtls_record_publisher.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_builder.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_records.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

tls_records::tls_records() : _records(0, true) {}

return_t tls_records::read(tls_session* session, tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == session || nullptr == stream) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        ret = get_returncode();
        if (errorcode_t::success != ret) {
            __leave2;
        }

        while (pos < size) {
            uint8 content_type = stream[pos];
            t_enum_type<tls_content_type_t> etcontent_type(content_type);

            tls_record_builder builder;
            auto record = builder.set(session).set(etcontent_type).build();
            if (record) {
                ret = record->read(dir, stream, size, pos);
                if (errorcode_t::success == ret) {
                    ret = add(record);
                    if (errorcode_t::success != ret) {
                        break;
                    }
                } else {
                    record->release();
                    break;
                }
            }
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_records::read(tls_session* session, tls_direction_t dir, const binary_t& bin) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == session) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (bin.empty()) {
            ret = errorcode_t::empty;
            __leave2;
        }

        const byte_t* stream = bin.data();
        size_t size = bin.size();
        size_t pos = 0;
        ret = read(session, dir, stream, size, pos);
    }
    __finally2 {}
    return ret;
}

return_t tls_records::write(tls_session* session, tls_direction_t dir, std::function<void(tls_session*, binary_t&)> func) {
    if (nullptr == func) {
        return errorcode_t::invalid_parameter;
    }
    return write(session, dir, std::function<return_t(tls_session*, binary_t&)>([func](tls_session* session, binary_t& bin) -> return_t {
                     func(session, bin);
                     return errorcode_t::success;
                 }));
}

return_t tls_records::write(tls_session* session, tls_direction_t dir, std::function<return_t(tls_session*, binary_t&)> func) {
    return_t ret = get_returncode();
    __try2 {
        if (nullptr == session || nullptr == func) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (errorcode_t::success != ret) {
            __leave2;
        }
        if (session->is_terminal()) {
            ret = errorcode_t::disconnect;
            __leave2;
        }

        if (session_type_t::dtls == session->get_type()) {
            ret = session->get_dtls_record_publisher().publish(this, dir, func);
        } else {
            binary_t bin;
            auto lambda = [&dir, &bin](tls_record* record) -> return_t { return record->write(dir, bin); };
            ret = for_each(lambda);
            if (errorcode_t::success != ret) {
                __leave2;
            }
            ret = func(session, bin);
            if ((errorcode_t::success != ret) && (session_type_t::tls == session->get_type()) && session->get_tls_protection().is_kindof_tls1_2()) {
                // A transport callback may have written a prefix of the batch.
                // Retire the TLS 1.2 stream rather than retrying the serialized records.
                session->mark_terminal();
            }
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_records::add(tls_record* record, bool upref) { return _records.add(record, upref); }

tls_records& tls_records::add(tls_content_type_t type, tls_session* session, std::function<return_t(tls_record*)> func, bool upref) {
    __try2 {
        if (errorcode_t::success != get_returncode()) {
            __leave2;
        }
        tls_record_builder builder;
        auto record = builder.set(type).set(session).build();
        if (record) {
            if (func) {
                auto test = func(record);
                if (errorcode_t::success != test) {
                    _records.set_returncode(test);
                    record->release();
                    __leave2;
                }
            }
            _records.add(record, upref);
            if (upref) {
                record->release();
            }
        }
    }
    __finally2 {}
    return *this;
}

tls_records& tls_records::operator<<(tls_record* record) {
    add(record);
    return *this;
}

return_t tls_records::for_each(std::function<return_t(tls_record*)> func) { return _records.for_each(func); }

tls_record* tls_records::getat(size_t index, bool upref) { return _records.getat(index, upref); }

tls_record* tls_records::operator[](size_t index) { return _records[index]; }

bool tls_records::empty() const { return _records.empty(); }

size_t tls_records::size() const { return _records.size(); }

void tls_records::clear() { _records.clear(); }

return_t tls_records::get_returncode() const { return _records.get_returncode(); }

return_t tls_records::set_returncode(return_t ret) { return _records.set_returncode(ret); }

}  // namespace net
}  // namespace hotplace
