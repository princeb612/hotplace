/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   trial_dtls_server_socket.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/nostd/exception.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/net/basic/trial/tls_composer.hpp>
#include <hotplace/sdk/net/basic/trial/trial_dtls_server_socket.hpp>
#include <hotplace/sdk/net/tls/tls/record/dtls13_ciphertext.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_alert.hpp>
#include <hotplace/sdk/net/tls/tls/record/tls_record_application_data.hpp>
#include <hotplace/sdk/net/tls/tls/tls.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

trial_dtls_server_socket::trial_dtls_server_socket(tls_version_t minspec, tls_version_t maxspec)
    : naive_udp_server_socket(), _minspec(minspec), _maxspec(maxspec), _lightweight_session(false) {}

trial_dtls_server_socket::~trial_dtls_server_socket() {}

void trial_dtls_server_socket::set_lightweight_session(bool enabled) { _lightweight_session = enabled; }

return_t trial_dtls_server_socket::dtls_open(socket_context_t** handle, socket_t fd) {
    return_t ret = errorcode_t::success;
    socket_context_t* context = nullptr;

    __try2 {
        if (nullptr == handle || INVALID_SOCKET == fd) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        context = new socket_context_t;

        auto session = new tls_session(session_type_t::dtls);
        if (_lightweight_session) {
            session->get_keyvalue().set(session_conf_lightweight_session, 1);
        }
        context->fd = fd;
        context->handle.session = session;
        context->flags = 0;

        *handle = context;
    }
    __finally2 {
        if (errorcode_t::success != ret) {
            close(context);
        }
    }
    return ret;
}

return_t trial_dtls_server_socket::dtls_handshake(netsession_t* sess) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == sess) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto handle = sess->netsock.event_handle;
        auto session = handle->handle.session;
        auto composer = session->get_tls_composer();
        composer->set_minver(_minspec);
        composer->set_maxver(_maxspec);

        auto lambda_send = [this](tls_session* session, binary_t& bin) -> return_t {
            netsession_t* nsess = (netsession_t*)(session->get_hook_param());
            const auto& sa = nsess->netsock.cli_addr;
            auto ctx = nsess->netsock.event_handle;
#if defined DEBUG
            if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
                trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_handshake, [&](basic_stream& dbs) -> void {
                    std::string address;
                    sockaddr_string(sa, address);
                    dbs.println("send %i %s", ctx->fd, address.c_str());
                    dump_memory(bin, &dbs, 16, 3, 0, dump_notrunc);
                });
            }
#endif
            size_t sent = 0;
            return naive_udp_server_socket::sendto(ctx, (char*)bin.data(), bin.size(), &sent, (sockaddr*)&sa, sizeof(sa));
        };
        auto lambda = [&lambda_send](tls_session* session, uint32 status) -> return_t {
            return session->get_tls_composer()->session_status_changed(status, from_server, 1000, lambda_send);
        };

        session->set_hook_change_session_status(lambda);
        session->set_hook_param(sess);
    }
    __finally2 {}
    return ret;
}

return_t trial_dtls_server_socket::recvfrom(socket_context_t* handle, int mode, char* ptr_data, size_t size_data, size_t* cbread, struct sockaddr* addr,
                                            socklen_t* addrlen) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == handle || nullptr == ptr_data) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
#if defined __linux
        if (nullptr == cbread) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
#endif
        socklen_t len = *addrlen;

        if (read_socket_recv & mode) {
            ret = naive_udp_server_socket::recvfrom(handle, mode, ptr_data, size_data, cbread, addr, addrlen);
            if (errorcode_t::success != ret) {
                __leave2;
            }
        }

        auto session = handle->handle.session;

        size_t ptr_size = 0;
#if defined __linux__
        ptr_size = *cbread;
#elif defined _WIN32 || defined _WIN64
        ptr_size = size_data;
#endif
        if (read_bio_write & mode) {
            // iocp & epoll, handshake, alert
            ret = session->get_secure_prosumer()->produce(session, from_client, (byte_t*)ptr_data, ptr_size, addr, addrlen);
        }
        if (read_ssl_read & mode) {
            // iocp & epoll, application_data
            ret = session->get_secure_prosumer()->consume(socket_type(), 0, ptr_data, size_data, cbread, addr, &len);
        }
    }
    __finally2 {}
    return ret;
}

return_t trial_dtls_server_socket::sendto(socket_context_t* handle, const char* ptr_data, size_t size_data, size_t* cbsent, const struct sockaddr* addr,
                                          socklen_t addrlen) {
    return_t ret = errorcode_t::success;

    __try2 {
        auto session = handle->handle.session;
        auto tlsver = session->get_tls_protection().get_tls_version();

        binary_t bin;
        tls_direction_t dir = from_server;

        if (dtls1_3 == tlsver) {
            dtls13_ciphertext record(tls_content_type_t::application_data, session);
            record.get_records().add(new tls_record_application_data(session, (byte_t*)ptr_data, size_data));
            record.write(dir, bin);
        } else {
            tls_record_application_data record(session);
            record.get_records().add(new tls_record_application_data(session, (byte_t*)ptr_data, size_data));
            record.write(dir, bin);
        }

        if (bin.empty()) {
            // do nothing
        } else {
            size_t sent = 0;
            naive_udp_server_socket::sendto(handle, (char*)bin.data(), bin.size(), &sent, addr, addrlen);
        }
    }
    __finally2 {}
    return ret;
}

bool trial_dtls_server_socket::support_tls() const { return true; }

uint32 trial_dtls_server_socket::get_scheme() const { return socket_scheme_dtls | socket_scheme_trial | socket_scheme_server; }

}  // namespace net
}  // namespace hotplace
