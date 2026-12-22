/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   sample.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Umbrella header for the Network testcase target. It exposes the
 *         shared testcase framework and declares the groups dispatched by
 *         sample.cpp, including Session lifetime, Protocol input, output,
 *         Server lifecycle, HTTP/1.1 integration, and platform-specific
 *         IOCP / epoll regressions.
 *
 * Revision History
 * Date         Name                Description
 */
#ifndef __HOTPLACE_TEST_TESTCASE_NET__
#define __HOTPLACE_TEST_TESTCASE_NET__

#include <hotplace/test/test.hpp>

struct OPTION : public CMDLINEOPTION {
    std::string url;
    int mode;
    int connect;

    OPTION() : CMDLINEOPTION(), url("https://localhost:9000/"), mode(0), connect(0) {}
};

extern t_shared_instance<t_cmdline_t<OPTION>> _cmdline;

// hpack
extern t_shared_instance<hpack_encoder> encoder;
void dump_hpack_session_routine(const char* stream, size_t size);

// http
struct testvector_http_t {
    tls_direction_t dir;
    const char* desc;
    const char* frame;
};
extern const testvector_http_t testvector_h2frame[];
extern const size_t sizeof_testvector_h2;

// qpack
void dump_qpack_session_routine(const char* stream, size_t size);
void test_expect(binary_t& bin, const char* expect, const char* func, const char* text, ...);
void test_dump(binary_t& bin, const char* text, ...);

// ipaddr
void testcase_acl();

// network session lifetime
void testcase_network_session_lifetime();
void testcase_network_session_protocol();
void testcase_network_session_send();
void testcase_network_server_lifecycle();
void testcase_network_session_iocp_lifetime();
void testcase_network_epoll_fd_reuse();

// HPACK

void testcase_huffman();
void testcase_rfc7541();
void testcase_testvector_hpack();

// HTTP
void testcase_http();
void testcase_http1_message_framing();
void testcase_http1_message_semantics();
void testcase_http1_client_server_loopback();
void testcase_http2_frame();
void testcase_testvector_http2();

// QPACK

void testcase_capacity();
void testcase_qpack_stream();
void testcase_rfc9204();

#endif
