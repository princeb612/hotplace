/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file testcase_server_socket_adapter.cpp
 * @desc Server socket Adapter scheme registration and reference ownership.
 */

#include <hotplace/test/testcase/net/sample.hpp>

class server_socket_adapter_test_adapter : public server_socket_adapter {
   public:
    server_socket_adapter_test_adapter() : server_socket_adapter() {}
};

void testcase_server_socket_adapter() {
    _test_case.begin("server socket adapter");

    server_socket_adapter_test_adapter* adapter = new server_socket_adapter_test_adapter;
    return_t startup = adapter->startup(socket_scheme_tcp, "", "", "", 0);
    server_socket* first = nullptr;
    server_socket* second = nullptr;
    return_t duplicate = errorcode_t::unexpected;
    bool valid = (errorcode_t::success == startup);

    if (errorcode_t::success == startup) {
        first = adapter->get_server_socket(socket_scheme_tcp);
        duplicate = adapter->startup(socket_scheme_tcp, "", "", "", 0);
        second = adapter->get_server_socket(socket_scheme_tcp);
        valid = valid && (nullptr != first) && (errorcode_t::already_exist == duplicate) && (first == second);
    }

    return_t shutdown = adapter->shutdown(socket_scheme_tcp);
    valid = valid && (errorcode_t::success == shutdown);
    adapter->release();

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "duplicate scheme startup is rejected and leaves the original Adapter-owned socket registered");

    server_socket_adapter_test_adapter* adapter_with_live_scheme = new server_socket_adapter_test_adapter;
    return_t live_startup = adapter_with_live_scheme->startup(socket_scheme_tcp, "", "", "", 0);
    server_socket* retained_socket = nullptr;
    int retained_references = 0;
    int references_after_adapter_release = 0;
    bool destructor_releases_registered_socket = (errorcode_t::success == live_startup);
    if (errorcode_t::success == live_startup) {
        retained_socket = adapter_with_live_scheme->get_server_socket(socket_scheme_tcp);
        if (retained_socket) {
            retained_references = retained_socket->addref();
            adapter_with_live_scheme->release();
            references_after_adapter_release = retained_socket->addref();
            destructor_releases_registered_socket = (2 == retained_references) && (2 == references_after_adapter_release);
            for (int i = 0; i < references_after_adapter_release; ++i) {
                retained_socket->release();
            }
        } else {
            destructor_releases_registered_socket = false;
            adapter_with_live_scheme->release();
        }
    } else {
        adapter_with_live_scheme->release();
    }
    _test_case.test(destructor_releases_registered_socket ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "Adapter destruction releases map-owned socket references when shutdown was not called");
}
