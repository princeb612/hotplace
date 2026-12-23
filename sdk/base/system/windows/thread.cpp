/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   thread.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/system/windows/thread.hpp>

namespace hotplace {

namespace {
thread_local return_t (*thread_start_test_hook)(void*) = nullptr;
thread_local void* thread_start_test_parameter = nullptr;
}  // namespace

void thread::set_start_test_hook(return_t (*hook)(void*), void* parameter) {
    thread_start_test_hook = hook;
    thread_start_test_parameter = parameter;
}

thread::thread(THREAD_CALLBACK_ROUTINE callback, void* param)
    : _tid(nullptr), _callback(callback), _param(param), _callback_result(errorcode_t::success), _callback_result_ready(false) {}

thread::~thread() { join(); }

DWORD thread::thread_routine(void* param) {
    thread* this_ptr = static_cast<thread*>(param);
    return_t result = this_ptr->thread_routine_implementation();
    this_ptr->_callback_result = result;
    this_ptr->_callback_result_ready = true;
    return 0;
}

return_t thread::thread_routine_implementation() { return _callback(_param); }

return_t thread::start() {
    return_t ret = errorcode_t::success;
    if (0 == _tid) {
        _callback_result = errorcode_t::success;
        _callback_result_ready = false;
        if (thread_start_test_hook) {
            ret = thread_start_test_hook(thread_start_test_parameter);
            if (errorcode_t::success != ret) {
                return ret;
            }
        }
        DWORD id = 0;
        _tid = CreateThread(nullptr, 4096, thread_routine, this, 0, &id);
        if (nullptr == _tid) {
            ret = GetLastError();
        }
    } else {
        ret = errorcode_t::already_assigned;
    }
    return ret;
}

return_t thread::join() {
    return_t ret = errorcode_t::success;
    if (_tid) {
        uint32 wait = WaitForSingleObject(_tid, -1);
        switch (wait) {
            case WAIT_OBJECT_0:
                CloseHandle(_tid);
                _tid = nullptr;
                break;
            case WAIT_TIMEOUT:
                ret = errorcode_t::timeout;
                break;
            case WAIT_FAILED:
                ret = GetLastError();
                break;
            case WAIT_ABANDONED:
                ret = errorcode_t::abandoned;
                break;
        }
    }
    return ret;
}

return_t thread::wait(unsigned msec) {
    return_t ret = errorcode_t::success;
    if (_tid) {
        uint32 wait = WaitForSingleObject(_tid, msec);
        switch (wait) {
            case WAIT_OBJECT_0:
                break;
            case WAIT_TIMEOUT:
                ret = errorcode_t::timeout;
                break;
            case WAIT_FAILED:
                ret = GetLastError();
                break;
            case WAIT_ABANDONED:
                ret = errorcode_t::abandoned;
                break;
        }
    }
    return ret;
}

threadid_t thread::gettid() { return _tid; }

bool thread::get_result(return_t* result) const {
    if ((nullptr == result) || !_callback_result_ready) {
        return false;
    }
    *result = _callback_result;
    return true;
}

}  // namespace hotplace
