/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   thread.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/system/linux/thread.hpp>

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
    : _tid(0), _callback(callback), _param(param), _callback_result(errorcode_t::success), _callback_result_ready(false) {}

thread::~thread() { join(); }

void* thread::thread_routine(void* param) {
    thread* this_ptr = static_cast<thread*>(param);

    return_t result = this_ptr->thread_routine_implementation();
    this_ptr->_callback_result = result;
    this_ptr->_callback_result_ready = true;

    pthread_exit(nullptr);

    return nullptr;
}

return_t thread::thread_routine_implementation() { return _callback(_param); }

return_t thread::start() {
    return_t ret = errorcode_t::success;
    int ret_value = 0;

    if (0 == _tid) {
        _callback_result = errorcode_t::success;
        _callback_result_ready = false;
        if (thread_start_test_hook) {
            ret = thread_start_test_hook(thread_start_test_parameter);
            if (errorcode_t::success != ret) {
                return ret;
            }
        }
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_JOINABLE);
        ret_value = pthread_create(&_tid, &attr, thread_routine, this);
        if (0 != ret_value) {
            ret = errorcode_t::failed;
        }
        pthread_attr_destroy(&attr);
    } else {
        ret = errorcode_t::already_assigned;
    }
    return ret;
}

return_t thread::join() {
    return_t ret = errorcode_t::success;
    ret = wait(-1);
    return ret;
}

return_t thread::wait(unsigned msec) {
    return_t ret = errorcode_t::success;
    // int ret_value = 0;

#if __GLIBC_MINOR >= 3
#else
    msec = -1;
#endif

    if (_tid) {
        if ((unsigned)-1 == msec) {
            int rc = pthread_join(_tid, nullptr);
            if (0 == rc) {
                _tid = 0;
            } else {
                ret = get_lasterror(rc);
            }
        } else {
#if __GLIBC_MINOR >= 3
            TIMESPAN span = {
                0,
            };
            struct timespec ts = {
                0,
            };
            datetime_t dt;

            ts.tv_sec += msec / 1000;
            ts.tv_nsec = (msec % 1000) * 1000000;

            dt += span;
            dt.gettimespec(&ts);

            // glibc 2.3.3
            int rc = pthreadid_timedjoin_np(_tid, nullptr, &ts);
            if (0 == rc) {
                _tid = 0;
            } else {
                ret = get_lasterror(rc);
            }
#endif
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
