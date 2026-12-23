/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_signalwait_threads.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/test/testcase/base/sample.hpp>

t_shared_instance<semaphore> _mutex;

return_t thread_routine(void* param) {
    _test_case.begin("thread");
    _logger->writeln("thread started");

    _logger->writeln("wait for signal");
    _mutex->wait(-1);
    _logger->writeln("caught signal");

    return errorcode_t::success;
}

return_t thread_signal(void* param) {
    _mutex->signal();
    return errorcode_t::success;
}

void test_signalwait_threads() {
    return_t test = errorcode_t::success;

    signalwait_threads threads;

    _mutex.make_share(new semaphore);

    int count = 4;
    threads.set(count, thread_routine, thread_signal, nullptr);
    for (int i = 0; i < count; i++) {
        threads.create();
    }
    _test_case.assert(true, __FUNCTION__, "threads created");
    _test_case.assert((size_t)count == threads.active(), __FUNCTION__, "active workers exclude no live threads");

    test = threads.create();  // fail
    _test_case.assert(errorcode_t::max_reached == test, __FUNCTION__, "test max concurrent threads reached");

    int countdown = 3;
    _logger->writeln("counting %d", countdown);
    msleep(1000 * countdown);

    _test_case.assert(true, __FUNCTION__, "msleep");

    _logger->writeln("send signal");
    threads.join();
    _test_case.assert((size_t)(count - 1) == threads.active(), __FUNCTION__, "one worker exited and was joined");

    _logger->writeln("terminating all threads (running %zi)", threads.running());
    threads.signal_and_wait_all();
    _test_case.assert(0 == threads.running(), __FUNCTION__, "all thread terminated");
}


static return_t signalwait_threads_exit_immediately(void* param) { return errorcode_t::success; }

void test_signalwait_threads_active_excludes_exited() {
    signalwait_threads threads;
    threads.set(1, signalwait_threads_exit_immediately, signalwait_threads::dummy_signal, nullptr);
    return_t ret = threads.create();
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "worker created");

    for (uint32 i = 0; i < 100 && 0 != threads.active(); ++i) {
        msleep(10);
    }
    _test_case.assert(0 == threads.active(), __FUNCTION__, "exited worker is not active");
    _test_case.assert(1 == threads.running(), __FUNCTION__, "exited worker remains joinable");
    threads.signal_and_wait_all();
    _test_case.assert(0 == threads.running(), __FUNCTION__, "exited worker joined");
}



static return_t thread_callback_result(void* param) {
    return errorcode_t::bad_request;
}

void test_thread_callback_result() {
    thread worker(thread_callback_result, nullptr);
    return_t result = errorcode_t::success;

    return_t ret = worker.start();
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "thread started");

    ret = worker.join();
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "native thread joined");
    _test_case.assert(worker.get_result(&result), __FUNCTION__, "callback result available after join");
    _test_case.assert(errorcode_t::bad_request == result, __FUNCTION__, "callback result preserved independently of join result");
}

void testcase_signalwait_threads() {
    test_thread_callback_result();
    test_signalwait_threads();
    test_signalwait_threads_active_excludes_exited();
}
