/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_mlfq.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/test/testcase/io/sample.hpp>

const int _test_loop = 100;
const int _bucket = 10;
int _test_count = 0;
semaphore _test_signal;
semaphore _test_sleep;
typedef std::multimap<int, int> SAMPLE_MAP;
SAMPLE_MAP _data_map;

critical_section lock;

class test_scenario {
   public:
    test_scenario() {
        __producer_threads.set(1, producer_scenario, producer_signal, this);
        __consumer_threads.set(1, consumer_scenario, consumer_signal, this);
        __producer_threads.set_tag("producer_threads");
        __consumer_threads.set_tag("consumer_threads");
    }

    ~test_scenario() {}

    void make_scenario();
    void stop_scenario();

   protected:
    static return_t producer_scenario(void*);
    static return_t consumer_scenario(void*);
    static return_t producer_signal(void*);
    static return_t consumer_signal(void*);

    signalwait_threads __producer_threads;
    signalwait_threads __consumer_threads;
    semaphore __producer_signal;
    semaphore __consumer_signal;

    t_mlfq<int, mlfq_nonshared_binder<int>> __mfq;
};

void test_scenario::make_scenario() {
    __producer_threads.create();
    __consumer_threads.create();
}

void test_scenario::stop_scenario() {
    __producer_threads.signal_and_wait_all();
    __consumer_threads.signal_and_wait_all();
}

return_t test_scenario::producer_scenario(void* parameter) {
    srand(t_narrow_cast(time(nullptr)));
    test_scenario* obj = (test_scenario*)parameter;
    int i = 0;
    for (i = 0; i < _test_loop; i++) {
        return_t wait = obj->__producer_signal.wait(1);
        if (errorcode_t::success == wait) {
            break;
        }

        int pri = (uint32)rand() % _bucket;
        obj->__mfq.post(pri, new int(i));
        _logger->writeln("post %d %d", pri, i);
        fflush(stdout);

        _data_map.emplace(pri, i);

        _test_sleep.wait(1);
    }
    return 0;
}

return_t test_scenario::consumer_scenario(void* parameter) {
    test_scenario* obj = (test_scenario*)parameter;

    while (true) {
        return_t wait = obj->__consumer_signal.wait(1);
        if (errorcode_t::success == wait) {
            break;
        }

        return_t ret = errorcode_t::success;
        int pri = 0;
        int* data = nullptr;
        ret = obj->__mfq.get(&pri, &data, 1);
        if (errorcode_t::success == ret) {
            _logger->writeln("get  %d %d", pri, *data);
            fflush(stdout);

            delete data;

            if (_test_loop == ++_test_count) {
                _test_signal.signal();
            }
        }

        _test_sleep.wait(3); /* data variation */
    }
    return 0;
}

return_t test_scenario::producer_signal(void* parameter) {
    test_scenario* obj = (test_scenario*)parameter;

    obj->__producer_signal.signal();
    return 0;
}

return_t test_scenario::consumer_signal(void* parameter) {
    test_scenario* obj = (test_scenario*)parameter;

    obj->__consumer_signal.signal();
    return 0;
}

return_t scenario(void*) {
    return_t ret = errorcode_t::success;
    test_scenario test;

    test.make_scenario();

    _test_signal.wait(-1);

    test.stop_scenario();

    _test_case.test(ret, __FUNCTION__, "run");
    return ret;
}

void confirm() {
    int i = 0;

    for (i = 0; i < _bucket; i++) {
        SAMPLE_MAP::iterator iter_lower;
        SAMPLE_MAP::iterator iter_upper;
        SAMPLE_MAP::iterator iter;
        iter_lower = _data_map.lower_bound(i);
        iter_upper = _data_map.upper_bound(i);
        _logger->write("[%d] =>", i);
        for (iter = iter_lower; iter != iter_upper; iter++) {
            _logger->write("%3d ", iter->second);
        }
        _logger->writeln("");
    }
    fflush(stdout);
}

static return_t test_mlfq_reference_ownership();

void test_mlfq() {
    _test_case.begin("mlfq");
    test_mlfq_reference_ownership();

    thread thread1(scenario, nullptr);

    thread1.start();

    _logger->writeln("waiting");
    thread1.wait(-1);
    _logger->writeln("terminating");

    confirm();
}

/*
 * Deterministic reference-ownership checks for the shared MLFQ binder.
 * The probe starts with one caller-owned reference. Every successful post
 * must add one queue reference, and dequeue/cancel/clear must release or
 * transfer every queue reference exactly once.
 */
class mlfq_reference_probe {
   public:
    mlfq_reference_probe(int& refcount, bool& destroyed) : _refcount(refcount), _destroyed(destroyed) {
        _refcount = 1;  // caller-owned reference
        _destroyed = false;
    }

    ~mlfq_reference_probe() { _destroyed = true; }

    int addref() { return ++_refcount; }

    int release() {
        int ret = --_refcount;
        if (0 == ret) {
            delete this;
        }
        return ret;
    }

   private:
    int& _refcount;
    bool& _destroyed;
};

static return_t test_mlfq_reference_ownership() {
    return_t ret = errorcode_t::success;

    // One post followed by one dequeue transfers and releases one queue reference.
    {
        int refcount = 0;
        bool destroyed = false;
        mlfq_reference_probe* probe = new mlfq_reference_probe(refcount, destroyed);
        t_mlfq<mlfq_reference_probe> queue;
        return_t post_ret = queue.post(0, probe);

        int priority = 0;
        mlfq_reference_probe* item = nullptr;
        return_t get_ret = queue.get(&priority, &item, 0);
        bool valid = (errorcode_t::success == post_ret) && (errorcode_t::success == get_ret) && (probe == item) && (2 == refcount);
        if (item) {
            item->release();
        }
        if (queue.size()) {
            queue.clear(nullptr);
        }
        valid = valid && (1 == refcount);
        while (refcount > 1) {
            probe->release();
        }
        if (1 == refcount) {
            probe->release();
        }
        valid = valid && destroyed;
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "single post/dequeue");
        if (false == valid) {
            ret = errorcode_t::invalid_parameter;
        }
    }

    // Two queue entries for the same object must carry two independent references.
    {
        int refcount = 0;
        bool destroyed = false;
        mlfq_reference_probe* probe = new mlfq_reference_probe(refcount, destroyed);
        t_mlfq<mlfq_reference_probe> queue;
        return_t post_ret1 = queue.post(0, probe);
        return_t post_ret2 = queue.post(0, probe);

        int priority = 0;
        mlfq_reference_probe* item = nullptr;
        bool valid = (errorcode_t::success == post_ret1) && (errorcode_t::success == post_ret2) && (3 == refcount);
        for (int i = 0; i < 2; ++i) {
            item = nullptr;
            return_t get_ret = queue.get(&priority, &item, 0);
            valid = valid && (errorcode_t::success == get_ret) && (probe == item);
            if (item) {
                item->release();
            }
        }
        if (queue.size()) {
            queue.clear(nullptr);
        }
        valid = valid && (1 == refcount);
        if (refcount > 1) {
            while (refcount > 1) {
                probe->release();
            }
        }
        if (1 == refcount) {
            probe->release();
        }
        valid = valid && destroyed;
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "duplicate post/dequeue");
        if (false == valid) {
            ret = errorcode_t::invalid_parameter;
        }
    }

    // cancel() invalidates all queued entries for the object; each post reference must be released.
    {
        int refcount = 0;
        bool destroyed = false;
        mlfq_reference_probe* probe = new mlfq_reference_probe(refcount, destroyed);
        t_mlfq<mlfq_reference_probe> queue;
        return_t post_ret1 = queue.post(0, probe);
        return_t post_ret2 = queue.post(0, probe);
        return_t cancel_ret = queue.cancel(probe, nullptr);

        int priority = 0;
        mlfq_reference_probe* item = nullptr;
        bool valid = (errorcode_t::success == post_ret1) && (errorcode_t::success == post_ret2) && (errorcode_t::success == cancel_ret) && (1 == refcount);
        for (int i = 0; i < 2; ++i) {
            item = nullptr;
            return_t get_ret = queue.get(&priority, &item, 0);
            valid = valid && (errorcode_t::canceled == get_ret) && (nullptr == item);
        }
        if (queue.size()) {
            queue.clear(nullptr);
        }
        valid = valid && (1 == refcount) && (0 == queue.size());
        if (refcount > 1) {
            while (refcount > 1) {
                probe->release();
            }
        }
        if (1 == refcount) {
            probe->release();
        }
        valid = valid && destroyed;
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "duplicate post/cancel");
        if (false == valid) {
            ret = errorcode_t::invalid_parameter;
        }
    }

    // Reposting the same pointer after cancellation must not reactivate stale queue entries.
    {
        int refcount = 0;
        bool destroyed = false;
        mlfq_reference_probe* probe = new mlfq_reference_probe(refcount, destroyed);
        t_mlfq<mlfq_reference_probe> queue;
        return_t post_ret1 = queue.post(0, probe);
        return_t post_ret2 = queue.post(0, probe);
        return_t cancel_ret = queue.cancel(probe, nullptr);
        return_t post_ret3 = queue.post(0, probe);

        int priority = 0;
        mlfq_reference_probe* item = nullptr;
        bool valid = (errorcode_t::success == post_ret1) && (errorcode_t::success == post_ret2) && (errorcode_t::success == cancel_ret) &&
                     (errorcode_t::success == post_ret3) && (2 == refcount);
        for (int i = 0; i < 2; ++i) {
            item = nullptr;
            return_t get_ret = queue.get(&priority, &item, 0);
            valid = valid && (errorcode_t::canceled == get_ret) && (nullptr == item);
        }
        item = nullptr;
        return_t get_ret = queue.get(&priority, &item, 0);
        valid = valid && (errorcode_t::success == get_ret) && (probe == item);
        if (item) {
            item->release();
        }
        valid = valid && (1 == refcount) && (0 == queue.size());
        if (1 == refcount) {
            probe->release();
        }
        valid = valid && destroyed;
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "cancel then repost");
        if (false == valid) {
            ret = errorcode_t::invalid_parameter;
        }
    }

    // clear() must release one reference for every queued entry, including duplicate pointers.
    {
        int refcount = 0;
        bool destroyed = false;
        mlfq_reference_probe* probe = new mlfq_reference_probe(refcount, destroyed);
        t_mlfq<mlfq_reference_probe> queue;
        return_t post_ret1 = queue.post(0, probe);
        return_t post_ret2 = queue.post(0, probe);
        return_t clear_ret = queue.clear(nullptr);

        bool valid =
            (errorcode_t::success == post_ret1) && (errorcode_t::success == post_ret2) && (errorcode_t::success == clear_ret) && (1 == refcount) && (0 == queue.size());
        if (refcount > 1) {
            while (refcount > 1) {
                probe->release();
            }
        }
        if (1 == refcount) {
            probe->release();
        }
        valid = valid && destroyed;
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "duplicate post/clear");
        if (false == valid) {
            ret = errorcode_t::invalid_parameter;
        }
    }

    return ret;
}

void testcase_mlfq() { test_mlfq(); }
