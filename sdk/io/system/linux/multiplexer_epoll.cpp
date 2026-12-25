/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   multiplexer_epoll.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 *
 *
 * references
 * https://man7.org/linux/man-pages/man2/epoll_create.2.html
 *  epoll_create    linux 2.6.8, glibc 2.3.2
 *  epoll_create1   linux 2.6.27, glibc 2.9
 */

#include <stdint.h>
#include <sys/epoll.h>
#include <unistd.h>

#include <condition_variable>
#include <hotplace/sdk/base/nostd/memory.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/io/system/multiplexer.hpp>
#include <map>

namespace hotplace {
namespace io {

#define MULTIPLEXER_EPOLL_CONTEXT_SIGNATURE 0x20151030
// support Minum OS - Fedora Core 4
#ifndef EPOLLRDHUP
#define EPOLLRDHUP 0
#endif

typedef struct _multiplexer_epoll_registration_t {
    handle_t eventsource;
    void* data;  // non-owning identity; compared during unbind, never dereferenced
    size_t dispatch_count;
    bool retired;
} multiplexer_epoll_registration_t;

typedef struct _multiplexer_epoll_context_t : public multiplexer_context_t {
    uint32 signature;
    handle_t epoll_fd;
    int concurrent;
    struct epoll_event* events;
    multiplexer_controller_context_t* handle_controller;
    critical_section lifecycle_lock;
    bool operation_admission_open;
    multiplexer_lifecycle_state_t lifecycle_state;
    size_t outstanding_operations;
    size_t active_event_loops;
    critical_section registration_lock;
    critical_section callback_dispatch_lock;
    std::condition_variable_any registration_changed;

    uint64_t next_registration_id;
    std::map<uint64_t, multiplexer_epoll_registration_t> registrations;
    std::map<handle_t, uint64_t> registration_by_fd;

    _multiplexer_epoll_context_t()
        : signature(0),
          epoll_fd(-1),
          concurrent(0),
          events(nullptr),
          handle_controller(nullptr),
          operation_admission_open(true),
          lifecycle_state(multiplexer_lifecycle_created),
          outstanding_operations(0),
          active_event_loops(0),
          next_registration_id(1) {}
} multiplexer_epoll_context_t;

multiplexer_epoll::multiplexer_epoll() {}

multiplexer_epoll::~multiplexer_epoll() {}

return_t multiplexer_epoll::open(multiplexer_context_t** handle, size_t concurrent) {
    return_t ret = errorcode_t::success;
    handle_t epollfd = -1;
    struct epoll_event* events = nullptr;
    multiplexer_controller_context_t* handle_controller = nullptr;
    multiplexer_controller controller;

    __try2 {
        ret = controller.open(&handle_controller);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        events = (struct epoll_event*)malloc(sizeof(struct epoll_event) * concurrent);
        if (nullptr == events) {
            ret = errorcode_t::out_of_memory;
            __leave2;
        }

        epollfd = epoll_create(concurrent);
        if (epollfd < 0) {
            ret = errno;
            __leave2;
        }

        auto context = custom::make_unique<multiplexer_epoll_context_t>();

        context->signature = MULTIPLEXER_EPOLL_CONTEXT_SIGNATURE;
        context->epoll_fd = epollfd;
        context->events = events;
        context->concurrent = concurrent;
        context->handle_controller = handle_controller;

        *handle = context.get();

        context.release();
#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_internal)) {
            trace_debug_event(trace_category_t::trace_category_internal, trace_event_t::trace_event_multiplexer,
                              [&](basic_stream& dbs) -> void { dbs.println("epoll handle %i created", epollfd); });
        }
#endif
    }
    __finally2 {
        if (errorcode_t::success != ret) {
            if (nullptr != events) {
                free(events);
            }
            if (-1 != epollfd) {
                ::close(epollfd);
            }
        }
    }

    return ret;
}

void multiplexer_epoll::release_operation_lease(multiplexer_context_t* handle) {
    multiplexer_epoll_context_t* context = static_cast<multiplexer_epoll_context_t*>(handle);
    if (nullptr == context) return;
    critical_section_guard guard(context->lifecycle_lock);
    if (context->outstanding_operations) --context->outstanding_operations;
    if ((0 == context->outstanding_operations) && (0 == context->active_event_loops)) {
        context->lifecycle_state = multiplexer_lifecycle_stopped;
    } else if ((0 == context->outstanding_operations) && (context->active_event_loops > 0) && (multiplexer_lifecycle_draining == context->lifecycle_state)) {
        context->lifecycle_state = multiplexer_lifecycle_stopping;
    }
}

return_t multiplexer_epoll::acquire_operation(multiplexer_context_t* handle, multiplexer_operation_lease* lease) {
    if ((nullptr == handle) || (nullptr == lease) || lease->valid()) return errorcode_t::invalid_parameter;
    multiplexer_epoll_context_t* context = static_cast<multiplexer_epoll_context_t*>(handle);
    if (MULTIPLEXER_EPOLL_CONTEXT_SIGNATURE != context->signature) return errorcode_t::invalid_context;
    critical_section_guard guard(context->lifecycle_lock);
    if (false == context->operation_admission_open) return errorcode_t::invalid_context;
    ++context->outstanding_operations;
    context->lifecycle_state = multiplexer_lifecycle_running;
    lease->acquire(handle, &multiplexer_epoll::release_operation_lease);
    return errorcode_t::success;
}

return_t multiplexer_epoll::request_shutdown(multiplexer_context_t* handle) {
    if (nullptr == handle) return errorcode_t::invalid_parameter;
    multiplexer_epoll_context_t* context = static_cast<multiplexer_epoll_context_t*>(handle);
    if (MULTIPLEXER_EPOLL_CONTEXT_SIGNATURE != context->signature) return errorcode_t::invalid_context;
    critical_section_guard lifecycle_guard(context->lifecycle_lock);
    context->operation_admission_open = false;
    if ((multiplexer_lifecycle_draining != context->lifecycle_state) && (multiplexer_lifecycle_stopping != context->lifecycle_state) &&
        (multiplexer_lifecycle_stopped != context->lifecycle_state) && (multiplexer_lifecycle_closed != context->lifecycle_state)) {
        context->lifecycle_state = multiplexer_lifecycle_quiescing;
    }
    return errorcode_t::success;
}

return_t multiplexer_epoll::close(multiplexer_context_t* handle) {
    return_t ret = errorcode_t::success;
    multiplexer_epoll_context_t* context = (multiplexer_epoll_context_t*)handle;
    multiplexer_controller controller;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (MULTIPLEXER_EPOLL_CONTEXT_SIGNATURE != context->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        bool busy = false;
        {
            critical_section_guard guard(context->lifecycle_lock);
            context->operation_admission_open = false;
            busy = (0 != context->outstanding_operations) || (0 != context->active_event_loops);
            context->lifecycle_state =
                busy ? (context->active_event_loops ? multiplexer_lifecycle_stopping : multiplexer_lifecycle_draining) : multiplexer_lifecycle_stopped;
        }
        if (busy) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }
        event_loop_break(handle);
        ret = controller.close(context->handle_controller);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        ::close(context->epoll_fd);
        free(context->events);

        context->signature = 0;
        {
            critical_section_guard lifecycle_guard(context->lifecycle_lock);
            context->lifecycle_state = multiplexer_lifecycle_closed;
        }
        delete context;
    }
    __finally2 {}

    return ret;
}

return_t multiplexer_epoll::bind(multiplexer_context_t* handle, handle_t eventsource, void* data) {
    return_t ret = errorcode_t::success;
    multiplexer_epoll_context_t* context = (multiplexer_epoll_context_t*)handle;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (MULTIPLEXER_EPOLL_CONTEXT_SIGNATURE != context->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        /*
         * bind() may wait for an admitted callback to release a retired
         * registration. Keep the Multiplexer Context alive during that wait,
         * while allowing request_shutdown() to close new-operation admission.
         */
        multiplexer_operation_lease bind_lease;
        ret = acquire_operation(handle, &bind_lease);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        /*
         * A retired registration may still have an admitted callback. Wait
         * without lifecycle_lock so that another callback can finish work that
         * itself needs bind() before releasing its dispatch pin.
         */
        auto has_pending_dispatch = [&]() -> bool {
            for (const auto& item : context->registrations) {
                if ((item.second.eventsource == eventsource) && item.second.retired && (item.second.dispatch_count > 0)) {
                    return true;
                }
            }
            return false;
        };

        bool bind_completed = false;
        while (false == bind_completed) {
            {
                critical_section_guard registration_guard(context->registration_lock);
                context->registration_changed.wait(registration_guard, [&]() -> bool { return false == has_pending_dispatch(); });
            }

            critical_section_guard lifecycle_guard(context->lifecycle_lock);
            if (false == context->operation_admission_open) {
                ret = errorcode_t::invalid_context;
                bind_completed = true;
            } else {
                critical_section_guard registration_guard(context->registration_lock);
                if (has_pending_dispatch()) {
                    /* A concurrent unbind retired a new dispatch while locks changed. Retry outside lifecycle_lock. */
                } else {
                    uint64_t registration_id = context->next_registration_id++;
                    while ((0 == registration_id) || (context->registrations.end() != context->registrations.find(registration_id))) {
                        registration_id = context->next_registration_id++;
                    }

                    struct epoll_event ev;
                    memset(&ev, 0, sizeof(ev));
                    ev.events = EPOLLIN | EPOLLHUP | EPOLLRDHUP;
                    ev.data.u64 = registration_id;
                    int ret_epoll_ctl = epoll_ctl(context->epoll_fd, EPOLL_CTL_ADD, eventsource, &ev);
                    if (ret_epoll_ctl < 0) {
                        ret = errno;
                    } else {
                        /*
                         * A successful ADD for a reused descriptor replaces any stale userspace
                         * registration for the previous open file description. Events already
                         * copied into an epoll_wait batch retain the old registration_id and
                         * will therefore be discarded by event_loop_run().
                         */
                        auto previous = context->registration_by_fd.find(eventsource);
                        if (previous != context->registration_by_fd.end()) {
                            context->registrations.erase(previous->second);
                            context->registration_by_fd.erase(previous);
                        }
                        multiplexer_epoll_registration_t registration = {eventsource, data, 0, false};
                        context->registrations.emplace(registration_id, registration);
                        context->registration_by_fd.emplace(eventsource, registration_id);
                    }
                    bind_completed = true;
                }
            }
        }
        if (errorcode_t::success != ret) {
            __leave2;
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_internal)) {
            trace_debug_event(trace_category_t::trace_category_internal, trace_event_t::trace_event_multiplexer,
                              [&](basic_stream& dbs) -> void { dbs.println("epoll handle %i bind %i", context->epoll_fd, eventsource); });
        }
#endif
    }
    __finally2 {}

    return ret;
}

return_t multiplexer_epoll::unbind(multiplexer_context_t* handle, handle_t eventsource, void* data) {
    return_t ret = errorcode_t::success;
    multiplexer_epoll_context_t* context = (multiplexer_epoll_context_t*)handle;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (MULTIPLEXER_EPOLL_CONTEXT_SIGNATURE != context->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        /*
         * Serialize external unbind with admitted callbacks. The recursive
         * dispatch lock still permits a callback to unbind its own registration.
         */
        critical_section_guard callback_guard(context->callback_dispatch_lock);
        critical_section_guard guard(context->registration_lock);
        auto previous = context->registration_by_fd.find(eventsource);
        if (previous != context->registration_by_fd.end()) {
            auto registration = context->registrations.find(previous->second);
            if ((nullptr != data) && ((registration == context->registrations.end()) || (data != registration->second.data))) {
                ret = errorcode_t::invalid_context;
                __leave2;
            }

            /*
             * Invalidate lookup immediately, but retain the registration record
             * while a callback already admitted for this token is still using
             * its descriptor. bind() waits for that dispatch before reusing fd.
             */
            if (registration != context->registrations.end()) {
                registration->second.retired = true;
                if (0 == registration->second.dispatch_count) {
                    context->registrations.erase(registration);
                }
            }
            context->registration_by_fd.erase(previous);
        }

        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        int ret_epoll_ctl = epoll_ctl(context->epoll_fd, EPOLL_CTL_DEL, eventsource, &ev);
        if (ret_epoll_ctl < 0) {
            ret = errno;
            __leave2;
        }
#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_internal)) {
            trace_debug_event(trace_category_t::trace_category_internal, trace_event_t::trace_event_multiplexer,
                              [&](basic_stream& dbs) -> void { dbs.println("epoll handle %i unbind %i", context->epoll_fd, eventsource); });
        }
#endif
    }
    __finally2 {}

    return ret;
}

return_t multiplexer_epoll::set_write_interest(multiplexer_context_t* handle, handle_t eventsource, void* data, bool enabled) {
    return_t ret = errorcode_t::success;
    multiplexer_epoll_context_t* context = (multiplexer_epoll_context_t*)handle;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (MULTIPLEXER_EPOLL_CONTEXT_SIGNATURE != context->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        critical_section_guard guard(context->registration_lock);
        auto current = context->registration_by_fd.find(eventsource);
        if (current == context->registration_by_fd.end()) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }
        auto registration = context->registrations.find(current->second);
        if ((registration == context->registrations.end()) || (registration->second.data != data)) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.events = EPOLLIN | EPOLLHUP | EPOLLRDHUP;
        if (enabled) {
            ev.events |= EPOLLOUT;
        }
        ev.data.u64 = current->second;
        if (epoll_ctl(context->epoll_fd, EPOLL_CTL_MOD, eventsource, &ev) < 0) {
            ret = errno;
            __leave2;
        }
    }
    __finally2 {}

    return ret;
}

return_t multiplexer_epoll::event_loop_run(multiplexer_context_t* handle, TYPE_CALLBACK_HANDLEREXV event_callback_routine, void* parameter) {
    return_t ret = errorcode_t::success;
    multiplexer_epoll_context_t* context = (multiplexer_epoll_context_t*)handle;
    arch_t token_handle = 0;
    multiplexer_controller controller;
    bool event_loop_counted = false;
    bool controller_registered = false;
    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (MULTIPLEXER_EPOLL_CONTEXT_SIGNATURE != context->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }
        {
            critical_section_guard guard(context->lifecycle_lock);
            if (false == context->operation_admission_open) {
                ret = errorcode_t::invalid_context;
                __leave2;
            }
            ++context->active_event_loops;
            context->lifecycle_state = multiplexer_lifecycle_running;
            event_loop_counted = true;
        }
        ret = controller.event_loop_new(context->handle_controller, &token_handle);
        if (errorcode_t::success != ret) {
            __leave2;
        }
        controller_registered = true;

        while (true) {
            bool ret_event_loop_test_broken = controller.event_loop_test_broken(context->handle_controller, token_handle);
            if (true == ret_event_loop_test_broken) {
                break;
            }

            int ret_epoll_wait = epoll_wait(context->epoll_fd, context->events, context->concurrent, 10);  // 10ms
            if (0 == ret_epoll_wait) {
                continue;
            }
            if (ret_epoll_wait < 0) {
                if (EINTR == errno) {
                    continue;
                } else {
                    ret = errno;
                    break;
                }
            }

            for (int i = 0; i < ret_epoll_wait; i++) {
                const uint64_t registration_id = context->events[i].data.u64;
                /*
                 * Acquire callback serialization before admitting a registration
                 * dispatch. A second Producer therefore cannot leave a pending
                 * dispatch pin behind a callback that self-unbinds and rebinds
                 * the same descriptor.
                 */
                critical_section_guard callback_guard(context->callback_dispatch_lock);
                handle_t eventsource = (handle_t)-1;
                bool dispatch_admitted = false;
                {
                    critical_section_guard registration_guard(context->registration_lock);
                    auto registration = context->registrations.find(registration_id);
                    if (registration != context->registrations.end() && (false == registration->second.retired)) {
                        ++registration->second.dispatch_count;
                        eventsource = registration->second.eventsource;
                        dispatch_admitted = true;
                    }
                }
                if (false == dispatch_admitted) {
                    /* The event belongs to an unbound or replaced descriptor registration. */
                    continue;
                }

                /*
                 * The dispatch pin protects a self-unbound registration, while
                 * registration_lock is deliberately not held during user code.
                 * Session Send paths can therefore update EPOLLOUT without
                 * reversing the registration / Send lock order.
                 */
                CALLBACK_CONTROL callback_control = CONTINUE_CONTROL;
                void* data_vector[4] = {nullptr};
                data_vector[0] = handle;
                data_vector[1] = (void*)(arch_t)eventsource;

                if (context->events[i].events & EPOLLIN) {
                    // Report readiness only; Network Server owns socket-role interpretation.
                    event_callback_routine(multiplexer_event_type_t::mux_read, 2, data_vector, &callback_control, parameter);
                }
                if (context->events[i].events & EPOLLOUT) {
                    event_callback_routine(multiplexer_event_type_t::mux_write, 2, data_vector, &callback_control, parameter);
                }
                if (context->events[i].events & (EPOLLHUP | EPOLLRDHUP | EPOLLERR)) {
                    event_callback_routine(multiplexer_event_type_t::mux_disconnect, 2, data_vector, &callback_control, parameter);
                }

                {
                    critical_section_guard registration_guard(context->registration_lock);
                    auto registration = context->registrations.find(registration_id);
                    if (registration != context->registrations.end()) {
                        if (registration->second.dispatch_count > 0) {
                            --registration->second.dispatch_count;
                        }
                        if (registration->second.retired && (0 == registration->second.dispatch_count)) {
                            context->registrations.erase(registration);
                        }
                    }
                    context->registration_changed.notify_all();
                }
            }
        }
    }
    __finally2 {
        if (controller_registered) {
            controller.event_loop_close(context->handle_controller, token_handle);
        }
        if (event_loop_counted) {
            critical_section_guard guard(context->lifecycle_lock);
            if (context->active_event_loops) --context->active_event_loops;
            if (0 == context->active_event_loops) {
                if (context->outstanding_operations > 0) {
                    context->lifecycle_state = context->operation_admission_open ? multiplexer_lifecycle_running : multiplexer_lifecycle_draining;
                } else {
                    context->lifecycle_state = multiplexer_lifecycle_stopped;
                }
            }
        }
    }
    return ret;
}

return_t multiplexer_epoll::get_lifecycle_state(multiplexer_context_t* handle, multiplexer_lifecycle_state_t* state) {
    if ((nullptr == handle) || (nullptr == state)) return errorcode_t::invalid_parameter;
    multiplexer_epoll_context_t* context = static_cast<multiplexer_epoll_context_t*>(handle);
    if (MULTIPLEXER_EPOLL_CONTEXT_SIGNATURE != context->signature) return errorcode_t::invalid_context;
    critical_section_guard lifecycle_guard(context->lifecycle_lock);
    *state = context->lifecycle_state;
    return errorcode_t::success;
}

return_t multiplexer_epoll::event_loop_break(multiplexer_context_t* handle, arch_t* token_handle) {
    return_t ret = errorcode_t::success;
    multiplexer_epoll_context_t* context = (multiplexer_epoll_context_t*)handle;
    multiplexer_controller controller;

    __try2 {
        if (nullptr == handle || nullptr == token_handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (MULTIPLEXER_EPOLL_CONTEXT_SIGNATURE != context->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        /* signal */
        ret = controller.event_loop_break(context->handle_controller, token_handle);
    }
    __finally2 {}

    return ret;
}

return_t multiplexer_epoll::event_loop_break_concurrent(multiplexer_context_t* handle, size_t concurrent) {
    return_t ret = errorcode_t::success;
    multiplexer_epoll_context_t* context = (multiplexer_epoll_context_t*)handle;
    multiplexer_controller controller;

    __try2 {
        if (nullptr == handle || 0 == concurrent) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (MULTIPLEXER_EPOLL_CONTEXT_SIGNATURE != context->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        /* signal */
        ret = controller.event_loop_break_concurrent(context->handle_controller, concurrent);
    }
    __finally2 {}

    return ret;
}

return_t multiplexer_epoll::post(multiplexer_context_t* handle, uint32 size_vecotor, void* data_vector[]) {
    return_t ret = errorcode_t::success;

    return ret;
}

return_t multiplexer_epoll::setoption(multiplexer_context_t* handle, arch_t optionvalue, size_t size_optionvalue) { return errorcode_t::not_supported; }

multiplexer_type_t multiplexer_epoll::type() const { return mux_type_epoll; }

}  // namespace io
}  // namespace hotplace
