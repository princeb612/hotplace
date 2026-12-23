/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   multiplexer_controller.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/nostd/memory.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/base/system/thread.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/io/system/multiplexer.hpp>
#include <map>

namespace hotplace {
namespace io {

#define MULTIPLEXER_EVENT_LOOP_CONTROLLER_CONTEXT_SIGNATURE 0x20151208

typedef std::map<arch_t, uint32> multiplexer_event_loop_controler_map_t;

typedef struct _multiplexer_event_loop_controller_context_t : public multiplexer_controller_context_t {
    uint32 signature;
    critical_section lock;
    multiplexer_event_loop_controler_map_t control;
    size_t pending_breaks;
    bool closing;
} multiplexer_event_loop_controller_context_t;

multiplexer_controller::multiplexer_controller() {}

multiplexer_controller::~multiplexer_controller() {}

return_t multiplexer_controller::open(multiplexer_controller_context_t** handle) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto context = custom::make_unique<multiplexer_event_loop_controller_context_t>();
        context->signature = MULTIPLEXER_EVENT_LOOP_CONTROLLER_CONTEXT_SIGNATURE;
        context->pending_breaks = 0;
        context->closing = false;

        *handle = context.get();

        context.release();
    }
    __finally2 {}

    return ret;
}

return_t multiplexer_controller::close(multiplexer_controller_context_t* handle) {
    return_t ret = errorcode_t::success;
    multiplexer_event_loop_controller_context_t* context = static_cast<multiplexer_event_loop_controller_context_t*>(handle);

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (MULTIPLEXER_EVENT_LOOP_CONTROLLER_CONTEXT_SIGNATURE != context->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        {
            critical_section_guard guard(context->lock);
            if (false == context->control.empty()) {
                ret = errorcode_t::invalid_context;
                __leave2;
            }
            context->closing = true;
        }

        context->signature = 0;
        delete context;
    }
    __finally2 {}

    return ret;
}

return_t multiplexer_controller::event_loop_new(multiplexer_controller_context_t* handle, arch_t* token_handle) {
    return_t ret = errorcode_t::success;
    multiplexer_event_loop_controller_context_t* context = static_cast<multiplexer_event_loop_controller_context_t*>(handle);

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (MULTIPLEXER_EVENT_LOOP_CONTROLLER_CONTEXT_SIGNATURE != context->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        arch_t tid = get_thread_id();

        critical_section_guard guard(context->lock);
        if (context->closing) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        uint32 run_state = (context->pending_breaks ? 0 : 1);
        auto pib = context->control.emplace(tid, run_state);
        if (false == pib.second) {
            ret = errorcode_t::already_exist;
        } else if (context->pending_breaks) {
            --context->pending_breaks;
        }

        if (nullptr != token_handle) {
            *token_handle = tid;
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_internal)) {
            trace_debug_event(trace_category_t::trace_category_internal, trace_event_t::trace_event_multiplexer,
                              [&](basic_stream& dbs) -> void { dbs.println("- event_loop_new tid %08x", tid); });
        }
#endif
    }
    __finally2 {}
    return ret;
}

return_t multiplexer_controller::event_loop_break(multiplexer_controller_context_t* handle, arch_t* token_handle) {
    return_t ret = errorcode_t::success;
    multiplexer_event_loop_controller_context_t* context = static_cast<multiplexer_event_loop_controller_context_t*>(handle);

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (MULTIPLEXER_EVENT_LOOP_CONTROLLER_CONTEXT_SIGNATURE != context->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        /* signal */

        critical_section_guard guard(context->lock);

        if (nullptr == token_handle) {
            for (auto& pair : context->control) {
                pair.second = 0;
            }
        } else {
            auto iter = context->control.find(*token_handle);
            if (context->control.end() != iter) {
                iter->second = 0;
            }
        }
    }
    __finally2 {}
    return ret;
}

return_t multiplexer_controller::event_loop_break_concurrent(multiplexer_controller_context_t* handle, size_t concurrent) {
    return_t ret = errorcode_t::success;
    multiplexer_event_loop_controller_context_t* context = static_cast<multiplexer_event_loop_controller_context_t*>(handle);

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (MULTIPLEXER_EVENT_LOOP_CONTROLLER_CONTEXT_SIGNATURE != context->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        /* signal */

        size_t fulfilled = 0;
        critical_section_guard guard(context->lock);

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_internal)) {
            trace_debug_event(trace_category_t::trace_category_internal, trace_event_t::trace_event_multiplexer,
                              [&](basic_stream& dbs) -> void { dbs.println("- event_loop_break_concurrent : break %zi/%zi", concurrent, context->control.size()); });
        }
#endif

        /*
         * Count already-broken registrations first. A repeated stop request
         * is already satisfied by those event loops and must not stop another
         * active loop merely because its registration is still present.
         */
        for (auto& pair : context->control) {
            if (fulfilled >= concurrent) {
                break;
            }
            if (0 == pair.second) {
                ++fulfilled;
            }
        }

        /*
         * Stop only as many still-running registrations as are needed to
         * satisfy the requested concurrency. event_loop_run() may not have
         * registered all workers yet, so unmatched requests are retained.
         */
        for (auto& pair : context->control) {
            if (fulfilled >= concurrent) {
                break;
            }
            if (pair.second) {
                pair.second = 0;
                ++fulfilled;
            }
        }

        if (fulfilled < concurrent) {
            context->pending_breaks += concurrent - fulfilled;
        }
    }
    __finally2 {}
    return ret;
}

bool multiplexer_controller::event_loop_test_broken(multiplexer_controller_context_t* handle, arch_t token_handle) {
    bool ret_value = false;
    // return_t ret = errorcode_t::success;
    multiplexer_event_loop_controller_context_t* context = static_cast<multiplexer_event_loop_controller_context_t*>(handle);

    __try2 {
        critical_section_guard guard(context->lock);
        auto iter = context->control.find(token_handle);
        if (context->control.end() != iter) {
            if (0 == iter->second) {
                ret_value = true;
#if defined DEBUG
                if (istraceable(trace_category_t::trace_category_internal)) {
                    trace_debug_event(trace_category_t::trace_category_internal, trace_event_t::trace_event_multiplexer,
                                      [&](basic_stream& dbs) -> void { dbs.println("- event_loop_test_broken : broken detected"); });
                }
#endif
            }
        } else {
            ret_value = true;
        }
    }
    __finally2 {}

    return ret_value;
}

return_t multiplexer_controller::event_loop_close(multiplexer_controller_context_t* handle, arch_t token_handle) {
    return_t ret = errorcode_t::success;
    multiplexer_event_loop_controller_context_t* context = static_cast<multiplexer_event_loop_controller_context_t*>(handle);

    __try2 {
        critical_section_guard guard(context->lock);
        auto iter = context->control.find(token_handle);
        if (context->control.end() != iter) {
            context->control.erase(iter);
        }
    }
    __finally2 {}

    return ret;
}

}  // namespace io
}  // namespace hotplace
