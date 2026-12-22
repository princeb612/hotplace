/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   network_protocol.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Protocol-identification and incremental stream-reading interfaces used
 *         by network_server to dispatch incoming connections to protocol handlers.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_SERVER_NETWORKPROTOCOL__
#define __HOTPLACE_SDK_NET_SERVER_NETWORKPROTOCOL__

#include <hotplace/sdk/base/stream/types.hpp>
#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/base/system/shared_instance.hpp>
#include <hotplace/sdk/net/types.hpp>
#include <list>
#include <vector>

namespace hotplace {
namespace net {

/**
 * Progress states returned by a network_protocol stream parser.
 * Incomplete states retain all input bytes; complete consumes exactly consumed_size bytes.
 */
enum protocol_state_t {
    invalid = 0, /* parser did not establish a state */
    ident,       /* protocol recognized */
    header,      /* header parsed; message remains incomplete */
    data,        /* message data remains incomplete */
    complete,    /* one complete message; consumed_size is its exact byte length */
    forged,      /* malformed input; queued bytes are discarded */
    crash,       /* parser failure state; queued bytes are discarded */
    large,       /* configured size constraint exceeded; queued bytes are discarded */
};

/**
 * Per-invocation Protocol parse outcome.
 * The result is caller-owned and never stored on the shared Protocol definition.
 */
struct network_protocol_parse_result_t {
    size_t consumed_size;
    protocol_state_t state;
    int priority;
    bool header_ready;
    bool stop_after_message;

    network_protocol_parse_result_t() : consumed_size(0), state(protocol_state_t::invalid), priority(0), header_ready(false), stop_after_message(false) {}
};

/** Constraint identifiers configured on a network_protocol implementation. */
enum protocol_constraints_t {
    protocol_packet_size = 0,
    protocol_constraints_the_end,
};

class network_session_data;
class network_protocol;

/**
 * Opaque Send/control items owned by the transport Session's ordered Send path.
 * Payload bytes are opaque to the Network transport.
 */
enum network_protocol_send_kind_t {
    protocol_send_data = 0,
    protocol_send_close_after_flush,
    protocol_send_abort,
    /* Legacy output-named enumerators retained for source compatibility. */
    protocol_output_data = protocol_send_data,
    protocol_output_close_after_flush = protocol_send_close_after_flush,
    protocol_output_abort = protocol_send_abort,
};

using network_protocol_output_kind_t = network_protocol_send_kind_t;

struct network_protocol_send_t {
    network_protocol_send_kind_t kind;
    std::vector<byte_t> data;

    network_protocol_send_t() : kind(protocol_send_data) {}
};

using network_protocol_output_t = network_protocol_send_t;

/**
 * @brief Standalone collection for subordinate Network Session data.
 * @details Child-data ownership and lifetime are independent of the shared Protocol
 *          definition and its stateless parser interface.
 */
class HOTPLACE_NET_API network_protocol_session {
   public:
    network_protocol_session();
    virtual ~network_protocol_session();

    /** Transfer ownership of data on success. */
    virtual return_t add_session_data(network_session_data* data);
    /** Detach and destroy the exact data object after releasing the collection lock. */
    virtual return_t remove_session_data(network_session_data* data);
    /** Destroy all child data objects. */
    virtual return_t clear_session_data();

   protected:
   private:
    typedef std::vector<network_session_data*> session_data_list_t;
    critical_section _lock;
    session_data_list_t* _session_data;
};

/**
 * @brief Shared, stateless base interface for an incremental network-protocol interpreter.
 * @details Registered Protocol definitions are shared across Network Sessions.
 *          is_kind_of() classifies the currently accumulated input, and read_stream()
 *          derives progress from that input on every call. Implementations must not
 *          retain per-connection parser cursors or progress on the Protocol object.
 *          Concrete interpreters supply protocol_id().
 * @example
 *          if (protocol->use_alpn()) {
 *              ret = protocol->is_kind_of(buffer, available);
 *          }
 */
class HOTPLACE_NET_API network_protocol {
   public:
    network_protocol();
    virtual ~network_protocol();

    /**
     * @brief Identify whether the supplied bytes belong to this protocol.
     * @param[in] stream - (void*)
     * @param[in] stream_size - (size_t)
     * @return  errorcode_t::success
     *          errorcode_t::not_supported (if error, do not return errorcode_t::success)
     */
    virtual return_t is_kind_of(void* stream, size_t stream_size) const;
    /**
     * @brief Consume buffered bytes and report parser progress.
     * @param[in] stream - accumulated input bytes
     * @param[out] consumed_size - exact byte prefix consumed when state is complete; zero otherwise
     * @param[out] state - parser progress; incomplete states retain all input
     * @param[out] priority - optional scheduling priority for the next retained input
     */
    virtual return_t read_stream(basic_stream* stream, size_t* consumed_size, protocol_state_t* state, int* priority = nullptr);
    /** Stateless parse-result entry point; the default adapts the legacy size/state/priority parameters. */
    virtual return_t read_stream(basic_stream* stream, network_protocol_parse_result_t* result);
    /**
     * @brief   Set or retrieve a protocol-specific input constraint.
     */
    virtual return_t set_constraints(protocol_constraints_t id, size_t value);
    virtual size_t get_constraints(protocol_constraints_t id) const;

    /**
     * @brief   Return the stable protocol identifier used for registration and lookup.
     */
    virtual const char* protocol_id() const = 0;
    /**
     *  bool is_h3 = false;
     *  if (protocol->use_alpn()) {
     *      is_h3 = protocol->is_kind_of(stream, size);  // compare [0x2, 'h', '3']
     *  }
     */
    bool use_alpn() const;

    int addref();
    int release();

   protected:
   private:
    t_shared_reference<network_protocol> _shared;
    std::vector<size_t> _constraints;
};

}  // namespace net
}  // namespace hotplace

#endif
