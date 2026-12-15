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

#include <hotplace/sdk/base/system/shared_instance.hpp>
#include <hotplace/sdk/net/types.hpp>
#include <map>

namespace hotplace {
class basic_stream;
namespace net {

/** Progress states returned by a network_protocol stream parser. */
enum protocol_state_t {
    invalid = 0,        /* unknown state */
    ident,              /* iskindof returns IDENT */
    header,             /* header complete; body pending, not a complete message */
    data,               /* data complete */
    complete,           /* all data complete */
    complete_close,     /* complete message; close the connection after its response */
    forged,             /* forgery */
    crash,              /* reserved */
    large,              /* constraints */
    expectation_failed, /* protocol expectation cannot be satisfied; send a final rejection */
};

/** Per-connection extension supplied by a concrete protocol implementation. */
class network_protocol_session {
   public:
    virtual ~network_protocol_session() {}
    /** Receive a parser progress event for this connection. */
    virtual void on_state(protocol_state_t state) = 0;
    /** Transfer protocol-generated control bytes and the requested close action. */
    virtual return_t take_control_output(basic_stream* output, bool* close_after_write) = 0;
};

/** Constraint identifiers configured on a network_protocol implementation. */
enum protocol_constraints_t {
    protocol_packet_size = 0,
    protocol_constraints_the_end,
};

/**
 * @brief Base interface for an incremental network-protocol interpreter.
 * @details is_kind_of() identifies a protocol from the bytes currently available;
 *          read_stream() consumes buffered input and reports parser progress. A concrete
 *          protocol may create a per-connection session extension for protocol-owned state
 *          and opaque control output. Concrete interpreters supply protocol_id().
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
     * @brief Consume buffered bytes and report parser progress and the next required size.
     * @param[in] stream - (IBufferStream*)
     * @param[in] request_size - (size_t*)
     * @param[out] state - (protocol_state_t*)
     * @param[out] priority - (int* optional)
     */
    virtual return_t read_stream(basic_stream* stream, size_t* request_size, protocol_state_t* state, int* priority = nullptr);
    /**
     * @brief Create per-connection protocol state.
     * @return An owned protocol session extension, or nullptr when no extension is needed.
     */
    virtual network_protocol_session* create_session() const;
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

class HOTPLACE_NET_API network_protocol_group {
   public:
    network_protocol_group();
    virtual ~network_protocol_group();

    /**
     * @brief   add protocol
     * @param[in] protocol - (network_protocol*) add protocol and increase reference counter
     * @return  error code (see error.hpp)
     */
    virtual return_t add(network_protocol* protocol);
    /**
     * @brief   operator <<
     * @param[in] protocol - (network_protocol*)
     * @remarks
     *          add method replacement wo checking return code
     */
    virtual network_protocol_group& operator<<(network_protocol* protocol);
    /**
     * @brief   find
     * @param[in] protocol_id - (const std::string&)
     * @param[out] ptr_protocol - (network_protocol**) referenced, call release
     * @param[out] ptr_protocol - (network_protocol**) Receives the matching protocol, or null when not found.
     * @return  error code (see error.hpp)
     */
    virtual return_t find(const std::string& protocol_id, network_protocol** ptr_protocol);
    /**
     * @brief   operator[protocol_id]
     * @example
     *          network_protocol* protocol = protocol_group["http"];
     *          if (nullptr != protocol)
     *          {
     *              //...
     *              protocol->release(); // decrease reference counter
     *          }
     */
    virtual network_protocol* operator[](const std::string& protocol_id);
    /**
     * @brief   remove protocol
     * @param[in] protocol - (network_protocol*) remove protocol and decrease reference counter
     * @return  error code (see error.hpp)
     */
    virtual return_t remove(network_protocol* protocol);
    /**
     * @brief   remove all protocols
     * @return  error code (see error.hpp)
     */
    virtual return_t clear();
    /**
     * @brief is protocol absent
     */
    virtual bool empty();

    /**
     * @brief   Find the first registered protocol that recognizes the supplied bytes.
     * @param[in] stream - (void*)
     * @param[in] stream_size - (size_t)
     * @param[out] ptr_protocol - (network_protocol**) referenced, use release to free (important)
     * @return  error code (see error.hpp)
     * @remarks
     *          if input stream is too short, return errorcode_t::more_data
     */
    virtual return_t is_kind_of(void* stream, size_t stream_size, network_protocol** ptr_protocol);

    /**
     * @brief   increase reference counter
     */
    int addref();
    /**
     * @brief   decrease reference counter. if reference counter 0, delete object.
     */
    int release();

   protected:
   private:
    t_shared_reference<network_protocol_group> _shared;

    typedef std::map<std::string, network_protocol*> protocol_map_t;

    critical_section _lock;
    protocol_map_t _protocols;
};

}  // namespace net
}  // namespace hotplace

#endif
