/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_records.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *          Ordered collection and batch I/O for TLS/DTLS records. Supports parsing
 *          concatenated records, serializing a batch through a transport callback, and
 *          delegating DTLS output to the record publisher for datagram-aware delivery.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_RECORD_TLSRECORDS__
#define __HOTPLACE_SDK_NET_TLS_TLS_RECORD_TLSRECORDS__

#include <hotplace/sdk/net/tls/tls/record/tls_record.hpp>
#include <hotplace/sdk/net/tls/tls_container.hpp>
#include <type_traits>
#include <utility>

namespace hotplace {
namespace net {

/**
 * @brief Ordered collection of TLS/DTLS records with batch read/write helpers.
 * @details Records retain their own session references. Stream TLS writes serialize
 *          records in collection order before invoking the transport callback; DTLS
 *          writes are delegated to the session's datagram record publisher. The collection
 *          uses the generic TLS container's reference-management policy and retains the first
 *          insertion/initializer failure until clear() resets the collection.
 */
class HOTPLACE_NET_API tls_records {
   public:
    tls_records();

    /** Parse consecutive records from a byte stream, appending each successfully read record. */
    return_t read(tls_session* session, tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    /** Parse all records contained in `bin`, starting at offset zero. */
    return_t read(tls_session* session, tls_direction_t dir, const binary_t& bin);
    /** Serialize the batch and pass it to a void-returning transport callback. */
    return_t write(tls_session* session, tls_direction_t dir, std::function<void(tls_session*, binary_t& bin)> func);
    /** Serialize the batch and propagate the transport callback's result. */
    return_t write(tls_session* session, tls_direction_t dir, std::function<return_t(tls_session*, binary_t& bin)> func);
    template <typename F>
    auto write(tls_session* session, tls_direction_t dir, F&& func) ->
        typename std::enable_if<std::is_same<decltype(func(std::declval<tls_session*>(), std::declval<binary_t&>())), return_t>::value, return_t>::type {
        return write(session, dir, std::function<return_t(tls_session*, binary_t&)>(std::forward<F>(func)));
    }

    /** Append an existing record; optionally acquire an additional reference. */
    return_t add(tls_record* record, bool upref = false);
    /** Build and append a record of `type`, optionally initializing it with `func`. */
    tls_records& add(tls_content_type_t type, tls_session* session, std::function<return_t(tls_record*)> func = nullptr, bool upref = false);
    /** Append a record and return this collection for chained construction. */
    tls_records& operator<<(tls_record* record);
    /** Visit records in insertion order and stop when the callback returns an error. */
    return_t for_each(std::function<return_t(tls_record*)> func);
    /** Return the indexed record, optionally acquiring a reference for the caller. */
    tls_record* getat(size_t index, bool upref = false);
    /** Return the indexed record without acquiring an additional reference. */
    tls_record* operator[](size_t index);
    /** True when the collection contains no records. */
    bool empty() const;
    /** Return the number of records in insertion order. */
    size_t size() const;
    /** Remove all records and release the references held by the collection. */
    void clear();
    /** Return the first insertion or initializer failure, or success. */
    return_t get_returncode() const;
    /** Retain the first non-success result until clear() resets the collection. */
    return_t set_returncode(return_t ret);

   protected:
   private:
    t_tls_container<tls_record*, tls_content_type_t> _records;
};

}  // namespace net
}  // namespace hotplace

#endif
