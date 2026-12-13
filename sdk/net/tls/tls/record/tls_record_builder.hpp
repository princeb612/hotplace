/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_record_builder.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *          Fluent factory for selecting and constructing the concrete TLS/DTLS record
 *          class from a session, content type, direction, and protection/encapsulation
 *          options.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_RECORD_TLSRECORDBUILDER__
#define __HOTPLACE_SDK_NET_TLS_TLS_RECORD_TLSRECORDBUILDER__

#include <hotplace/sdk/net/tls/tls/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Select and construct the concrete record implementation for a wire content type.
 * @details The selected class depends on the session protocol/version. With `construct`
 *          enabled, TLS 1.3 handshake and alert content is wrapped in application_data
 *          when the selected direction is protected (or `set_protected(true)` forces
 *          that choice). DTLS 1.3 unified-header records are selected from their header bits.
 * @example
 *          // read
 *          size_t pos = 0;
 *          while (pos < size) {
 *              uint8 content_type = stream[pos];
 *              tls_record_builder builder;
 *              auto record = builder.set(session).set(static_cast<tls_content_type_t>(content_type)).build();
 *              if (record) {
 *                  ret = record->read(from_server, stream, size, pos);
 *                  record->release();
 *              }
 *          }
 */
class HOTPLACE_NET_API tls_record_builder {
   public:
    /** Create a builder with no session, content type, or construction options selected. */
    tls_record_builder();

    /** Select the session used to create the record. */
    tls_record_builder& set(tls_session* session);
    /** Select the outer record content type. */
    tls_record_builder& set(tls_content_type_t type);
    /**
     * @brief Select the wire direction used to inspect directional protection state.
     * @remarks get directional record-protection state from session
     *          TLS 1.2 activates it at ChangeCipherSpec. TLS 1.3 ignores compatibility CCS:
     *          early data activates the client direction after ClientHello; handshake protection activates after ServerHello.
     *          auto apply_protection = session->get_session_info(dir).apply_protection();
     *          if (is_kindof_tls1_3 && apply_protection) {
     *              // new tls_record_application_data
     *          } else {
     *              // new tls_record_handshake or new tls_record_alert
     *          }
     * @example
     *          auto record = builder.set(session).set(tls_content_type_t::handshake).set(from_client).construct().build()
     *          auto record = builder.set(session).set(tls_content_type_t::alert).set(from_client).construct().build()
     */
    tls_record_builder& set(tls_direction_t dir);
    /**
     * @brief Enable or disable construction/encapsulation behavior.
     * @details When enabled, protected TLS 1.3 handshake and alert content is built as
     *          an application_data record containing the inner content.
     * @remarks
     *          | spec    | activation point                   | record                          | handshake                  |
     *          | TLS 1.3 | after ClientHello (early_data)     | new tls_record_application_data | client early traffic       |
     *          | TLS 1.3 | after ServerHello                  | new tls_record_application_data | handshake traffic          |
     *          | TLS 1.3 | before ServerHello (no early_data) | new tls_record_handshake        | unprotected                |
     *          | TLS 1.2 | after CCS                          | new tls_record_handshake        | protected                  |
     *          | TLS 1.2 | before CCS                         | new tls_record_handshake        | unprotected                |
     *
     * @example
     *          // change_cipher_spec here
     *
     *          tls_record_builder builder;
     *          auto record = builder.set(session).set(tls_content_type_t::handshake).set(from_client).construct().build();
     *          if (record) {
     *              *record << new tls_handshake_finished(session);
     *              record->write(dir, bin);
     *              record->release();
     *          }
     */
    tls_record_builder& construct(bool flag = true);
    /**
     * @brief Force protected TLS 1.3 encapsulation when selecting a record wrapper.
     * @details This option affects record construction only; it does not activate or
     *          change the session's cryptographic protection state. Setting it to false
     *          does not disable protection already active in the selected session direction.
     * @example
     *          builder  //
     *              .set(dir)
     *              .construct()
     *              .add(&records, tls_content_type_t::change_cipher_spec, session)
     *              .set_protected(true)
     *              .add(&records, tls_content_type_t::handshake, session,  //
     *                   [&](tls_record* record) -> return_t {
     *                       record->add(tls_handshake_type_t::finished, session);
     *                       return errorcode_t::success;
     *                   });
     */
    tls_record_builder& set_protected(bool protect);
    /**
     * @brief Build a record and append it to a `tls_records` collection.
     * @details If `func` is supplied, it initializes the newly created record before it
     *          is appended. A failed initializer causes the temporary record to be released.
     * @param[in] records - (tls_records*)
     * @param[in] type - (tls_content_type_t)
     * @param[in] session - (tls_session*)
     * @param[in] func - (std::function<return_t(tls_record*)> optional)
     * @example
     *          tls_record_builder builder;
     *          tls_records records;
     *                  builder                                                  //
     *                      .add(&records, tls_content_type_t::handshake, session,  //
     *                           [&](tls_record* record) -> return_t {
     *                               return_t ret = errorcode_t::success;
     *                               tls_handshake* handshake = nullptr;
     *                               ret = construct_server_hello(&handshake, session, nullptr, _minspec, _maxspec);
     *                               if (errorcode_t::success == ret) {
     *                                   *record << handshake;
     *                               }
     *                               return ret;
     *                           });
     */
    tls_record_builder& add(tls_records* records, tls_content_type_t type, tls_session* session, std::function<return_t(tls_record*)> func = nullptr);

    /** Build the selected concrete record; the caller owns the returned reference. */
    tls_record* build();
    /** Build a record for the supplied type/session and optionally initialize it with `func`. */
    tls_record* build(tls_content_type_t type, tls_session* session, std::function<return_t(tls_record*)> func = nullptr);

    /** Return the currently selected session (borrowed pointer). */
    tls_session* get_session() const;
    /** Return the currently selected content type. */
    tls_content_type_t get_type() const;
    /** Return the currently selected wire direction. */
    tls_direction_t get_direction() const;
    /** True when TLS 1.3 inner-content encapsulation is requested. */
    bool is_construct() const;
    /** Return the explicit protection override used during record selection. */
    bool is_protected() const;
    /** Return the first construction or initializer error recorded by the builder. */
    return_t get_returncode() const;
    /** Clear the stored builder error so the builder can be reused. */
    tls_record_builder& clear_returncode();

   private:
    tls_session* _session;
    tls_content_type_t _type;
    tls_direction_t _dir;
    bool _construct;
    bool _protected;
    return_t _returncode;
};

}  // namespace net
}  // namespace hotplace

#endif
