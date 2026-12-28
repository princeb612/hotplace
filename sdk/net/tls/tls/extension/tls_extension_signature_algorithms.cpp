/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_signature_algorithms.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/crypto/advisor/crypto_advisor.hpp>
#include <hotplace/sdk/io/basic/payload.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_signature_algorithms.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>
#include <hotplace/sdk/net/tls/tls/tls.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

/**
 * RFC 8446 4.2.3.  Signature Algorithms
 * tls_extension_type_t::signature_algorithms
 * https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml
 */

constexpr char constexpr_algorithms[] = "algorithms";
constexpr char constexpr_algorithm[] = "algorithm";

tls_extension_signature_algorithms::tls_extension_signature_algorithms(tls_handshake* handshake) : tls_extension(tls_extension_type_t::signature_algorithms, handshake) {}

tls_extension_signature_algorithms::~tls_extension_signature_algorithms() {}

return_t tls_extension_signature_algorithms::do_postprocess(tls_direction_t dir) {
    return_t ret = errorcode_t::success;
    auto handshake = get_handshake();
    auto session = handshake->get_session();
    auto& protection = session->get_tls_protection();
    auto& protection_context = protection.get_protection_context();

    switch (handshake->get_type()) {
        case tls_handshake_type_t::client_hello: {
            protection_context.clear_signature_algorithms();
            protection_context.clear_certificate_signature_algorithms();
            protection_context.clear_certificate_request_signature_algorithms();
            protection_context.clear_certificate_request_certificate_signature_algorithms();
            for (const auto& alg : _algorithms) {
                protection_context.add_signature_algorithm(alg);
            }
        } break;
        case tls_handshake_type_t::certificate_request: {
            protection_context.clear_certificate_request_signature_algorithms();
            for (const auto& alg : _algorithms) {
                protection_context.add_certificate_request_signature_algorithm(alg);
            }
        } break;
        default: {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::unsupported_extension);
            ret = errorcode_t::bad_format;
        } break;
    }
    return ret;
}

return_t tls_extension_signature_algorithms::do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    __try2 {
        _algorithms.clear();
        binary_t algorithms;
        uint16 vector_len = 0;
        uint16 count = 0;

        {
            payload pl;
            pl << new payload_member(uint16(0), true, constexpr_algorithms)  //
               << new payload_member(binary_t(), constexpr_algorithm);
            pl.set_reference_value(constexpr_algorithm, constexpr_algorithms);
            ret = pl.read(stream, endpos_extension(), pos);
            if (errorcode_t::success != ret) {
                auto session = get_handshake()->get_session();
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                ret = errorcode_t::bad_format;
                __leave2;
            }

            vector_len = pl.t_value_of<uint16>(constexpr_algorithms);
            pl.get_binary(constexpr_algorithm, algorithms);
            if (vector_len < 2 || (vector_len & 1) || vector_len != algorithms.size() || pos != endpos_extension()) {
                auto session = get_handshake()->get_session();
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                ret = errorcode_t::bad_format;
                __leave2;
            }

            count = vector_len >> 1;
            for (auto i = 0; i < count; i++) {
                auto alg = t_binary_to_integer<uint16>(&algorithms[i << 1], sizeof(uint16));
                t_enum_type<tls_sigscheme_t> etalg(alg);
                add(etalg);
            }
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_extension, [&](basic_stream& dbs) -> void {
                auto advisor = crypto_advisor::get_instance();

                dbs.println("   > %s (%i ent.)", constexpr_algorithms, count);
                int i = 0;
                for (const auto& alg : _algorithms) {
                    std::string name;
                    auto hint = advisor->hintof_sigscheme(alg);
                    if (hint) {
                        name = hint->name;
                    }
                    dbs.println("     [%02i] 0x%04x %s", i++, alg, name.c_str());
                }
            });
        }
#endif
    }
    __finally2 {}
    return ret;
}

return_t tls_extension_signature_algorithms::do_write_body(tls_direction_t dir, binary_t& bin) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (_algorithms.empty() || _algorithms.size() > 0x7fff) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        uint16 cbsize_algorithms = 0;
        binary_t bin_algorithms;
        {
            for (const auto& alg : _algorithms) {
                binary_append(bin_algorithms, alg, hton16);
            }
            cbsize_algorithms = t_narrow_cast(bin_algorithms.size());
        }
        {
            payload pl;
            pl << new payload_member(cbsize_algorithms, true, constexpr_algorithms)  //
               << new payload_member(bin_algorithms, constexpr_algorithm);
            ret = pl.write(bin);
            if (errorcode_t::success != ret) {
                __leave2;
            }
        }
    }
    __finally2 {}
    return ret;
}

tls_extension_signature_algorithms& tls_extension_signature_algorithms::add(tls_sigscheme_t code) {
    _algorithms.push_back(code);
    return *this;
}

tls_extension_signature_algorithms& tls_extension_signature_algorithms::add(const std::string& name) {
    auto advisor = crypto_advisor::get_instance();
    auto hint = advisor->hintof_sigscheme(name);
    if (hint) {
        add(hint->scheme);
    }
    return *this;
}

const std::list<tls_sigscheme_t>& tls_extension_signature_algorithms::get_algorithms() const { return _algorithms; }

void tls_extension_signature_algorithms::clear() { _algorithms.clear(); }

}  // namespace net
}  // namespace hotplace
