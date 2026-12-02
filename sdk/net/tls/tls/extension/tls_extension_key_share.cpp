
/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_key_share.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/nostd/enumclass.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/crypto/advisor/crypto_advisor.hpp>
#include <hotplace/sdk/crypto/basic/crypto_keychain.hpp>
#include <hotplace/sdk/crypto/basic/evp_pkey.hpp>
#include <hotplace/sdk/crypto/basic/openssl_pqc.hpp>
#include <hotplace/sdk/io/basic/payload.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_key_share.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_protection.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

constexpr char constexpr_key_share_entry[] = "key share entry";
constexpr char constexpr_len[] = "len";
constexpr char constexpr_group[] = "group";
constexpr char constexpr_pubkey_len[] = "public key len";
constexpr char constexpr_pubkey[] = "public key";

tls_extension_key_share::tls_extension_key_share(tls_handshake* handshake) : tls_extension(tls_extension_type_t::key_share, handshake) {}

tls_extension_key_share::~tls_extension_key_share() {}

return_t tls_extension_key_share::add(tls_group_t group) { return errorcode_t::success; }

return_t tls_extension_key_share::add(const std::string& group) { return errorcode_t::success; }

return_t tls_extension_key_share::add(tls_group_t group, tls_direction_t dir) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto session = get_handshake()->get_session();

        const char* privkid = nullptr;
        const char* pubkid = nullptr;
        if (from_client == dir) {
            privkid = KID_TLS_CLIENTHELLO_KEYSHARE_PRIVATE;
            pubkid = KID_TLS_CLIENTHELLO_KEYSHARE_PUBLIC;
        } else {
            privkid = KID_TLS_SERVERHELLO_KEYSHARE_PRIVATE;
            pubkid = KID_TLS_SERVERHELLO_KEYSHARE_PUBLIC;
        }

        auto& protection = session->get_tls_protection();
        auto& keyshare = protection.get_key();

        crypto_keyexchange keyexchange;
        ret = keyexchange.keygen(group, &keyshare, privkid);
        if (errorcode_t::success != ret) {
            __leave2;
        }
        auto pkey = keyshare.find_group(privkid, group);
        ret = keyshare.add((EVP_PKEY*)pkey, pubkid, true);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        protection.get_protection_context().add_keyshare_group(group);

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_extension, [&](basic_stream& dbs) -> void {
                tls_advisor* tlsadvisor = tls_advisor::get_instance();
                dbs.println(ANSI_ESCAPE "1;32m+ add keypair %s (group %s)" ANSI_ESCAPE "0m", privkid, tlsadvisor->nameof_group(group).c_str());
            });
        }
#endif
    }
    __finally2 {}
    return ret;
}

void tls_extension_key_share::clear() {}

return_t tls_extension_key_share::add(const std::string& group, tls_direction_t dir) {
    return_t ret = errorcode_t::success;
    tls_advisor* tlsadvisor = tls_advisor::get_instance();
    auto code = tlsadvisor->valueof_group(group);
    ret = add(code, dir);
    return ret;
}

return_t tls_extension_key_share::add_pubkey(tls_group_t group, const binary_t& pubkey, const keydesc& desc, tls_direction_t dir) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto session = get_handshake()->get_session();
        if (nullptr == session) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        auto& protection = session->get_tls_protection();
        auto& keyshare = protection.get_key();

        crypto_keyexchange keyexchange;
        ret = keyexchange.keystore(group, &keyshare, desc.get_kid_cstr(), pubkey);
#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_extension, [&](basic_stream& dbs) -> void {
                tls_advisor* tlsadvisor = tls_advisor::get_instance();
                dbs.println(ANSI_ESCAPE "1;32m+ add pub key %s (group %s)" ANSI_ESCAPE "0m", desc.get_kid_cstr(), tlsadvisor->nameof_group(group).c_str());
            });
        }
#endif
    }
    __finally2 {}
    return ret;
}

std::string tls_extension_key_share::get_kid() const { return ""; }

return_t tls_extension_key_share::read_keyshare_entry(const byte_t* stream, size_t limit, size_t& pos, uint16& group, binary_t& pubkey, bool allow_group_only,
                                                      bool& group_only) {
    return_t ret = errorcode_t::success;
    group_only = false;
    pubkey.clear();

    if ((nullptr == stream) || (pos > limit)) {
        return errorcode_t::invalid_parameter;
    }

    // HelloRetryRequest encodes selected_group only; it is not a KeyShareEntry.
    if (allow_group_only && (2 == (limit - pos))) {
        payload pl;
        pl << new payload_member(uint16(0), true, constexpr_group);
        ret = pl.read(stream, limit, pos);
        if (errorcode_t::success == ret) {
            group = pl.t_value_of<uint16>(constexpr_group);
            group_only = true;
        }
        return ret;
    }

    uint16 pubkeylen = 0;
    payload pl;
    pl << new payload_member(uint16(0), true, constexpr_group)       //
       << new payload_member(uint16(0), true, constexpr_pubkey_len)  //
       << new payload_member(binary_t(), constexpr_pubkey);          //
    pl.set_reference_value(constexpr_pubkey, constexpr_pubkey_len);
    ret = pl.read(stream, limit, pos);
    if (errorcode_t::success != ret) {
        return ret;
    }

    group = pl.t_value_of<uint16>(constexpr_group);
    pubkeylen = pl.t_value_of<uint16>(constexpr_pubkey_len);
    pl.get_binary(constexpr_pubkey, pubkey);
    if ((0 == pubkeylen) || (pubkeylen != pubkey.size())) {
        pubkey.clear();
        return errorcode_t::bad_format;
    }

    return ret;
}

return_t tls_extension_key_share::write_keyshare_entry(uint16 group, const binary_t& pubkey, bool include_key_exchange, binary_t& bin) {
    if (include_key_exchange && (pubkey.empty() || (pubkey.size() > 0xffff))) {
        return errorcode_t::invalid_parameter;
    }

    payload pl;
    pl << new payload_member(group, true, constexpr_group);
    if (include_key_exchange) {
        pl << new payload_member(static_cast<uint16>(pubkey.size()), true, constexpr_pubkey_len)  //
           << new payload_member(pubkey, constexpr_pubkey);
    }
    return pl.write(bin);
}

tls_extension_client_key_share::tls_extension_client_key_share(tls_handshake* handshake) : tls_extension_key_share(handshake) {}

tls_extension_client_key_share::~tls_extension_client_key_share() {}

return_t tls_extension_client_key_share::add(tls_group_t group) { return tls_extension_key_share::add(group, from_client); }

return_t tls_extension_client_key_share::add(const std::string& group) { return tls_extension_key_share::add(group, from_client); }

void tls_extension_client_key_share::clear() {
    auto session = get_handshake()->get_session();
    auto& protection = session->get_tls_protection();
    auto& keyshare = protection.get_key();

    keyshare.erase(KID_TLS_CLIENTHELLO_KEYSHARE_PRIVATE);
    keyshare.erase(KID_TLS_CLIENTHELLO_KEYSHARE_PUBLIC);
    protection.get_protection_context().clear_keyshare_groups();
}

return_t tls_extension_client_key_share::do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    __try2 {
        // RFC 8446 4.2.8.  Key Share
        // RFC 8446 4.2.9.  Pre-Shared Key Exchange Modes (psk_dhe_ke)

        // auto advisor = crypto_advisor::get_instance();
        auto session = get_handshake()->get_session();
        auto& protection = session->get_tls_protection();
        size_t limit = endpos_extension();
        uint16 retry_group = t_narrow_cast(session->get_session_info(from_server).get_keyvalue().get(session_key_share_group));
        bool enforce_retry_group =
            (from_client == dir) && (tls_flow_t::hello_retry_request == protection.get_flow()) && (static_cast<uint16>(tls_group_t::unknown) != retry_group);
        size_t key_share_entry_count = 0;
#if defined DEBUG
        uint16 len = 0;
#endif

        //  struct {
        //      NamedGroup group;
        //      opaque key_exchange<1..2^16-1>;
        //  } KeyShareEntry;

        //  struct {
        //      KeyShareEntry client_shares<0..2^16-1>;
        //  } KeyShareClientHello;
        {
            payload pl;
            pl << new payload_member(uint16(0), true, constexpr_len);
            ret = pl.read(stream, limit, pos);
            if (errorcode_t::success != ret) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                session->reset_session_status();
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }

            uint16 vector_len = pl.t_value_of<uint16>(constexpr_len);
            if (vector_len != (limit - pos)) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                session->reset_session_status();
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }
#if defined DEBUG
            len = vector_len;
#endif
        }

        protection.get_protection_context().clear_keyshare_groups();

        while (pos < limit) {
            uint16 group = 0;
            uint16 pubkeylen = 0;
            binary_t pubkey;
            bool group_only = false;

            ret = read_keyshare_entry(stream, limit, pos, group, pubkey, false, group_only);
            if (errorcode_t::success != ret) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                session->reset_session_status();
                ret = errorcode_t::bad_format;
                break;
            }
            pubkeylen = t_narrow_cast(pubkey.size());
            ++key_share_entry_count;
            if (enforce_retry_group && ((1 != key_share_entry_count) || (group != retry_group))) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                session->reset_session_status();
                ret = errorcode_t::handshake_failure;
                break;
            }
            if (0 == pubkeylen) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                session->reset_session_status();
                ret = errorcode_t::bad_format;
                break;
            }

            t_enum_type<tls_group_t> etgroup(group);
            protection.get_protection_context().add_keyshare_group(etgroup);

            add_pubkey(etgroup, pubkey, keydesc(get_kid()), dir);

#if defined DEBUG
            if (istraceable(trace_category_t::trace_category_net)) {
                trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_extension, [&](basic_stream& dbs) -> void {
                    auto tlsadvisor = tls_advisor::get_instance();
                    // auto session = get_handshake()->get_session();
                    dbs.println("   > %s %i(0x%04x)", constexpr_len, len, len);
                    dbs.println("    > %s", constexpr_key_share_entry);
                    dbs.println("     > %s 0x%04x (%s)", constexpr_group, etgroup, tlsadvisor->nameof_group(etgroup).c_str());
                    dbs.println("     > %s %04x(%i)", constexpr_pubkey_len, pubkey.size(), pubkey.size());
                    if (check_trace_level(loglevel_t::loglevel_debug)) {
                        dump_memory(pubkey, &dbs, 16, 7, 0x0, dump_notrunc);
                    }
                    dbs.println("       %s", base16_encode(pubkey).c_str());
                });
            }
#endif
        }

        if (errorcode_t::success != ret) {
            __leave2_trace(ret);
        }

        if (enforce_retry_group && (1 != key_share_entry_count)) {
            session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
            session->reset_session_status();
            ret = errorcode_t::handshake_failure;
            __leave2_trace(ret);
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_extension_client_key_share::do_write_body(tls_direction_t dir, binary_t& bin) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto session = get_handshake()->get_session();
        auto& protection = session->get_tls_protection();
        uint16 group = 0;

        if (tls_flow_t::hello_retry_request == protection.get_flow()) {
            clear();
            group = t_narrow_cast(session->get_session_info(from_server).get_keyvalue().get(session_key_share_group));
            t_enum_type<tls_group_t> etgroup(group);
            ret = add(etgroup);
            if (errorcode_t::success != ret) {
                __leave2_trace(ret);
            }
        }

        auto& tlskey = protection.get_key();
        binary_t bin_keyshare;

        protection.get_protection_context().for_each_keyshare_groups([&](tls_group_t group, bool*) -> void {
            if (errorcode_t::success != ret) {
                return;
            }
            binary_t pubkey;

            crypto_keyexchange keyexchange;
            keyexchange.keyshare(group, &tlskey, KID_TLS_CLIENTHELLO_KEYSHARE_PRIVATE, pubkey);

#if defined DEBUG
            if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
                trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_extension, [&](basic_stream& dbs) -> void {
                    tls_advisor* tlsadvisor = tls_advisor::get_instance();
                    dbs.println("%s", tlsadvisor->nameof_group(group).c_str());
                    dump_memory(pubkey, &dbs, 16, 7, 0x0, dump_notrunc);
                });
            }
#endif
            if (false == pubkey.empty()) {
                ret = write_keyshare_entry(static_cast<uint16>(group), pubkey, true, bin_keyshare);
            }
        });
        if (errorcode_t::success != ret) {
            __leave2_trace(ret);
        }

        binary_t bin_keysharelen;
        binary_append(bin_keysharelen, uint16(bin_keyshare.size()), hton16);
        bin_keyshare.insert(bin_keyshare.begin(), bin_keysharelen.begin(), bin_keysharelen.end());
        bin = std::move(bin_keyshare);
    }
    __finally2 {}
    return ret;
}

std::string tls_extension_client_key_share::get_kid() const { return KID_TLS_CLIENTHELLO_KEYSHARE_PUBLIC; }

tls_extension_server_key_share::tls_extension_server_key_share(tls_handshake* handshake) : tls_extension_key_share(handshake) {}

tls_extension_server_key_share::~tls_extension_server_key_share() {}

return_t tls_extension_server_key_share::add(tls_group_t group) { return tls_extension_key_share::add(group, from_server); }

return_t tls_extension_server_key_share::add(const std::string& group) { return tls_extension_key_share::add(group, from_server); }

void tls_extension_server_key_share::clear() {
    auto session = get_handshake()->get_session();
    auto& protection = session->get_tls_protection();
    auto& keyshare = protection.get_key();

    keyshare.erase(KID_TLS_SERVERHELLO_KEYSHARE_PRIVATE);
    keyshare.erase(KID_TLS_SERVERHELLO_KEYSHARE_PUBLIC);
}

return_t tls_extension_server_key_share::do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos) {
    return_t ret = errorcode_t::success;
    __try2 {
        auto session = get_handshake()->get_session();
        uint16 group = 0;
        binary_t pubkey;
        uint16 pubkeylen = 0;
        bool group_only = false;
        auto advisor = crypto_advisor::get_instance();
        auto& protection = session->get_tls_protection();
        protection.get_secrets().erase(tls_secret_t::shared_secret);

        {
            ret = read_keyshare_entry(stream, endpos_extension(), pos, group, pubkey, true, group_only);
            if (errorcode_t::success != ret) {
                session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::decode_error);
                session->reset_session_status();
                ret = errorcode_t::bad_format;
                __leave2_trace(ret);
            }
            pubkeylen = t_narrow_cast(pubkey.size());

            // RFC 8448 5.  HelloRetryRequest

            t_enum_type<tls_group_t> etgroup(group);
            auto hint = advisor->hintof_tls_group(etgroup);

            // RFC 8446 4.2.8. A client receiving HelloRetryRequest MUST verify
            // that selected_group was supported by the original ClientHello and
            // was not already present in its key_share extension.
            auto& protection_context = protection.get_protection_context();
            bool is_offered_sg = false;
            bool is_offered_ks = false;

            protection_context.for_each_supported_groups([&](tls_group_t candidate, bool*) -> void {
                if ((uint16)candidate == group) {
                    is_offered_sg = true;
                }
            });
            protection_context.for_each_keyshare_groups([&](tls_group_t candidate, bool*) -> void {
                if ((uint16)candidate == group) {
                    is_offered_ks = true;
                }
            });

            if (false == group_only) {
                if (false == is_offered_sg || false == is_offered_ks || (nullptr == hint)) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                    session->reset_session_status();
                    ret = errorcode_t::handshake_failure;
                    __leave2_trace(ret);
                }

                crypto_keyexchange keyexchange;
                auto& tlskey = protection.get_key();
                binary_t shared_secret;
                if (tls_flag_pqc & hint->flags) {
                    keyexchange.decaps((tls_group_t)group, &tlskey, KID_TLS_CLIENTHELLO_KEYSHARE_PRIVATE, pubkey, shared_secret);
                    // move
                    protection.get_secrets().assign(tls_secret_t::shared_secret, std::move(shared_secret));
                } else {
                    // RFC 8446 the server's share MUST be in the same group as one of the client's shares.
                    add_pubkey(etgroup, pubkey, keydesc(get_kid()), dir);
                    // and then ECDHE, HRR (see calc)
                }
            } else {
                if (false == is_offered_sg || is_offered_ks || (nullptr == hint)) {
                    session->push_alert(dir, tls_alertlevel_t::fatal, tls_alertdesc_t::illegal_parameter);
                    session->reset_session_status();
                    ret = errorcode_t::handshake_failure;
                    __leave2_trace(ret);
                }

                session->get_session_info(from_server).get_keyvalue().set(session_hrr, group);
            }

            session->get_session_info(from_server).get_keyvalue().set(session_key_share_group, static_cast<unsigned long long>(group));
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_extension, [&](basic_stream& dbs) -> void {
                auto tlsadvisor = tls_advisor::get_instance();
                t_enum_type<tls_group_t> etgroup(group);
                dbs.println("   > %s 0x%04x (%s)", constexpr_group, etgroup, tlsadvisor->nameof_group(etgroup).c_str());
                if (pubkeylen) {
                    dbs.println("   > %s %i", constexpr_pubkey_len, pubkeylen);
                    if (check_trace_level(loglevel_t::loglevel_debug)) {
                        dump_memory(pubkey, &dbs, 16, 5, 0x0, dump_notrunc);
                    }
                    dbs.println("     %s", base16_encode(pubkey).c_str());
                } else {
                    dbs.println("     " ANSI_ESCAPE "1;33mHelloRetryRequest" ANSI_ESCAPE "0m");
                }
            });
        }
#endif
    }
    __finally2 {}
    return ret;
}

return_t tls_extension_server_key_share::do_write_body(tls_direction_t dir, binary_t& bin) {
    return_t ret = errorcode_t::success;
    __try2 {
        crypto_advisor* advisor = crypto_advisor::get_instance();
        // auto tlsadvisor = tls_advisor::get_instance();
        auto session = get_handshake()->get_session();
        auto& protection = session->get_tls_protection();
        auto& tlskey = protection.get_key();
        uint16 group_enforced = session->get_keyvalue().get(session_conf_enforce_key_share_group);
        t_enum_type<tls_group_t> etgroup_enforced(group_enforced);
        auto group = (etgroup_enforced != tls_group_t::unknown) ? etgroup_enforced : protection.get_protection_context().get0_keyshare_group();
        auto hint_group = advisor->hintof_tls_group(group);
        bool correct_group = true;
        bool iskindof_mlkem = false;
        if (hint_group) {
            iskindof_mlkem = (tls_flag_pqc & hint_group->flags);
        } else {
            correct_group = false;
        }

        if (iskindof_mlkem) {
            // encapsulate
        } else {
            auto pkey_svr = tlskey.find_group(get_kid().c_str(), group);
            auto pkey_cli = protection.get_key().find_group(KID_TLS_CLIENTHELLO_KEYSHARE_PUBLIC, group);

            if (nullptr == pkey_svr) {
                correct_group = false;
            } else {
                // RFC 8446 2.1.  Incorrect DHE Share
                // do HRR

                uint32 nid_pkey_cli = 0;
                uint32 nid_pkey_svr = 0;
                nidof_evp_pkey(pkey_cli, nid_pkey_cli);
                nidof_evp_pkey(pkey_svr, nid_pkey_svr);

                if (nid_pkey_cli && nid_pkey_svr && (nid_pkey_svr == nid_pkey_cli)) {
                    // do nothing
                } else {
                    correct_group = false;
                }
            }
        }

        binary_t pubkey;
        // uint16 pubkeylen = 0;
        if (correct_group) {
            crypto_keyexchange keyexchange;
            binary_t share;
            binary_t keycapsule;

            if (iskindof_mlkem) {
                keyexchange.keyshare((tls_group_t)group, &tlskey, KID_TLS_CLIENTHELLO_KEYSHARE_PUBLIC, share);

                binary_t sharedsecret;
                keyexchange.encaps((tls_group_t)group, share, keycapsule, sharedsecret);
#if defined DEBUG
                if (istraceable(trace_category_t::trace_category_net)) {
                    trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_extension,
                                      [&](basic_stream& dbs) -> void { dbs.println("   > encaps"); });
                }
#endif
                // move
                pubkey = std::move(keycapsule);
                protection.get_secrets().assign(tls_secret_t::shared_secret, std::move(sharedsecret));
            } else {
                keyexchange.keyshare((tls_group_t)group, &tlskey, KID_TLS_SERVERHELLO_KEYSHARE_PUBLIC, share);
                // move
                pubkey = std::move(share);
            }
            // pubkeylen = t_narrow_cast(pubkey.size());
        }

        // Persist the selected_group on the server when this extension is
        // serialized in its two-byte HelloRetryRequest form.
        if ((false == correct_group) && (tls_group_t::unknown != group)) {
            session->get_session_info(from_server).get_keyvalue().set(session_key_share_group, static_cast<unsigned long long>(group));
        }

        ret = write_keyshare_entry(static_cast<uint16>(group), pubkey, correct_group, bin);
        if (errorcode_t::success != ret) {
            __leave2;
        }

#if defined DEBUG
        if (hint_group) {
            if (istraceable(trace_category_t::trace_category_net)) {
                trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_extension,
                                  [&](basic_stream& dbs) -> void { dbs.println("   > group %s %s", hint_group->name, base16_encode(pubkey).c_str()); });
            }
        }
#endif
    }
    __finally2 {}
    return ret;
}

std::string tls_extension_server_key_share::get_kid() const { return KID_TLS_SERVERHELLO_KEYSHARE_PUBLIC; }

return_t tls_extension_server_key_share::add_keyshare() {
    return_t ret = errorcode_t::success;
    __try2 {
        auto session = get_handshake()->get_session();
        auto advisor = crypto_advisor::get_instance();
        // auto tlsadvisor = tls_advisor::get_instance();
        auto& protection = session->get_tls_protection();
        auto group_enforced = session->get_keyvalue().get(session_conf_enforce_key_share_group);

        t_enum_type<tls_group_t> etgroup_enforced(group_enforced);

        if (etgroup_enforced) {
            ret = add(etgroup_enforced);
            if (errorcode_t::success != ret) {
                __leave2_trace(ret);
            }
        } else {
            auto group = protection.get_protection_context().get0_keyshare_group();
            auto hint = advisor->hintof_tls_group(group);
            if (nullptr == hint) {
                ret = errorcode_t::not_supported;
                __leave2;
            }
            ret = add(group);
        }
    }
    __finally2 {}
    return ret;
}

}  // namespace net
}  // namespace hotplace
