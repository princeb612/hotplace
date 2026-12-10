/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_rfc8448_4.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 * @remarks
 *
 * Revision History
 * Date         Name                Description
 *
 *  RFC 8446
 *  RFC 5246
 *  -- RFC 8996 --
 *  RFC 4346
 *  RFC 2246
 */

#include <chrono>

#include "sample.hpp"

// RFC 8448 4.  Resumed 0-RTT Handshake
// This handshake resumes from the handshake in Section 3.
void testcase_rfc8448_4(tls_session* rfc8448_session) {
    _test_case.begin("RFC 8448 4.  Resumed 0-RTT Handshake");
    return_t ret = errorcode_t::success;
    // size_t pos = 0;
    crypto_keychain keychain;

    tls_session* previous_session = rfc8448_session;
    auto previous_tickets = previous_session->get_resumption_tickets();
    // RFC 8448's captured ClientHello reports an obfuscated ticket age equal
    // to ticket_age_add, i.e. a ticket age of zero milliseconds. The replay
    // fixture must not inherit wall-clock time spent between Section 3 and
    // Section 4 (or while stopped in a debugger), so anchor the cached ticket
    // receipt time immediately before constructing the resumed connection.
    if (false == previous_tickets.empty()) {
        auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
        previous_tickets.front().timestamp = static_cast<uint64>(now_ms);
        previous_session->store_resumption_ticket(previous_tickets.front());
    }
    tls_session* resumed_session = previous_session->duplicate(tls_session_copy_t::resumption);
    rfc8448_session = resumed_session;
    auto& protection = rfc8448_session->get_tls_protection();
    binary_t bin;

    bool copied_ticket = false;
    if (false == previous_tickets.empty()) {
        tls13_resumption_ticket copied;
        copied_ticket = resumed_session->find_resumption_ticket(previous_tickets.front().identity, copied) && (copied.psk == previous_tickets.front().psk);
    }
    _test_case.assert(copied_ticket, __FUNCTION__, "copy the Section 3 resumption ticket into a fresh session");
    bool section3_ticket_metadata = false;
    if (false == previous_tickets.empty()) {
        const auto& ticket = previous_tickets.front();
        section3_ticket_metadata =
            (static_cast<uint16>(tls1_3) == ticket.version) && (0x1301 == ticket.cipher_suite) && (0xfad6aac5 == ticket.age_add) && (0x400 == ticket.max_early_data_size);
    }
    _test_case.assert(section3_ticket_metadata, __FUNCTION__, "retain the RFC 8448 ticket's TLS 1.3, AES-128-GCM, age_add, and 1024-byte early-data metadata");
    _test_case.assert(protection.get_secrets().get(tls_secret_t::res_master).empty(), __FUNCTION__, "do not copy the previous resumption master secret");
    _test_case.assert(protection.get_secrets().get(tls_secret_t::resumption).empty(), __FUNCTION__, "do not copy the previous resumption secret");
    _test_case.assert(protection.get_secrets().get(tls_secret_t::shared_secret).empty(), __FUNCTION__, "do not copy the previous handshake shared secret");
    _test_case.assert(protection.get_secrets().get(tls_secret_t::application_client).empty(), __FUNCTION__, "do not copy the previous client application traffic secret");
    _test_case.assert(protection.get_secrets().get(tls_secret_t::application_server).empty(), __FUNCTION__, "do not copy the previous server application traffic secret");
    _test_case.assert(tls_handshake_type_t::client_hello == rfc8448_session->get_session_info(from_client).get_status(), __FUNCTION__, "fresh client handshake cursor");
    _test_case.assert(tls_handshake_type_t::client_hello == rfc8448_session->get_session_info(from_server).get_status(), __FUNCTION__, "fresh server handshake cursor");
    _test_case.assert(false == rfc8448_session->get_session_info(from_client).apply_protection(), __FUNCTION__, "fresh client protection state");
    _test_case.assert(false == rfc8448_session->get_session_info(from_server).apply_protection(), __FUNCTION__, "fresh server protection state");
    _test_case.assert(0 == rfc8448_session->get_recordno(from_client), __FUNCTION__, "fresh client record sequence");
    _test_case.assert(0 == rfc8448_session->get_recordno(from_server), __FUNCTION__, "fresh server record sequence");

    // {client}  create an ephemeral x25519 key pair:
    {
        constexpr char constexpr_client[] = KID_TLS_CLIENTHELLO_KEYSHARE_PRIVATE;
        const char* d =
            "bf f9 11 88 28 38 46 dd 6a 21 34 ef 71"
            "80 ca 2b 0b 14 fb 10 dc e7 07 b5 09 8c 0d dd c8 13 b2 df";
        const char* x =
            "e4 ff b6 8a c0 5f 8d 96 c9 9d a2 66 98 34"
            "6c 6b e1 64 82 ba dd da fe 05 1a 66 b4 f1 8d 66 8f 0b";
        crypto_key& key = protection.get_key();
        ret = keychain.add_ec_b16rfc(&key, ec_x25519, x, nullptr, d, keydesc(constexpr_client));

        _logger->writeln(constexpr_client);
        _logger->writeln([&](basic_stream& bs) -> void { dump_key(key.find(constexpr_client), &bs); });

        _test_case.test(ret, __FUNCTION__, "ephemeral x25519 key pair");
    }

    // {client}  send handshake record:
    {
        const char* record =
            "16 03 01 02 00 01 00 01 fc 03 03 1b"
            "c3 ce b6 bb e3 9c ff 93 83 55 b5 a5 0a db 6d b2 1b 7a 6a f6 49"
            "d7 b4 bc 41 9d 78 76 48 7d 95 00 00 06 13 01 13 03 13 02 01 00"
            "01 cd 00 00 00 0b 00 09 00 00 06 73 65 72 76 65 72 ff 01 00 01"
            "00 00 0a 00 14 00 12 00 1d 00 17 00 18 00 19 01 00 01 01 01 02"
            "01 03 01 04 00 33 00 26 00 24 00 1d 00 20 e4 ff b6 8a c0 5f 8d"
            "96 c9 9d a2 66 98 34 6c 6b e1 64 82 ba dd da fe 05 1a 66 b4 f1"
            "8d 66 8f 0b 00 2a 00 00 00 2b 00 03 02 03 04 00 0d 00 20 00 1e"
            "04 03 05 03 06 03 02 03 08 04 08 05 08 06 04 01 05 01 06 01 02"
            "01 04 02 05 02 06 02 02 02 00 2d 00 02 01 01 00 1c 00 02 40 01"
            "00 15 00 57 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
            "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
            "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
            "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
            "00 00 00 00 00 00 00 00 29 00 dd 00 b8 00 b2 2c 03 5d 82 93 59"
            "ee 5f f7 af 4e c9 00 00 00 00 26 2a 64 94 dc 48 6d 2c 8a 34 cb"
            "33 fa 90 bf 1b 00 70 ad 3c 49 88 83 c9 36 7c 09 a2 be 78 5a bc"
            "55 cd 22 60 97 a3 a9 82 11 72 83 f8 2a 03 a1 43 ef d3 ff 5d d3"
            "6d 64 e8 61 be 7f d6 1d 28 27 db 27 9c ce 14 50 77 d4 54 a3 66"
            "4d 4e 6d a4 d2 9e e0 37 25 a6 a4 da fc d0 fc 67 d2 ae a7 05 29"
            "51 3e 3d a2 67 7f a5 90 6c 5b 3f 7d 8f 92 f2 28 bd a4 0d da 72"
            "14 70 f9 fb f2 97 b5 ae a6 17 64 6f ac 5c 03 27 2e 97 07 27 c6"
            "21 a7 91 41 ef 5f 7d e6 50 5e 5b fb c3 88 e9 33 43 69 40 93 93"
            "4a e4 d3 57 fa d6 aa cb 00 21 20 3a dd 4f b2 d8 fd f8 22 a0 ca"
            "3c f7 67 8e f5 e8 8d ae 99 01 41 c5 92 4d 57 bb 6f a3 1b 9e 5f"
            "9d";
        // This vector is a peer-supplied ClientHello. The fresh session's
        // handshake cursor is intentionally client_hello, so it cannot infer
        // the locally generated PSK offer in do_preprocess(). Select the
        // resumption flow for this RFC vector before parsing the message.
        protection.set_flow(tls_flow_t::zero_rtt);

        // verify PSK binder == finished
        binary_t bin_record = base16_decode_rfc(record);
        dump_record("client_hello", rfc8448_session, from_client, bin_record);
        tls13_resumption_ticket early_data_ticket = rfc8448_session->get_early_data_ticket();
        _test_case.assert(tls1_0 == protection.get_tls_version(), __FUNCTION__, "keep the fresh connection's negotiated version unset");
        _test_case.assert(static_cast<uint16>(tls1_3) == early_data_ticket.version, __FUNCTION__, "take the early-data version from the selected PSK ticket");
        _test_case.assert(0x1301 == early_data_ticket.cipher_suite, __FUNCTION__, "take the early-data cipher suite from the selected PSK ticket");
        _test_case.assert(0 != early_data_ticket.max_early_data_size, __FUNCTION__, "selected PSK ticket permits early data");
        // RFC 8448 Section 4: SHA-256(ClientHello) is the context for the 0-RTT traffic secrets.
        test_transcript_hash(rfc8448_session, base16_decode("08ad0fa05d7c7233b1775ba2ff9f4c5b8b59276b7f227f13a976245f5d960913"));
    }
    {
        openssl_kdf kdf;
        binary_t context;

        binary_t bin;
        // The resumption master secret and its resumption secret belong to
        // Section 3's completed connection. Section 4 derives only the new
        // connection's early secret from the copied ticket PSK.
        test_keycalc(rfc8448_session, tls_secret_t::resumption_early, bin, "secret_resumption_early", "9b2188e9b2fc6d64d71dc329900e20bb41915000f678aa839cbb797cb7d8332c");

        // tls_extension_pre_shared_key
        test_keycalc(rfc8448_session, tls_secret_t::resumption_binder_hash, bin, "binder_hash", "63224b2e4573f2d3454ca84b9d009a04f6be9e05711a8396473aefa01e924a14");
        test_keycalc(rfc8448_session, tls_secret_t::resumption_binder_key, bin, "binder key (PRK)", "69fe131a3bbad5d63c64eebcc30e395b9d8107726a13d074e389dbc8a4e47256");
        test_keycalc(rfc8448_session, tls_secret_t::resumption_finished_key, bin, "finished key (expanded)",
                     "5588673e72cb59c87d220caffe94f2dea9a3b1609f7d50e90a48227db9ed7eaa");
        test_keycalc(rfc8448_session, tls_secret_t::resumption_finished, bin, "finished (PSK binder)",
                     "3add4fb2d8fdf822a0ca3cf7678ef5e88dae990141c5924d57bb6fa31b9e5f9d");

        // {client}  derive secret "tls13 c e traffic"
        test_keycalc(rfc8448_session, tls_secret_t::c_e_traffic, bin, "c e traffic", "3fbbe6a60deb66c30a32795aba0eff7eaa10105586e7be5c09678d63b6caab62");
        // {client}  derive secret "tls13 e exp master"
        test_keycalc(rfc8448_session, tls_secret_t::e_exp_master, bin, "e exp master", "b2026866610937d7423e5be90862ccf24c0e6091186d34f812089ff5be2ef7df");
        // {client}  derive write traffic keys for early application data
        test_keycalc(rfc8448_session, tls_secret_t::c_e_traffic_key, bin, "secret_c_e_traffic_key", "920205a5b7bf2115e6fc5c2942834f54");
        test_keycalc(rfc8448_session, tls_secret_t::c_e_traffic_iv, bin, "secret_c_e_traffic_iv", "6d475f0993c8e564610db2b9");
    }
    {
        // {client}  send application_data record
        const char* record =
            "17 03 03 00 17 ab 1d f4 20 e7 5c 45"
            "7a 7c c5 d2 84 4f 76 d5 ae e4 b4 ed bf 04 9b e0";
        // application_data after CH (decryption)
        binary_t bin_record = base16_decode_rfc(record);
        dump_record("application_data", rfc8448_session, from_client, bin_record);
    }
    {
        // {server}  create an ephemeral x25519 key pair
        constexpr char constexpr_server[] = KID_TLS_SERVERHELLO_KEYSHARE_PRIVATE;
        const char* d =
            "de 5b 44 76 e7 b4 90 b2 65 2d 33 8a cb"
            "f2 94 80 66 f2 55 f9 44 0e 23 b9 8f c6 98 35 29 8d c1 07";
        const char* x =
            "12 17 61 ee 42 c3 33 e1 b9 e7 7b 60 dd 57"
            "c2 05 3c d9 45 12 ab 47 f1 15 e8 6e ff 50 94 2c ea 31";
        crypto_key& key = protection.get_key();
        ret = keychain.add_ec_b16rfc(&key, ec_x25519, x, nullptr, d, keydesc(constexpr_server));

        _logger->writeln(constexpr_server);
        _logger->writeln([&](basic_stream& bs) -> void { dump_key(key.find(constexpr_server), &bs); });

        _test_case.test(ret, __FUNCTION__, "ephemeral x25519 key pair");
    }
    {
        // {server}  construct a ServerHello handshake message
        const char* record =
            "16 03 03 00 60 02 00 00 5c 03 03 3c"
            "cf d2 de c8 90 22 27 63 47 2a e8 13 67 77 c9 d7 35 87 77 bb 66"
            "e9 1e a5 12 24 95 f5 59 ea 2d 00 13 01 00 00 34 00 29 00 02 00"
            "00 00 33 00 24 00 1d 00 20 12 17 61 ee 42 c3 33 e1 b9 e7 7b 60"
            "dd 57 c2 05 3c d9 45 12 ab 47 f1 15 e8 6e ff 50 94 2c ea 31 00"
            "2b 00 02 03 04";
        binary_t bin_record = base16_decode_rfc(record);
        dump_record("server_hello", rfc8448_session, from_server, bin_record);
    }
    {
        // {server}  derive secret for handshake "tls13 derived"
        test_keycalc(rfc8448_session, tls_secret_t::handshake_derived, bin, "derived", "5f1790bbd82c5e7d376ed2e1e52f8e6038c9346db61b43be9a52f77ef3998e80");
        // {server}  extract secret "handshake"
        test_keycalc(rfc8448_session, tls_secret_t::handshake, bin, "secret", "005cb112fd8eb4ccc623bb88a07c64b3ede1605363fc7d0df8c7ce4ff0fb4ae6");
        // {server}  derive secret "tls13 c hs traffic"
        test_keycalc(rfc8448_session, tls_secret_t::c_hs_traffic, bin, "c hs traffic", "2faac08f851d35fea3604fcb4de82dc62c9b164a70974d0462e27f1ab278700f");
        // {server}  derive secret "tls13 s hs traffic"
        test_keycalc(rfc8448_session, tls_secret_t::s_hs_traffic, bin, "s hs traffic", "fe927ae271312e8bf0275b581c54eef020450dc4ecffaa05a1a35d27518e7803");
        // {server}  derive write traffic keys for handshake data
        test_keycalc(rfc8448_session, tls_secret_t::handshake_server_key, bin, "secret_handshake_server_key", "27c6bdc0a3dcea39a47326d79bc9e4ee");
        test_keycalc(rfc8448_session, tls_secret_t::handshake_server_iv, bin, "secret_handshake_server_iv", "9569ecdd4d0536705e9ef725");
    }
    {
        // construct an EncryptedExtensions handshake message
        // {server}  construct a Finished handshake message
        // {server}  send handshake record
        const char* record =
            "17 03 03 00 61 dc 48 23 7b 4b 87 9f"
            "50 d0 d4 d2 62 ea 8b 47 16 eb 40 dd c1 eb 95 7e 11 12 6e 8a 71"
            "49 c2 d0 12 d3 7a 71 15 95 7e 64 ce 30 00 8b 9e 03 23 f2 c0 5a"
            "9c 1c 77 b4 f3 78 49 a6 95 ab 25 50 60 a3 3f ee 77 0c a9 5c b8"
            "48 6b fd 08 43 b8 70 24 86 5c a3 5c c4 1c 4e 51 5c 64 dc b1 36"
            "9f 98 63 5b c7 a5";
        binary_t bin_record = base16_decode_rfc(record);
        dump_record("encrypted_extensions .. finished", rfc8448_session, from_server, bin_record);
    }
    {
        // {server}  derive secret "tls13 c ap traffic"
        test_keycalc(rfc8448_session, tls_secret_t::application_client, bin, "secret_application_client",
                     "2abbf2b8e381d23dbebe1dd2a7d16a8bf484cb4950d23fb7fb7fa8547062d9a1");
        // {server}  derive secret "tls13 s ap traffic"
        test_keycalc(rfc8448_session, tls_secret_t::application_server, bin, "secret_application_server",
                     "cc21f1bf8feb7dd5fa505bd9c4b468a9984d554a993dc49e6d285598fb672691");
        // {server}  derive secret "tls13 exp master"
        test_keycalc(rfc8448_session, tls_secret_t::exporter_master, bin, "secret_exporter_master", "3fd93d4ffddc98e64b14dd107aedf8ee4add23f4510f58a4592d0b201bee56b4");
        // {server}  derive write traffic keys for application data
        test_keycalc(rfc8448_session, tls_secret_t::application_server_key, bin, "secret_application_server_key", "e857c690a34c5a9129d833619684f95e");
        test_keycalc(rfc8448_session, tls_secret_t::application_server_iv, bin, "secret_application_server_iv", "0685d6b561aab9ef1013faf9");
    }
    // {client}  construct an EndOfEarlyData handshake message
    // {client}  send handshake record
    {
        const char* record =
            "17 03 03 00 15 ac a6 fc 94 48 41 29"
            "8d f9 95 93 72 5f 9b f9 75 44 29 b1 2f 09";
        binary_t bin_record = base16_decode_rfc(record);
        dump_record("end_of_early_data", rfc8448_session, from_client, bin_record);
    }
    {
        // {client}  derive write traffic keys for handshake data
        test_keycalc(rfc8448_session, tls_secret_t::handshake_client_key, bin, "secret_handshake_client_key", "b1530806f4adfeac83f1413032bbfa82");
        test_keycalc(rfc8448_session, tls_secret_t::handshake_client_iv, bin, "secret_handshake_client_iv", "eb50c16be7654abf99dd06d9");
    }
    {
        // {client}  construct a Finished handshake message
        // {client}  send handshake record
        const char* record =
            "17 03 03 00 35 00 f8 b4 67 d1 4c f2"
            "2a 4b 3f 0b 6a e0 d8 e6 cc 8d 08 e0 db 35 15 ef 5c 2b df 19 22"
            "ea fb b7 00 09 96 47 16 d8 34 fb 70 c3 d2 a5 6c 5b 1f 5f 6b db"
            "a6 c3 33 cf";
        binary_t bin_record = base16_decode_rfc(record);
        dump_record("finished", rfc8448_session, from_client, bin_record);
    }
    {
        test_keycalc(rfc8448_session, tls_secret_t::application_client_key, bin, "secret_application_client_key", "3cf122f301c6358ca7989553250efd72");
        test_keycalc(rfc8448_session, tls_secret_t::application_client_iv, bin, "secret_application_client_iv", "ab1aec26aa78b8fc1176b9ac");
        test_keycalc(rfc8448_session, tls_secret_t::res_master, bin, "secret_res_master", "5e95bdf1f89005ea2e9aa0ba85e728e3c19c5fe0c699e3f5bee59faebd0b5406");
    }
    {
        // {client}  send application_data record
        const char* record =
            "17 03 03 00 43 b1 ce bc e2 42 aa 20"
            "1b e9 ae 5e 1c b2 a9 aa 4b 33 d4 e8 66 af 1e db 06 89 19 23 77"
            "41 aa 03 1d 7a 74 d4 91 c9 9b 9d 4e 23 2b 74 20 6b c6 fb aa 04"
            "fe 78 be 44 a9 b4 f5 43 20 a1 7e b7 69 92 af ac 31 03";
        binary_t bin_record = base16_decode_rfc(record);
        dump_record("application_data", rfc8448_session, from_client, bin_record);
    }
    {
        // {server}  send application_data record
        const char* record =
            "17 03 03 00 43 27 5e 9f 20 ac ff 57"
            "bc 00 06 57 d3 86 7d f0 39 cc cf 79 04 78 84 cf 75 77 17 46 f7"
            "40 b5 a8 3f 46 2a 09 54 c3 58 13 93 a2 03 a2 5a 7d d1 41 41 ef"
            "1a 37 90 0c db 62 ff 62 de e1 ba 39 ab 25 90 cb f1 94";
        binary_t bin_record = base16_decode_rfc(record);
        dump_record("application_data", rfc8448_session, from_server, bin_record);
    }
    {
        // {client}  send alert record
        const char* record =
            "17 03 03 00 13 0f ac ce 32 46 bd fc"
            "63 69 83 8d 6a 82 ae 6d e5 d4 22 dc";
        binary_t bin_record = base16_decode_rfc(record);
        dump_record("alert", rfc8448_session, from_client, bin_record);
    }
    {
        // {server}  send alert record
        const char* record =
            "17 03 03 00 13 5b 18 af 44 4e 8e 1e"
            "ec 71 58 fb 62 d8 f2 57 7d 37 ba 5d";
        binary_t bin_record = base16_decode_rfc(record);
        dump_record("alert", rfc8448_session, from_server, bin_record);
    }

    _test_case.assert(false == previous_session->get_tls_protection().get_secrets().get(tls_secret_t::res_master).empty(), __FUNCTION__,
                      "keep the previous connection's resumption master secret isolated");
    _test_case.assert(false == previous_session->get_tls_protection().get_secrets().get(tls_secret_t::application_client).empty(), __FUNCTION__,
                      "keep the previous connection's application traffic secret isolated");
    _test_case.assert(false == previous_session->get_resumption_tickets().empty(), __FUNCTION__, "keep the source ticket cache independent");

    resumed_session->release();
}
