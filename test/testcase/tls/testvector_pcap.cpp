/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testvector_pcap.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 * @remarks
 *
 * Revision History
 * Date         Name                Description
 *
 */

#include <map>
#include <memory>
#include <utility>

#include "sample.hpp"

void play_yaml_pcap(const char* filename) {
    auto sslkeylog = sslkeylog_importer::get_instance();

    auto lambda_yaml_pcap = [&](const YAML::Node& example, const YAML::Node& items) -> void {
        bool has_fatal = false;
        auto lambda_test_fatal_alert = [&](tls_alertlevel_t level, tls_alertdesc_t desc) -> void {
            if (tls_alertlevel_t::fatal == level) {
                if (tls_alertdesc_t::certificate_unknown != desc) {
                    has_fatal = true;
                }
            }
        };

        auto protocol = example["protocol"].as<std::string>("");

        session_type_t session_type = session_type_t::tls;
        if (protocol == "TLS") {
            session_type = session_type_t::tls;
        } else if (protocol == "DTLS") {
            session_type = session_type_t::dtls;
        } else {
            _test_case.assert(false, __FUNCTION__, "bad message format - reason: protocol");
            return;
        }

        std::map<int, std::unique_ptr<tls_session>> sessions;

        sslkeylog->clear();

        auto secrets = example["secrets"];
        if (secrets && secrets.IsSequence()) {
            for (const auto& item : secrets) {
                (*sslkeylog) << item["item"].as<std::string>("");
            }
        }

        for (const auto& item : items) {
            std::string text = item["item"].as<std::string>("");
            std::string dir = item["dir"].as<std::string>("");
            std::string record = item["record"].as<std::string>("");
            int connection = item["connection"].as<int>(0);

            auto iter = sessions.find(connection);
            if (sessions.end() == iter) {
                auto session = std::unique_ptr<tls_session>(new tls_session(session_type));
                session->get_keyvalue().set(session_conf_replay_pcap, 1);
                sslkeylog->attach(session.get());
                iter = sessions.emplace(connection, std::move(session)).first;
            }
            auto session = iter->second.get();

            tls_direction_t direction;
            if (dir == "from_client") {
                direction = from_client;
            } else if (dir == "from_server") {
                direction = from_server;
            } else {
                _test_case.assert(false, __FUNCTION__, "bad message format - reason: dir");
                break;
            }

            binary_t bin_record = base16_decode(record);
            if (bin_record.empty()) {
                continue;
            }
            dump_record(text.c_str(), session, direction, bin_record);

            session->get_alert(direction, lambda_test_fatal_alert);
            if (has_fatal) {
                _test_case.test(errorcode_t::failed, __FUNCTION__, "fatal alert");
                break;
            }
        }
    };

    yaml_testcase test;
    test.add("PCAP SIMPLE", lambda_yaml_pcap).run(filename);
}

void test_yaml_testvector_pcap() {
    play_yaml_pcap("testvector_pcap_tls13.yml");
    play_yaml_pcap("testvector_pcap_tls12.yml");
    play_yaml_pcap("testvector_pcap_http.yml");
    play_yaml_pcap("testvector_pcap_dtls12.yml");
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    play_yaml_pcap("testvector_pcap_tls13_mlkem.yml");
#endif
}

void testcase_testvector_pcap() { test_yaml_testvector_pcap(); }
