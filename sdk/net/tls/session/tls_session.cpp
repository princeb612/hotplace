/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_session.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#if defined DEBUG
#include <hotplace/sdk/base/system/datetime.hpp>
#endif
#include <hotplace/sdk/crypto/basic/openssl_prng.hpp>
#include <hotplace/sdk/net/basic/trial/tls_composer.hpp>
#include <hotplace/sdk/net/tls/dtls_record_arrange.hpp>
#include <hotplace/sdk/net/tls/dtls_record_publisher.hpp>
#include <hotplace/sdk/net/tls/quic_packet_publisher.hpp>
#include <hotplace/sdk/net/tls/quic_session.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_protection.hpp>
#include <hotplace/sdk/net/tls/tls_secret_buffer_guard.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>
#include <hotplace/sdk/net/tls/types.hpp>

namespace hotplace {
namespace net {

namespace {

void secure_clear_tls13_ticket_psks(std::vector<tls13_resumption_ticket>& tickets) {
    for (auto& ticket : tickets) {
        hotplace::detail::secure_clear_tls_buffer(ticket.psk);
    }
}

void secure_clear_external_psks(std::vector<tls_external_psk>& psks) {
    for (auto& psk : psks) {
        hotplace::detail::secure_clear_tls_buffer(psk.psk);
    }
}

void secure_clear_offered_psks(std::vector<tls13_offered_psk>& psks) {
    for (auto& offered : psks) {
        hotplace::detail::secure_clear_tls_buffer(offered.ticket.psk);
        hotplace::detail::secure_clear_tls_buffer(offered.external_psk.psk);
        hotplace::detail::secure_clear_tls_buffer(offered.imported_psk.psk);
    }
}

}  // namespace

tls_session::tls_session()
    : _type(session_type_t::tls),
      _status(0),
      _terminal(false),
      _hook_param(nullptr),
      _composer(nullptr),
      _dtls_record_publisher(nullptr),
      _dtls_record_arrange(nullptr),
      _quic_session(nullptr) {
    _shared.make_share(this);
    _tls13_external_psk_store = std::make_shared<tls_external_psk_store>();
    _imported_psk_store = std::make_shared<tls_imported_psk_store>();
    _tls13_ticket_store = std::make_shared<tls13_resumption_ticket_store>();
    _tls12_ticket_store = std::make_shared<tls12_resumption_ticket_store>();
    _tls_protection.set_session(this);
}

tls_session::tls_session(session_type_t type)
    : _type(type),
      _status(0),
      _terminal(false),
      _hook_param(nullptr),
      _composer(nullptr),
      _dtls_record_publisher(nullptr),
      _dtls_record_arrange(nullptr),
      _quic_session(nullptr) {
    _shared.make_share(this);
    _tls13_external_psk_store = std::make_shared<tls_external_psk_store>();
    _imported_psk_store = std::make_shared<tls_imported_psk_store>();
    _tls13_ticket_store = std::make_shared<tls13_resumption_ticket_store>();
    _tls12_ticket_store = std::make_shared<tls12_resumption_ticket_store>();
    set_type(type);
}

tls_session* tls_session::duplicate(tls_session_copy_t type) const {
    switch (type) {
        case tls_session_copy_t::resumption: {
            tls_session* duplicated = new tls_session(_type);
            auto tickets = get_resumption_tickets();
            hotplace::detail::tls_secret_buffer_guard ticket_guard(true);
            ticket_guard.watch_range(tickets, [](tls13_resumption_ticket& ticket) -> binary_t& { return ticket.psk; });
            for (const auto& ticket : tickets) {
                duplicated->store_resumption_ticket(ticket);
            }
            return duplicated;
        }
        default: {
            return nullptr;
        }
    }
}

tls_session::~tls_session() {
    // A peer can close while a negotiated extension is still queued for a
    // server flight. Release those session-owned references on every exit.
    clear_scheduled_extensions();
    clear_tls13_client_signature_identity();
    clear_tls13_server_signature_identity();
    secure_clear_tls13_ticket_psks(_pending_tls13_resumption_tickets);
    secure_clear_tls13_ticket_psks(_offered_resumption_tickets);
    secure_clear_external_psks(_offered_external_psks);
    secure_clear_offered_psks(_offered_psks);
    hotplace::detail::secure_clear_tls_buffer(_early_data_ticket.psk);
    if (_composer) {
        delete _composer;
    }
    if (_dtls_record_publisher) {
        delete _dtls_record_publisher;
    }
    if (_dtls_record_arrange) {
        delete _dtls_record_arrange;
    }
    if (_quic_session) {
        delete _quic_session;
    }
}

tls_protection& tls_session::get_tls_protection() { return _tls_protection; }

std::shared_ptr<const tls13_client_signature_identity_t> tls_session::get_tls13_client_signature_identity() const {
    critical_section_guard guard(_tls13_client_identity_lock);
    return _tls13_client_identity;
}

void tls_session::set_tls13_client_signature_identity(std::shared_ptr<const tls13_client_signature_identity_t> identity) {
    critical_section_guard guard(_tls13_client_identity_lock);
    if (false == static_cast<bool>(_tls13_client_identity)) {
        _tls13_client_identity = std::move(identity);
    }
}

void tls_session::clear_tls13_client_signature_identity() {
    critical_section_guard guard(_tls13_client_identity_lock);
    _tls13_client_identity.reset();
}

std::shared_ptr<const tls13_client_signature_identity_t> tls_session::get_tls13_pha_client_signature_identity(const binary_t& context) {
    critical_section_guard guard(_certificate_request_context_lock);
    auto iter = _tls13_pha_client_identities.find(context);
    return (_tls13_pha_client_identities.end() == iter) ? nullptr : iter->second;
}

void tls_session::set_tls13_pha_client_signature_identity(const binary_t& context, std::shared_ptr<const tls13_client_signature_identity_t> identity) {
    if (false == static_cast<bool>(identity)) {
        return;
    }
    critical_section_guard guard(_certificate_request_context_lock);
    const bool pending =
        std::find(_pending_certificate_request_contexts.begin(), _pending_certificate_request_contexts.end(), context) != _pending_certificate_request_contexts.end();
    if (pending && (_tls13_pha_client_identities.end() == _tls13_pha_client_identities.find(context))) {
        _tls13_pha_client_identities.emplace(context, std::move(identity));
    }
}

std::shared_ptr<const tls13_client_signature_identity_t> tls_session::get_pha_certificate_response_client_signature_identity() {
    critical_section_guard guard(_certificate_request_context_lock);
    if (false == _pha_certificate_response_active) {
        return nullptr;
    }
    auto iter = _tls13_pha_client_identities.find(_pha_certificate_response_context);
    return (_tls13_pha_client_identities.end() == iter) ? nullptr : iter->second;
}

void tls_session::set_tls13_peer_certificate_chain(tls_direction_t dir, const std::vector<binary_t>& chain) {
    critical_section_guard guard(_tls13_peer_certificate_chain_lock);
    if (chain.empty()) {
        _tls13_peer_certificate_chains.erase(dir);
    } else {
        _tls13_peer_certificate_chains[dir] = chain;
    }
}

std::vector<binary_t> tls_session::get_tls13_peer_certificate_chain(tls_direction_t dir) const {
    critical_section_guard guard(_tls13_peer_certificate_chain_lock);
    auto iter = _tls13_peer_certificate_chains.find(dir);
    if (_tls13_peer_certificate_chains.end() == iter) {
        return std::vector<binary_t>();
    }
    return iter->second;
}

void tls_session::clear_tls13_peer_certificate_chains() {
    critical_section_guard guard(_tls13_peer_certificate_chain_lock);
    _tls13_peer_certificate_chains.clear();
}

return_t tls_session::set_local_ocsp_response(const binary_t& response) {
    if (response.size() > 0xffffff) {
        return errorcode_t::invalid_parameter;
    }
    critical_section_guard guard(_ocsp_response_lock);
    _local_ocsp_response = response;
    return errorcode_t::success;
}

binary_t tls_session::get_local_ocsp_response() const {
    critical_section_guard guard(_ocsp_response_lock);
    return _local_ocsp_response;
}

void tls_session::set_peer_ocsp_response(const binary_t& response) {
    critical_section_guard guard(_ocsp_response_lock);
    _peer_ocsp_response = response;
}

binary_t tls_session::get_peer_ocsp_response() const {
    critical_section_guard guard(_ocsp_response_lock);
    return _peer_ocsp_response;
}

void tls_session::set_peer_ocsp_response_validator(std::function<return_t(tls_session*, const binary_t&)> validator) {
    critical_section_guard guard(_ocsp_response_lock);
    _peer_ocsp_response_validator = std::move(validator);
}

bool tls_session::has_peer_ocsp_response_validator() const {
    critical_section_guard guard(_ocsp_response_lock);
    return static_cast<bool>(_peer_ocsp_response_validator);
}

return_t tls_session::validate_peer_ocsp_response() {
    std::function<return_t(tls_session*, const binary_t&)> validator;
    binary_t response;
    {
        critical_section_guard guard(_ocsp_response_lock);
        validator = _peer_ocsp_response_validator;
        response = _peer_ocsp_response;
    }
    if (response.empty() || false == static_cast<bool>(validator)) {
        return errorcode_t::not_supported;
    }
    return validator(this, response);
}

std::shared_ptr<const tls13_server_signature_identity_t> tls_session::get_tls13_server_signature_identity() const {
    critical_section_guard guard(_tls13_server_identity_lock);
    return _tls13_server_identity;
}

void tls_session::set_tls13_server_signature_identity(std::shared_ptr<const tls13_server_signature_identity_t> identity) {
    critical_section_guard guard(_tls13_server_identity_lock);
    if (false == static_cast<bool>(_tls13_server_identity)) {
        _tls13_server_identity = std::move(identity);
    }
}

void tls_session::clear_tls13_server_signature_identity() {
    critical_section_guard guard(_tls13_server_identity_lock);
    _tls13_server_identity.reset();
}

tls_composer* tls_session::get_tls_composer() {
    if (nullptr == _composer) {
        critical_section_guard guard(_dtls_lock);
        if (nullptr == _composer) {
            _composer = new tls_composer(this);
        }
    }
    return _composer;
}

secure_prosumer* tls_session::get_secure_prosumer() { return &_prosumer; }

critical_section& tls_session::get_tls_io_lock() { return _tls_io_lock; }

critical_section& tls_session::get_application_send_lock() { return _application_send_lock; }

dtls_record_publisher& tls_session::get_dtls_record_publisher() {
    if (nullptr == _dtls_record_publisher) {
        critical_section_guard guard(_dtls_lock);
        if (nullptr == _dtls_record_publisher) {
            _dtls_record_publisher = new dtls_record_publisher;
            _dtls_record_publisher->set_session(this);
        }
    }
    return *_dtls_record_publisher;
}

dtls_record_arrange& tls_session::get_dtls_record_arrange() {
    if (nullptr == _dtls_record_arrange) {
        critical_section_guard guard(_dtls_lock);
        if (nullptr == _dtls_record_arrange) {
            _dtls_record_arrange = new dtls_record_arrange;
            _dtls_record_arrange->set_session(this);
        }
    }
    return *_dtls_record_arrange;
}

quic_session& tls_session::get_quic_session() {
    if (nullptr == _quic_session) {
        critical_section_guard guard(_dtls_lock);
        if (nullptr == _quic_session) {
            _quic_session = new quic_session;
        }
    }
    return *_quic_session;
}

quic_packet_publisher& tls_session::get_quic_packet_publisher() { return get_quic_session().get_quic_packet_publisher(); }

void tls_session::set_type(session_type_t type) {
    _type = type;
    _tls_protection.set_session(this);
    if (session_type_t::quic == type || session_type_t::quic2 == type) {
        _tls_protection.set_cipher_suite(0x1301);
    }
}

session_type_t tls_session::get_type() const { return _type; }

void tls_session::store_resumption_ticket(const tls13_resumption_ticket& ticket) {
    std::shared_ptr<tls13_resumption_ticket_store> store;
    {
        critical_section_guard guard(_lock);
        store = _tls13_ticket_store;
    }
    if (store) {
        store->store(ticket);
    }
}

std::vector<tls13_resumption_ticket> tls_session::get_resumption_tickets() const {
    std::shared_ptr<tls13_resumption_ticket_store> store;
    {
        critical_section_guard guard(_lock);
        store = _tls13_ticket_store;
    }
    return store ? store->get() : std::vector<tls13_resumption_ticket>();
}

bool tls_session::find_resumption_ticket(const binary_t& identity, tls13_resumption_ticket& ticket) {
    std::shared_ptr<tls13_resumption_ticket_store> store;
    {
        critical_section_guard guard(_lock);
        store = _tls13_ticket_store;
    }
    return store ? store->find(identity, ticket) : false;
}

void tls_session::remove_resumption_ticket(const binary_t& identity) {
    std::shared_ptr<tls13_resumption_ticket_store> store;
    {
        critical_section_guard guard(_lock);
        store = _tls13_ticket_store;
    }
    if (store) {
        store->remove(identity);
    }
}

return_t tls_session::store_external_psk(const tls_external_psk& psk) {
    std::shared_ptr<tls_external_psk_store> store;
    {
        critical_section_guard guard(_lock);
        store = _tls13_external_psk_store;
    }
    if (nullptr == store) {
        return errorcode_t::invalid_parameter;
    }
    return store->store(psk);
}

std::vector<tls_external_psk> tls_session::get_external_psks() const {
    std::shared_ptr<tls_external_psk_store> store;
    {
        critical_section_guard guard(_lock);
        store = _tls13_external_psk_store;
    }
    return store ? store->get() : std::vector<tls_external_psk>();
}

bool tls_session::find_external_psk(const binary_t& identity, tls_external_psk& psk) {
    std::shared_ptr<tls_external_psk_store> store;
    {
        critical_section_guard guard(_lock);
        store = _tls13_external_psk_store;
    }
    return store ? store->find(identity, psk) : false;
}

void tls_session::remove_external_psk(const binary_t& identity) {
    std::shared_ptr<tls_external_psk_store> store;
    {
        critical_section_guard guard(_lock);
        store = _tls13_external_psk_store;
    }
    if (store) {
        store->remove(identity);
    }
}

return_t tls_session::store_imported_psk(const tls_imported_psk& psk) {
    std::shared_ptr<tls_imported_psk_store> store;
    {
        critical_section_guard guard(_lock);
        store = _imported_psk_store;
    }
    if (nullptr == store) {
        return errorcode_t::invalid_parameter;
    }
    return store->store(psk);
}

std::vector<tls_imported_psk> tls_session::get_imported_psks() const {
    std::shared_ptr<tls_imported_psk_store> store;
    {
        critical_section_guard guard(_lock);
        store = _imported_psk_store;
    }
    return store ? store->get() : std::vector<tls_imported_psk>();
}

bool tls_session::find_imported_psk(const binary_t& identity, tls_imported_psk& psk) {
    std::shared_ptr<tls_imported_psk_store> store;
    {
        critical_section_guard guard(_lock);
        store = _imported_psk_store;
    }
    return store ? store->find(identity, psk) : false;
}

void tls_session::remove_imported_psk(const binary_t& identity) {
    std::shared_ptr<tls_imported_psk_store> store;
    {
        critical_section_guard guard(_lock);
        store = _imported_psk_store;
    }
    if (store) {
        store->remove(identity);
    }
}

void tls_session::set_imported_psk_store(const std::shared_ptr<tls_imported_psk_store>& store) {
    std::shared_ptr<tls_imported_psk_store> selected = store;
    if (nullptr == selected) {
        selected = std::make_shared<tls_imported_psk_store>();
    }
    critical_section_guard guard(_lock);
    _imported_psk_store = selected;
}

void tls_session::stage_tls13_resumption_ticket(const tls13_resumption_ticket& ticket) {
    critical_section_guard guard(_lock);
    for (auto& pending : _pending_tls13_resumption_tickets) {
        if (pending.identity == ticket.identity) {
            hotplace::detail::secure_clear_tls_buffer(pending.psk);
            pending = ticket;
            return;
        }
    }
    _pending_tls13_resumption_tickets.emplace_back(ticket);
}

std::vector<tls13_resumption_ticket> tls_session::get_pending_tls13_resumption_tickets() const {
    critical_section_guard guard(_lock);
    return _pending_tls13_resumption_tickets;
}

void tls_session::discard_all_pending_tls13_resumption_tickets() {
    critical_section_guard guard(_lock);
    secure_clear_tls13_ticket_psks(_pending_tls13_resumption_tickets);
    _pending_tls13_resumption_tickets.clear();
}

void tls_session::set_tls13_resumption_ticket_store(const std::shared_ptr<tls13_resumption_ticket_store>& store) {
    std::shared_ptr<tls13_resumption_ticket_store> selected = store;
    if (nullptr == selected) {
        selected = std::make_shared<tls13_resumption_ticket_store>();
    }
    critical_section_guard guard(_lock);
    _tls13_ticket_store = selected;
}

void tls_session::set_tls13_external_psk_store(const std::shared_ptr<tls_external_psk_store>& store) {
    std::shared_ptr<tls_external_psk_store> selected = store;
    if (nullptr == selected) {
        selected = std::make_shared<tls_external_psk_store>();
    }
    critical_section_guard guard(_lock);
    _tls13_external_psk_store = selected;
}

void tls_session::set_tls1_2_resumption_ticket_store(const std::shared_ptr<tls12_resumption_ticket_store>& store) {
    std::shared_ptr<tls12_resumption_ticket_store> selected = store;
    if (nullptr == selected) {
        selected = std::make_shared<tls12_resumption_ticket_store>();
    }
    critical_section_guard guard(_lock);
    _tls12_ticket_store = selected;
}

void tls_session::stage_tls1_2_resumption_ticket(const tls12_resumption_ticket& ticket) {
    critical_section_guard guard(_lock);
    for (auto& pending : _pending_tls12_resumption_tickets) {
        if (pending.identity == ticket.identity) {
            pending = ticket;
            return;
        }
    }
    _pending_tls12_resumption_tickets.emplace_back(ticket);
}

bool tls_session::confirm_tls1_2_resumption_ticket(const binary_t& identity) {
    tls12_resumption_ticket confirmed;
    std::shared_ptr<tls12_resumption_ticket_store> store;
    bool found = false;
    {
        critical_section_guard guard(_lock);
        for (auto it = _pending_tls12_resumption_tickets.begin(); it != _pending_tls12_resumption_tickets.end(); ++it) {
            if (it->identity == identity) {
                confirmed = *it;
                _pending_tls12_resumption_tickets.erase(it);
                store = _tls12_ticket_store;
                found = true;
                break;
            }
        }
    }
    if ((false == found) || (nullptr == store)) {
        return false;
    }
    store->store(confirmed);
    return true;
}

void tls_session::discard_tls12_pending_resumption_ticket(const binary_t& identity) {
    critical_section_guard guard(_lock);
    for (auto it = _pending_tls12_resumption_tickets.begin(); it != _pending_tls12_resumption_tickets.end();) {
        if (it->identity == identity) {
            it = _pending_tls12_resumption_tickets.erase(it);
        } else {
            ++it;
        }
    }
}

void tls_session::discard_all_pending_tls1_2_resumption_tickets() {
    critical_section_guard guard(_lock);
    _pending_tls12_resumption_tickets.clear();
}

std::vector<tls12_resumption_ticket> tls_session::get_tls1_2_resumption_tickets() {
    std::shared_ptr<tls12_resumption_ticket_store> store;
    {
        critical_section_guard guard(_lock);
        store = _tls12_ticket_store;
    }
    return store ? store->get() : std::vector<tls12_resumption_ticket>();
}

std::vector<tls12_resumption_ticket> tls_session::get_pending_tls1_2_resumption_tickets() {
    critical_section_guard guard(_lock);
    return _pending_tls12_resumption_tickets;
}

bool tls_session::find_tls1_2_resumption_ticket(const binary_t& identity, tls12_resumption_ticket& ticket) {
    std::shared_ptr<tls12_resumption_ticket_store> store;
    {
        critical_section_guard guard(_lock);
        store = _tls12_ticket_store;
    }
    return store ? store->find(identity, ticket) : false;
}

void tls_session::remove_tls1_2_resumption_ticket(const binary_t& identity) {
    std::shared_ptr<tls12_resumption_ticket_store> store;
    {
        critical_section_guard guard(_lock);
        store = _tls12_ticket_store;
    }
    if (store) {
        store->remove(identity);
    }
}

void tls_session::set_offered_resumption_tickets(const std::vector<tls13_resumption_ticket>& tickets) {
    critical_section_guard guard(_lock);
    secure_clear_tls13_ticket_psks(_offered_resumption_tickets);
    _offered_resumption_tickets = tickets;
}

std::vector<tls13_resumption_ticket> tls_session::get_offered_resumption_tickets() {
    critical_section_guard guard(_lock);
    return _offered_resumption_tickets;
}

void tls_session::set_offered_external_psks(const std::vector<tls_external_psk>& psks) {
    critical_section_guard guard(_lock);
    secure_clear_external_psks(_offered_external_psks);
    _offered_external_psks = psks;
}

std::vector<tls_external_psk> tls_session::get_offered_external_psks() {
    critical_section_guard guard(_lock);
    return _offered_external_psks;
}

void tls_session::set_offered_psks(const std::vector<tls13_offered_psk>& psks) {
    critical_section_guard guard(_lock);
    secure_clear_offered_psks(_offered_psks);
    _offered_psks = psks;
}

std::vector<tls13_offered_psk> tls_session::get_offered_psks() {
    critical_section_guard guard(_lock);
    return _offered_psks;
}

void tls_session::set_early_data_ticket(const tls13_resumption_ticket& ticket) {
    critical_section_guard guard(_lock);
    hotplace::detail::secure_clear_tls_buffer(_early_data_ticket.psk);
    _early_data_ticket = ticket;
}

tls13_resumption_ticket tls_session::get_early_data_ticket() {
    critical_section_guard guard(_lock);
    return _early_data_ticket;
}

void tls_session::clear_early_data_ticket() {
    critical_section_guard guard(_lock);
    hotplace::detail::secure_clear_tls_buffer(_early_data_ticket.psk);
    _early_data_ticket = tls13_resumption_ticket();
}

void tls_session::set_early_data_discard_limit(uint64 limit) {
    critical_section_guard guard(_lock);
    _early_data_discard_limit = limit;
}

uint64 tls_session::get_early_data_discard_limit() const {
    critical_section_guard guard(_lock);
    return _early_data_discard_limit;
}

void tls_session::set_client_server_name(const binary_t& server_name) {
    binary_t normalized = server_name;
    std::transform(normalized.begin(), normalized.end(), normalized.begin(), [](byte_t value) { return static_cast<byte_t>(std::tolower(value)); });
    critical_section_guard guard(_lock);
    _client_server_name = std::move(normalized);
}

binary_t tls_session::get_client_server_name() {
    critical_section_guard guard(_lock);
    return _client_server_name;
}

return_t tls_session::generate_ticket_nonce(binary_t& nonce) {
    // RFC 8446 requires ticket_nonce to be unique for every ticket issued
    // by a server. The atomic suffix guarantees uniqueness among calls in
    // this process. The fresh random prefix makes collisions across processes
    // and restarts negligibly likely; it is not a shared global allocator.
    binary_t ticket_nonce_prefix;
    return_t ret = crypto::openssl_prng::random(ticket_nonce_prefix, 16);
    if (errorcode_t::success != ret) {
        return ret;
    }

    static std::atomic<uint64> ticket_nonce_counter{0};
    uint64 value = ticket_nonce_counter.load(std::memory_order_relaxed);
    for (;;) {
        if (static_cast<uint64>(-1) == value) {
            return errorcode_t::internal_error;
        }
        if (ticket_nonce_counter.compare_exchange_weak(value, value + 1, std::memory_order_relaxed, std::memory_order_relaxed)) {
            ++value;
            break;
        }
    }

    nonce = ticket_nonce_prefix;
    const size_t offset = nonce.size();
    nonce.resize(offset + sizeof(value));
    for (size_t i = 0; i < sizeof(value); ++i) {
        nonce[offset + i] = static_cast<byte_t>(value >> ((sizeof(value) - i - 1) * 8));
    }
    return errorcode_t::success;
}

return_t tls_session::update_session_status(session_status_t status) { return update_session_statuses(static_cast<uint32>(status)); }

return_t tls_session::update_session_statuses(uint32 statuses) {
    return_t ret = errorcode_t::success;
    _status.fetch_or(statuses, std::memory_order_release);
    _sem.signal();
    if (_change_status_hook) {
        ret = _change_status_hook(this, statuses);
    }

#if defined DEBUG
    if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
        trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_protection, [&](basic_stream& dbs) -> void {
            tls_advisor* tlsadvisor = tls_advisor::get_instance();
            const uint32 current_status = _status.load(std::memory_order_acquire);
            dbs.println(ANSI_ESCAPE "1;34msession status %08x (update %08x)" ANSI_ESCAPE "0m", current_status, statuses);
            dbs.println("> update status 0x%08x", statuses);
            tlsadvisor->enum_session_status_string(statuses, [&](const char* desc) -> void { dbs.println("  %s", desc); });
            dbs.println("> session status 0x%08x", current_status);
            tlsadvisor->enum_session_status_string(current_status, [&](const char* desc) -> void { dbs.println("  %s", desc); });
        });
    }
#endif
    return ret;
}

void tls_session::clear_session_status(uint32 status) {
    _status.fetch_and(~status, std::memory_order_release);
    _sem.signal();
}

void tls_session::discard_pending_handshake_state() {
    // A failed handshake or restored connection must not retain a partial
    // TLS handshake message from the previous protocol state.
    get_session_info(from_client).clear_handshake_fragment();
    get_session_info(from_server).clear_handshake_fragment();
    get_session_info(from_client).clear_key_update_response();
    get_session_info(from_server).clear_key_update_response();
    get_session_info(from_client).clear_key_update_request();
    get_session_info(from_server).clear_key_update_request();

    // A failed handshake must not carry an unauthenticated TLS 1.2 ticket
    // into a later connection. Keep an already activated ticket untouched.
    auto& secrets = _tls_protection.get_secrets();
    secrets.erase(tls_secret_t::new_session_ticket_pending);
    auto& ticket_state = get_session_info(from_server).get_keyvalue();
    ticket_state.set(session_ticket_pending, 0);
    ticket_state.set(session_ticket_pending_lifetime, 0);
    ticket_state.set(session_ticket_pending_timestamp, 0);

    // Discard only unconfirmed TLS 1.2 server-side ticket state. Previously
    // confirmed tickets and the independent TLS 1.3 PSK cache remain usable.
    discard_all_pending_tls1_2_resumption_tickets();
    discard_all_pending_tls13_resumption_tickets();
}

void tls_session::reset_session_status() {
    clear_tls13_client_signature_identity();
    clear_tls13_server_signature_identity();
    clear_tls13_peer_certificate_chains();
    _status.store(0, std::memory_order_release);
    _sem.signal();
    discard_pending_handshake_state();
    set_offered_resumption_tickets(std::vector<tls13_resumption_ticket>());
    set_offered_external_psks(std::vector<tls_external_psk>());
    set_offered_psks(std::vector<tls13_offered_psk>());
    clear_early_data_ticket();
    reset_certificate_request_contexts();
    // A fatal handshake reset must not expose the previous ClientHello's
    // extension offer to a subsequent handshake on this session object.
    _tls_protection.get_protection_context().clear_client_hello_extension_offer();

    // A fatal alert terminates the current connection. Reset the TLS flow as
    // well as the directional handshake cursors, so a replayed/new connection
    // cannot inherit the previous connection's HelloRetryRequest state.
    if (tls_flow_t::hello_retry_request == _tls_protection.get_flow()) {
        _tls_protection.set_flow(tls_flow_t::one_rtt);
    }
    get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    get_session_info(from_server).set_status(tls_handshake_type_t::client_hello);
}

void tls_session::restore_session_after_renegotiation_refusal() {
    const uint32 completed_status = session_status_client_finished | session_status_server_finished;
    discard_pending_handshake_state();
    get_session_info(from_client).set_status(tls_handshake_type_t::finished);
    get_session_info(from_server).set_status(tls_handshake_type_t::finished);
    _tls_protection.set_flow(tls_flow_t::one_rtt);

    // Publish the restored connection only after its directional cursors and
    // TLS flow are final. A queued ClientHello notification may wake the
    // composer before this signal; the atomic snapshot makes that safe too.
    _status.store(completed_status, std::memory_order_release);
    _sem.signal();
    if (_change_status_hook) {
        _change_status_hook(this, completed_status);
    }
}

uint32 tls_session::get_session_status() const { return _status.load(std::memory_order_acquire); }

void tls_session::compact_secrets_at_record_boundary() {
    // Handshake status bits are set while Finished is being serialized or parsed.
    // They do not by themselves mean its enclosing record has finished protection.
    // tls_record calls this only after encryption/decryption and scheduled epoch work.
    if ((0 == _kv.get(session_conf_lightweight_session)) || (session_type_t::tls != get_type())) {
        return;
    }

    const uint32 required_finished_status = session_status_server_finished | session_status_client_finished;
    const uint32 status = get_session_status();
    if (required_finished_status == (status & required_finished_status)) {
        _tls_protection.compact_secrets();
    }
}

void tls_session::mark_terminal() {
    bool was_terminal = _terminal.exchange(true, std::memory_order_acq_rel);
    if (false == was_terminal) {
        _sem.signal();
    }
}

bool tls_session::is_terminal() const { return _terminal.load(std::memory_order_acquire); }

return_t tls_session::wait_change_session_status(uint32 status, unsigned msec, bool waitall) {
    return_t ret = errorcode_t::mismatch;

    const bool infinite = ((unsigned)-1 == msec);
    const auto deadline = infinite ? std::chrono::steady_clock::time_point::max() : std::chrono::steady_clock::now() + std::chrono::milliseconds(msec);

#if defined DEBUG
    const unsigned notify_msec = _wait_status_notify_msec;
    const auto notify_hook = _wait_status_hook;
    struct timespec wait_started = {};
    struct timespec notify_deadline_ts = {};
    bool notify_enabled = (notify_msec > 0) && static_cast<bool>(notify_hook) && (errorcode_t::success == time_monotonic(wait_started));
    if (notify_enabled) {
        datetime notify_deadline(wait_started);
        notify_deadline += timespan_t(0, static_cast<int32>(notify_msec / 1000), static_cast<int32>(notify_msec % 1000));
        notify_enabled = (errorcode_t::success == notify_deadline.gettimespec(&notify_deadline_ts));
    }
    bool notified = false;

    auto notify_if_elapsed = [&]() {
        if (false == notify_enabled || notified) {
            return;
        }

        struct timespec current = {};
        if (errorcode_t::success != time_monotonic(current)) {
            notify_enabled = false;
            return;
        }

        datetime now(current);
        datetime notify_deadline(notify_deadline_ts);
        if (now < notify_deadline) {
            return;
        }

        struct timespec elapsed = {};
        unsigned elapsed_msec = notify_msec;
        if (errorcode_t::success == time_diff(elapsed, wait_started, current)) {
            const uint64 elapsed_value = static_cast<uint64>(elapsed.tv_sec) * 1000 + (static_cast<uint64>(elapsed.tv_nsec) + 999999) / 1000000;
            elapsed_msec = static_cast<unsigned>(std::min<uint64>(elapsed_value, std::numeric_limits<unsigned>::max()));
        }
        notified = true;
        notify_hook(this, status, elapsed_msec);
    };
#endif

    uint32 current_status = 0;
    while (1) {
        if (is_terminal()) {
            ret = errorcode_t::disconnect;
            break;
        }

        current_status = _status.load(std::memory_order_acquire);
        auto test = current_status & status;
        if ((waitall && (status == test)) || (false == waitall && (0 != test))) {
            ret = errorcode_t::success;
            break;
        }

#if defined DEBUG
        notify_if_elapsed();
#endif

        unsigned wait_msec = msec;
        if (false == infinite) {
            const auto remaining = deadline - std::chrono::steady_clock::now();
            if (remaining <= std::chrono::steady_clock::duration::zero()) {
                ret = errorcode_t::timeout;
                break;
            }
            auto remaining_msec = std::chrono::duration_cast<std::chrono::milliseconds>(remaining);
            if (remaining_msec < remaining) {
                ++remaining_msec;
            }
            wait_msec = static_cast<unsigned>(remaining_msec.count());
        }

#if defined DEBUG
        bool notify_slice_wait = false;
        if (notify_enabled && false == notified) {
            struct timespec current = {};
            if (errorcode_t::success == time_monotonic(current)) {
                struct timespec remaining_notify = {};
                if (errorcode_t::success == time_diff(remaining_notify, current, notify_deadline_ts)) {
                    const uint64 notify_remaining_msec =
                        static_cast<uint64>(remaining_notify.tv_sec) * 1000 + (static_cast<uint64>(remaining_notify.tv_nsec) + 999999) / 1000000;
                    const unsigned notify_wait_msec = static_cast<unsigned>(std::min<uint64>(notify_remaining_msec, std::numeric_limits<unsigned>::max()));
                    if (notify_wait_msec < wait_msec) {
                        wait_msec = notify_wait_msec;
                        notify_slice_wait = true;
                    }
                } else {
                    notify_enabled = false;
                }
            } else {
                notify_enabled = false;
            }
        }
#endif

        ret = _sem.wait(wait_msec);
        current_status = _status.load(std::memory_order_acquire);
        if (is_terminal()) {
            ret = errorcode_t::disconnect;
            break;
        }

        test = current_status & status;
        if ((waitall && (status == test)) || (false == waitall && (0 != test))) {
            ret = errorcode_t::success;
            break;
        }

#if defined DEBUG
        notify_if_elapsed();
        if ((errorcode_t::timeout == ret) && notify_slice_wait) {
            ret = errorcode_t::mismatch;
            continue;
        }
#endif

        if (0 == current_status) {
            if (errorcode_t::success == ret) {
                ret = errorcode_t::mismatch;
            }
            break;
        }

        if (errorcode_t::success != ret) {
            break;
        }
    }

#if defined DEBUG
    if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
        trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_protection, [&](basic_stream& dbs) -> void {
            dbs.println(ANSI_ESCAPE "1;34msession status %08x (wait%s %08x) %s" ANSI_ESCAPE "0m", current_status, waitall ? "all" : "", status,
                        status == (current_status & status) ? "true" : "false");
        });
    }
#endif

    return ret;
}

void tls_session::set_hook_wait_change_session_status(unsigned notify_msec, std::function<void(tls_session*, uint32, unsigned)> func) {
#if defined DEBUG
    _wait_status_notify_msec = notify_msec;
    _wait_status_hook = func;
#else
    (void)notify_msec;
    (void)func;
#endif
}

void tls_session::set_hook_change_session_status(std::function<return_t(tls_session*, uint32)> func) { _change_status_hook = func; }

void tls_session::set_hook_param(void* param) { _hook_param = param; }

void* tls_session::get_hook_param() { return _hook_param; }

t_key_value<uint16, uint16>& tls_session::get_keyvalue() { return _kv; }

tls_session::session_info& tls_session::get_session_info(tls_direction_t dir) {
    // critical_section_guard guard(_lock);
    tls_direction_t d = dir;
    if (client_initiated_bidi == dir) {
        d = from_client;
    } else if (server_initiated_bidi == dir) {
        d = from_server;
    }
    return _direction[d];
}

uint64 tls_session::get_recordno(tls_direction_t dir, protection_space_t space) { return get_session_info(dir).get_recordno(space); }

void tls_session::inc_recordno(tls_direction_t dir, protection_space_t space) { get_session_info(dir).inc_recordno(space); }

void tls_session::reset_recordno(tls_direction_t dir, protection_space_t space) {
    auto ver = get_tls_protection().get_tls_version();
    if ((tls1_3 == ver) || (dtls1_3 == ver)) {
        get_session_info(dir).reset_recordno(space);
    }
}

void tls_session::set_recordno(tls_direction_t dir, uint64 recno, protection_space_t space) { get_session_info(dir).set_recordno(recno, space); }

bool tls_session::register_certificate_request_context(const binary_t& context, bool pending) {
    critical_section_guard guard(_certificate_request_context_lock);
    for (const auto& registered : _certificate_request_contexts) {
        if (registered.size() == context.size()) {
            bool equal = true;
            for (size_t i = 0; i < context.size(); ++i) {
                if (registered[i] != context[i]) {
                    equal = false;
                    break;
                }
            }
            if (equal) {
                return false;
            }
        }
    }
    _certificate_request_contexts.push_back(context);
    if (pending) {
        _pending_certificate_request_contexts.push_back(context);
    }
    return true;
}

std::vector<binary_t> tls_session::get_pending_certificate_request_contexts() {
    critical_section_guard guard(_certificate_request_context_lock);
    return _pending_certificate_request_contexts;
}

bool tls_session::has_pending_certificate_request_context(const binary_t& context) {
    critical_section_guard guard(_certificate_request_context_lock);
    for (const auto& pending : _pending_certificate_request_contexts) {
        if (pending == context) {
            return true;
        }
    }
    return false;
}

bool tls_session::complete_pending_certificate_request_context(const binary_t& context) {
    critical_section_guard guard(_certificate_request_context_lock);
    for (auto iter = _pending_certificate_request_contexts.begin(); iter != _pending_certificate_request_contexts.end(); ++iter) {
        if (*iter == context) {
            _pending_certificate_request_contexts.erase(iter);
            _certificate_request_signature_algorithms.erase(context);
            _certificate_request_certificate_signature_algorithms.erase(context);
            _tls13_pha_client_identities.erase(context);
            return true;
        }
    }
    return false;
}

bool tls_session::set_certificate_request_signature_algorithms(const binary_t& context, const std::vector<tls_sigscheme_t>& algorithms) {
    if (algorithms.empty()) {
        return false;
    }

    critical_section_guard guard(_certificate_request_context_lock);
    for (const auto& pending : _pending_certificate_request_contexts) {
        if (pending == context) {
            _certificate_request_signature_algorithms[context] = algorithms;
            return true;
        }
    }
    return false;
}

bool tls_session::get_certificate_request_signature_algorithms(const binary_t& context, std::vector<tls_sigscheme_t>& algorithms) {
    critical_section_guard guard(_certificate_request_context_lock);
    auto iter = _certificate_request_signature_algorithms.find(context);
    if (_certificate_request_signature_algorithms.end() == iter) {
        return false;
    }

    algorithms = iter->second;
    return true;
}

bool tls_session::get_pha_certificate_response_signature_algorithms(std::vector<tls_sigscheme_t>& algorithms) {
    critical_section_guard guard(_certificate_request_context_lock);
    if (false == _pha_certificate_response_active) {
        return false;
    }

    auto iter = _certificate_request_signature_algorithms.find(_pha_certificate_response_context);
    if (_certificate_request_signature_algorithms.end() == iter) {
        return false;
    }

    algorithms = iter->second;
    return true;
}

bool tls_session::set_certificate_request_certificate_signature_algorithms(const binary_t& context, const std::vector<tls_sigscheme_t>& algorithms) {
    if (algorithms.empty()) {
        return false;
    }

    critical_section_guard guard(_certificate_request_context_lock);
    bool found = false;
    for (const auto& pending : _pending_certificate_request_contexts) {
        if (pending == context) {
            _certificate_request_certificate_signature_algorithms[context] = algorithms;
            found = true;
            break;
        }
    }
    return found;
}

bool tls_session::get_certificate_request_certificate_signature_algorithms(const binary_t& context, std::vector<tls_sigscheme_t>& algorithms) {
    critical_section_guard guard(_certificate_request_context_lock);
    auto iter = _certificate_request_certificate_signature_algorithms.find(context);
    if (_certificate_request_certificate_signature_algorithms.end() != iter) {
        algorithms = iter->second;
        return true;
    }

    // RFC 9846: when signature_algorithms_cert is absent, use signature_algorithms.
    auto fallback = _certificate_request_signature_algorithms.find(context);
    if (_certificate_request_signature_algorithms.end() == fallback) {
        return false;
    }

    algorithms = fallback->second;
    return true;
}

bool tls_session::get_pha_certificate_response_certificate_signature_algorithms(std::vector<tls_sigscheme_t>& algorithms) {
    critical_section_guard guard(_certificate_request_context_lock);
    if (false == _pha_certificate_response_active) {
        return false;
    }

    auto iter = _certificate_request_certificate_signature_algorithms.find(_pha_certificate_response_context);
    if (_certificate_request_certificate_signature_algorithms.end() != iter) {
        algorithms = iter->second;
        return true;
    }

    // RFC 9846: an omitted signature_algorithms_cert inherits the request's
    // signature_algorithms list for certificate-chain signature policy.
    auto fallback = _certificate_request_signature_algorithms.find(_pha_certificate_response_context);
    if (_certificate_request_signature_algorithms.end() == fallback) {
        return false;
    }

    algorithms = fallback->second;
    return true;
}

void tls_session::set_pha_certificate_response(const binary_t& context, bool certificate_present) {
    critical_section_guard guard(_certificate_request_context_lock);
    _pha_certificate_response_context = context;
    _pha_certificate_response_has_certificate = certificate_present;
    _pha_certificate_response_certificate_seen = false;
    _pha_certificate_response_certificate_verified = false;
    _pha_certificate_response_sequence_complete = false;
    _pha_certificate_response_active = true;
}

bool tls_session::is_pha_certificate_response_active() {
    critical_section_guard guard(_certificate_request_context_lock);
    return _pha_certificate_response_active;
}

bool tls_session::pha_certificate_response_has_certificate() {
    critical_section_guard guard(_certificate_request_context_lock);
    return _pha_certificate_response_active && _pha_certificate_response_has_certificate;
}

void tls_session::mark_pha_certificate_response_certificate() {
    critical_section_guard guard(_certificate_request_context_lock);
    if (_pha_certificate_response_active) {
        _pha_certificate_response_certificate_seen = true;
    }
}

void tls_session::mark_pha_certificate_response_certificate_verified() {
    critical_section_guard guard(_certificate_request_context_lock);
    if (_pha_certificate_response_active && _pha_certificate_response_has_certificate) {
        _pha_certificate_response_certificate_verified = true;
    }
}

bool tls_session::pha_certificate_response_certificate_verified() {
    critical_section_guard guard(_certificate_request_context_lock);
    return _pha_certificate_response_active && _pha_certificate_response_has_certificate && _pha_certificate_response_certificate_verified;
}

bool tls_session::is_expected_pha_certificate_response_message(tls_handshake_type_t type) {
    critical_section_guard guard(_certificate_request_context_lock);
    if ((false == _pha_certificate_response_active) || _pha_certificate_response_sequence_complete) {
        return true;
    }

    if (false == _pha_certificate_response_certificate_seen) {
        return tls_handshake_type_t::certificate == type;
    }
    if (_pha_certificate_response_has_certificate && (false == _pha_certificate_response_certificate_verified)) {
        return tls_handshake_type_t::certificate_verify == type;
    }
    return tls_handshake_type_t::finished == type;
}

bool tls_session::mark_pha_certificate_response_finished() {
    critical_section_guard guard(_certificate_request_context_lock);
    if (false == _pha_certificate_response_active) {
        return false;
    }

    bool found = false;
    for (auto iter = _pending_certificate_request_contexts.begin(); iter != _pending_certificate_request_contexts.end(); ++iter) {
        if (*iter == _pha_certificate_response_context) {
            _pending_certificate_request_contexts.erase(iter);
            _certificate_request_signature_algorithms.erase(_pha_certificate_response_context);
            _certificate_request_certificate_signature_algorithms.erase(_pha_certificate_response_context);
            _tls13_pha_client_identities.erase(_pha_certificate_response_context);
            found = true;
            break;
        }
    }
    if (false == found) {
        return false;
    }

    _pha_certificate_response_context.clear();
    _pha_certificate_response_active = false;
    _pha_certificate_response_has_certificate = false;
    _pha_certificate_response_certificate_seen = false;
    _pha_certificate_response_certificate_verified = false;
    _pha_certificate_response_sequence_complete = true;
    return true;
}

void tls_session::reset_certificate_request_contexts() {
    critical_section_guard guard(_certificate_request_context_lock);
    _certificate_request_contexts.clear();
    _pending_certificate_request_contexts.clear();
    _certificate_request_signature_algorithms.clear();
    _certificate_request_certificate_signature_algorithms.clear();
    _tls13_pha_client_identities.clear();
    _pha_certificate_response_context.clear();
    _pha_certificate_response_active = false;
    _pha_certificate_response_has_certificate = false;
    _pha_certificate_response_certificate_seen = false;
    _pha_certificate_response_certificate_verified = false;
    _pha_certificate_response_sequence_complete = false;
}

void tls_session::addref() { _shared.addref(); }

void tls_session::release() { _shared.delref(); }

void tls_session::schedule(tls_handshake* handshake) {
    if (handshake) {
        critical_section_guard guard(_lock);
        handshake->addref();
        _handshake_que.push(handshake);
    }
}

void tls_session::run_scheduled(tls_direction_t dir) {
    critical_section_guard guard(_lock);
    while (false == _handshake_que.empty()) {
        auto handshake = _handshake_que.front();
        handshake->run_scheduled(dir);
        handshake->release();
        _handshake_que.pop();
    }
}

void tls_session::schedule_extension(tls_extension* extension) {
    if (extension) {
        critical_section_guard guard(_lock);
        extension->addref();
        _extension_list.push_back(extension);
    }
}

void tls_session::select_into_scheduled_extension(tls_extensions* extensions, tls_handshake* handshake) {
    if (extensions) {
        critical_section_guard guard(_lock);
        for (const auto& ext : _extension_list) {
            extensions->add(ext, true);
            if ((nullptr != handshake) && (errorcode_t::success == extensions->get_returncode())) {
                ext->set_handshake(handshake);
            }
            ext->release();
        }
        _extension_list.clear();
    }
}

void tls_session::select_into_scheduled_extension(tls_extensions* extensions, tls_extension_type_t type, tls_handshake* handshake) {
    if (extensions) {
        critical_section_guard guard(_lock);
        for (auto iter = _extension_list.begin(); iter != _extension_list.end(); iter++) {
            auto ext = *iter;
            if (ext->get_type() == type) {
                auto ret = extensions->add(ext, true);
                if ((errorcode_t::success == ret) && (nullptr != handshake)) {
                    ext->set_handshake(handshake);
                }
                ext->release();

                _extension_list.erase(iter);
                break;
            }
        }
    }
}

void tls_session::clear_scheduled_extensions() {
    critical_section_guard guard(_lock);
    for (auto iter = _extension_list.begin(); iter != _extension_list.end(); iter++) {
        auto ext = *iter;
        ext->release();
    }
    _extension_list.clear();
}

void tls_session::push_alert(tls_direction_t dir, tls_alertlevel_t level, tls_alertdesc_t desc) { get_session_info(dir).push_alert(level, desc); }

void tls_session::get_alert(tls_direction_t dir, std::function<void(tls_alertlevel_t, tls_alertdesc_t)> func, uint8 flags) {
    get_session_info(dir).get_alert(func, flags);
}

bool tls_session::has_alert(tls_direction_t dir, tls_alertlevel_t level) { return get_session_info(dir).has_alert(level); }

}  // namespace net
}  // namespace hotplace
