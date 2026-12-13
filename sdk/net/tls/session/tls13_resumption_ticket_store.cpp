/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls13_resumption_ticket_store.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Version-specific TLS resumption-ticket store API.
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/net/tls/tls_secret_buffer_guard.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

tls13_resumption_ticket_store::~tls13_resumption_ticket_store() {
    critical_section_guard guard(_lock);
    for (auto& ticket : _tickets) {
        // Ticket PSKs are long-lived credentials; erase the active bytes before
        // the vector releases or reuses their storage.
        hotplace::detail::secure_clear_tls_buffer(ticket.psk);
    }
    _tickets.clear();
}

void tls13_resumption_ticket_store::store(const tls13_resumption_ticket& ticket) {
    critical_section_guard guard(_lock);
    for (auto& active : _tickets) {
        if (active.identity == ticket.identity) {
            hotplace::detail::secure_clear_tls_buffer(active.psk);
            active = ticket;
            return;
        }
    }
    _tickets.emplace_back(ticket);
}

std::vector<tls13_resumption_ticket> tls13_resumption_ticket_store::get() { return get_tickets(_tickets); }

bool tls13_resumption_ticket_store::find(const binary_t& identity, tls13_resumption_ticket& ticket) { return find_ticket(_tickets, identity, ticket); }

void tls13_resumption_ticket_store::remove(const binary_t& identity) {
    critical_section_guard guard(_lock);
    for (auto it = _tickets.begin(); it != _tickets.end();) {
        if (it->identity == identity) {
            hotplace::detail::secure_clear_tls_buffer(it->psk);
            it = _tickets.erase(it);
        } else {
            ++it;
        }
    }
}

}  // namespace net
}  // namespace hotplace
