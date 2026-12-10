/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls12_resumption_ticket_store.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Version-specific TLS resumption-ticket store API.
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

void tls12_resumption_ticket_store::store(const tls12_resumption_ticket& ticket) { store_ticket(_tickets, ticket); }

std::vector<tls12_resumption_ticket> tls12_resumption_ticket_store::get() { return get_tickets(_tickets); }

bool tls12_resumption_ticket_store::find(const binary_t& identity, tls12_resumption_ticket& ticket) { return find_ticket(_tickets, identity, ticket); }

void tls12_resumption_ticket_store::remove(const binary_t& identity) { remove_ticket(_tickets, identity); }

}  // namespace net
}  // namespace hotplace
