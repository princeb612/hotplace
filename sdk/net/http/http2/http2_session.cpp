/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_session.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/2 connection state construction.
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/net/http/http2/http2_session.hpp>

namespace hotplace {
namespace net {

http2_session::http2_session() : _enable_push(false) {}

}  // namespace net
}  // namespace hotplace
