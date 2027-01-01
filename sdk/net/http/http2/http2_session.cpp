/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http2_session.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   HTTP/2 connection state and flow-controlled response scheduling.
 *
 * Revision History
 * Date         Name                Description
 */

#include <algorithm>
#include <hotplace/sdk/net/http/http2/http2_frame_data.hpp>
#include <hotplace/sdk/net/http/http2/http2_session.hpp>

namespace hotplace {
namespace net {

http2_session::http2_session()
    : _send_connection_window(65535), _receive_connection_window(65535), _peer_initial_window_size(65535), _local_initial_window_size(0xa00000), _enable_push(false) {}

return_t http2_session::queue_response(uint32 stream_id, const binary_t& header_frames, const binary_t& body, bool data_frame, binary_t& output) {
    return_t ret = errorcode_t::success;
    critical_section_guard guard(_lock);

    if (0 == stream_id) {
        return errorcode_t::invalid_parameter;
    }
    if (_pending_responses.end() != _pending_responses.find(stream_id)) {
        return errorcode_t::invalid_parameter;
    }

    output.insert(output.end(), header_frames.begin(), header_frames.end());
    if (false == data_frame) {
        _send_stream_windows.erase(stream_id);
        return ret;
    }

    _send_stream_windows.emplace(stream_id, static_cast<std::int64_t>(_peer_initial_window_size));
    pending_response_t pending;
    pending.body = body;
    pending.data_frame = true;
    _pending_responses.emplace(stream_id, pending);

    ret = flush_pending_response(stream_id, output);
    if (errorcode_t::success != ret) {
        _pending_responses.erase(stream_id);
        _send_stream_windows.erase(stream_id);
    } else if (_pending_responses.end() == _pending_responses.find(stream_id)) {
        _send_stream_windows.erase(stream_id);
    }
    return ret;
}

return_t http2_session::flush_pending_response(uint32 stream_id, binary_t& output) {
    return_t ret = errorcode_t::success;
    auto pending_iter = _pending_responses.find(stream_id);
    if (_pending_responses.end() == pending_iter) {
        return ret;
    }

    auto window_iter = _send_stream_windows.emplace(stream_id, static_cast<std::int64_t>(_peer_initial_window_size)).first;
    pending_response_t& pending = pending_iter->second;

    if (pending.body.empty()) {
        if (pending.data_frame) {
            http2_frame_data frame;
            frame.set_stream_id(stream_id).set_flags(h2_flag_end_stream);
            ret = frame.write(output);
        }
        if (errorcode_t::success == ret) {
            _pending_responses.erase(pending_iter);
            _send_stream_windows.erase(stream_id);
        }
        return ret;
    }

    constexpr size_t max_data_frame_payload = 16384;
    while (pending.offset < pending.body.size()) {
        const std::int64_t available = std::min(_send_connection_window, window_iter->second);
        if (available <= 0) {
            break;
        }

        const size_t remaining = pending.body.size() - pending.offset;
        const size_t chunk_size = std::min(remaining, std::min(max_data_frame_payload, static_cast<size_t>(available)));
        binary_t chunk(pending.body.begin() + pending.offset, pending.body.begin() + pending.offset + chunk_size);

        http2_frame_data frame;
        frame.set_stream_id(stream_id);
        frame.set_flags((pending.offset + chunk_size == pending.body.size()) ? h2_flag_end_stream : 0);
        frame.set_data(chunk);
        ret = frame.write(output);
        if (errorcode_t::success != ret) {
            break;
        }

        pending.offset += chunk_size;
        _send_connection_window -= static_cast<std::int64_t>(chunk_size);
        window_iter->second -= static_cast<std::int64_t>(chunk_size);
    }

    if ((errorcode_t::success == ret) && (pending.offset == pending.body.size())) {
        _pending_responses.erase(pending_iter);
        _send_stream_windows.erase(stream_id);
    }
    return ret;
}

return_t http2_session::flush_pending_responses(uint32 stream_id, binary_t& output) {
    return_t ret = errorcode_t::success;
    if (0 == stream_id) {
        auto iter = _pending_responses.begin();
        while (_pending_responses.end() != iter) {
            const uint32 current_stream_id = iter->first;
            ++iter;
            ret = flush_pending_response(current_stream_id, output);
            if (errorcode_t::success != ret) {
                break;
            }
        }
    } else {
        ret = flush_pending_response(stream_id, output);
    }
    return ret;
}

}  // namespace net
}  // namespace hotplace
