#pragma once

#include "platform/network.h"
#include <windows.h>
#include <cstdint>
#include <functional>
#include <optional>
#include <stop_token>
#include <string>

namespace yl {

struct vpn_session {
    std::string config;
    std::string host_key;
    std::string endpoint_ipv4;
};

struct cancelled {};

using log_callback = std::function<void(const std::string &)>;
vpn_session negotiate(const std::string &bundle, std::stop_token stop, const log_callback &log = {},
                      bool pin_transport = true, std::optional<uint16_t> listen_port = std::nullopt,
                      const std::function<void(uint32_t)> &transport_ready = {}, bool allow_lan = false);
bool valid_bundle(const std::string &value);
void send_control(bool disconnect) noexcept;

} // namespace yl
