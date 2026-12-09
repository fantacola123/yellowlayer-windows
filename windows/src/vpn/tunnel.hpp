#pragma once

#include "vpn/protocol.hpp"
#include <cstdint>
#include <filesystem>

namespace yl {

class vpn_tunnel {
  public:
    vpn_tunnel();
    ~vpn_tunnel();
    vpn_tunnel(const vpn_tunnel &) = delete;
    vpn_tunnel &operator=(const vpn_tunnel &) = delete;
    void start(vpn_session &session);
    bool running() const;
    bool handshaken(const std::string &host_key, std::string &diagnostic) const;
    void read_log(const log_callback &log);
    bool stop() noexcept;

  private:
    std::filesystem::path folder_;
    std::filesystem::path engine_log_;
    std::wstring name_;
    uint32_t next_log_ = 0;
    SC_HANDLE service_ = nullptr;
};

} // namespace yl
