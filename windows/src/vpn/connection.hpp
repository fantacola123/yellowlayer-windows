#pragma once
#include "vpn/protocol.hpp"
#include "vpn/geolocation.hpp"
#include <thread>

namespace yl {
inline constexpr UINT status_message = WM_APP + 1, done_message = WM_APP + 2, log_message = WM_APP + 3,
                      map_message = WM_APP + 4;
struct map_points {
    std::optional<geo_location> origin, server;
};
class connection_worker {
  public:
    void start(HWND window, std::string bundle);
    bool active() const { return thread.joinable(); }
    bool stopping() const { return thread.get_stop_token().stop_requested(); }
    bool cancel() { return thread.request_stop(); }
    void finish() {
        if (active())
            thread.join();
    }

  private:
    static void run(HWND window, std::string bundle, std::stop_token token);
    std::jthread thread;
};
} // namespace yl
