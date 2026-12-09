#pragma once
#include <cstdint>
#include <optional>
#include <stop_token>
#include <string>

namespace yl {
struct geo_location {
    double lat, lon;
    std::string country{};
};
std::optional<geo_location> lookup_location(const std::string &ipv4);
std::optional<geo_location> locate_client(uint32_t interface_index, std::stop_token stop);
} // namespace yl
