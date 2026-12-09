#pragma once
#include "vpn/geolocation.hpp"
#include <imgui.h>

namespace yl {
struct globe_vector {
    float x, y, z;
    globe_vector operator*(float f) const { return {x * f, y * f, z * f}; }
    globe_vector operator+(globe_vector v) const { return {x + v.x, y + v.y, z + v.z}; }
    float dot(globe_vector v) const { return x * v.x + y * v.y + z * v.z; }
    globe_vector cross(globe_vector v) const {
        return {y * v.z - z * v.y, z * v.x - x * v.z, x * v.y - y * v.x};
    }
};
class orbit_globe {
    globe_vector eye{}, right{}, start_eye{}, start_right{};
    std::optional<geo_location> origin, server;
    float zoom = 1, start_zoom = 1, elapsed = 0, retract_from = 0, retract_time = 0;
    float warmth = 0;
    bool flying = false, was_connected = false;

    float progress = 0;

  public:
    bool has_route_line() const { return progress > 0; }
    orbit_globe();
    void advance(float dt, bool connected, bool motion);
    void route(std::optional<geo_location> from, std::optional<geo_location> to);
    void draw(ImVec2 center, float radius, ImTextureID earth, bool interactive);
};
} // namespace yl
