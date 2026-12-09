#include "ui/globe.hpp"
#include "ui/brand.hpp"
#include <array>
#include <algorithm>
#include <cmath>
#include <numbers>

namespace yl {
namespace {
constexpr float pi = std::numbers::pi_v<float>, rad = pi / 180;
using direction = globe_vector;
direction unit(float lat, float lon) { return {cosf(lat) * cosf(lon), cosf(lat) * sinf(lon), sinf(lat)}; }
direction unit(geo_location loc) { return unit(float(loc.lat) * rad, float(loc.lon) * rad); }
direction normalized(direction v) { return v * (1.f / sqrtf(v.dot(v))); }
direction rotate(direction v, direction axis, float angle) {
    const float c = cosf(angle), s = sinf(angle);
    return v * c + axis.cross(v) * s + axis * (axis.dot(v) * (1 - c));
}
struct great_circle {
    direction from, to, axis;
    float angle;
    great_circle(direction a, direction b) : from(a), to(b) {
        axis = a.cross(b);
        float length = sqrtf(axis.dot(axis));
        angle = atan2f(length, std::clamp(a.dot(b), -1.f, 1.f));
        if (length > 1e-6f)
            axis = axis * (1 / length);
        else
            axis = normalized(a.cross(std::abs(a.z) < .8f ? direction{0, 0, 1} : direction{1, 0, 0}));
    }
    direction point(float t) const { return t >= 1 ? to : rotate(from, axis, angle * t); }
    direction transport(direction tangent, float t) const { return rotate(tangent, axis, angle * t); }
};
float ease(float t) {
    t = std::clamp(t, 0.f, 1.f);
    return std::clamp(t * t * t * (t * (t * 6 - 15) + 10), 0.f, 1.f);
}
constexpr int slices = 96, rings = 48, cols = slices + 1;
struct sphere_vertex {
    direction normal;
    ImVec2 uv;
};
const auto sphere = [] {
    std::array<sphere_vertex, cols *(rings + 1)> vertices{};
    for (int y = 0; y <= rings; ++y)
        for (int x = 0; x <= slices; ++x) {
            float u = float(x) / slices, v = float(y) / rings;
            vertices[y * cols + x] = {unit((.5f - v) * pi, (u - .5f) * 2 * pi), {u, v}};
        }
    return vertices;
}();
} // namespace
orbit_globe::orbit_globe() : eye(unit(22 * rad, 10 * rad)), right{-sinf(10 * rad), cosf(10 * rad), 0} {}
void orbit_globe::route(std::optional<geo_location> from, std::optional<geo_location> to) {
    origin = from;
    server = to;
    progress = retract_from = 0;
    flying = was_connected = false;
}
void orbit_globe::advance(float dt, bool connected, bool motion) {
    float tint_step = motion ? dt / .8f : 1.f;
    warmth = std::clamp(warmth + (connected ? tint_step : -tint_step), 0.f, 1.f);
    if (connected != was_connected) {
        if (connected) {
            elapsed = 0;
            start_eye = eye;
            start_right = right;
            start_zoom = zoom;
            flying = origin.has_value() || server.has_value();
        } else {
            flying = false;
            retract_from = progress;
            retract_time = 0;
        }
        was_connected = connected;
    }
    if (!flying) {
        zoom = motion ? std::lerp(zoom, 1.f, -std::expm1(-6.f * dt)) : 1.f;
        if (zoom < 1.001f)
            zoom = 1;
        if (connected)
            progress = motion ? std::min(1.f, progress + dt / .85f) : 1.f;
        else {
            retract_time += dt;
            progress = motion ? retract_from * (1 - ease(retract_time / .85f)) : 0;
        }
        return;
    }
    constexpr float approach = 1.15f, travel = 2.15f, retreat = 1.3f, close_zoom = 1.95f;
    elapsed += dt;
    const bool both = origin && server;
    direction first = unit(origin ? *origin : *server), last = unit(server ? *server : *origin);
    great_circle approach_arc(start_eye, first), path(first, last);
    if (!motion || !both) {
        great_circle focus(start_eye, both ? path.point(.5f) : first);
        float t = motion ? ease(elapsed / approach) : 1.f;
        eye = focus.point(t);
        right = focus.transport(start_right, t);
        zoom = std::lerp(start_zoom, 1.f, t);
        progress = 1;
        flying = t < 1;
    } else if (elapsed < approach) {
        float t = ease(elapsed / approach);
        eye = approach_arc.point(t);
        right = approach_arc.transport(start_right, t);
        zoom = std::lerp(start_zoom, close_zoom, t);
        progress = 0;
    } else {
        // Parallel transport keeps the horizon continuous across the poles and the date line.
        float retreat_t = ease((elapsed - approach - travel) / retreat);
        progress = ease((elapsed - approach) / travel);
        float track = progress - .5f * retreat_t;
        eye = path.point(track);
        auto initial_right = approach_arc.transport(start_right, 1);
        right = path.transport(initial_right, track);
        if (retreat_t > 0) {
            // Level the final overview gradually after following the curved route.
            direction midpoint = path.point(.5f), east = direction{0, 0, 1}.cross(midpoint);
            if (east.dot(east) > 1e-6f) {
                direction arriving = path.transport(initial_right, .5f);
                float roll = atan2f(midpoint.dot(arriving.cross(east)), arriving.dot(east));
                right = rotate(right, eye, roll * retreat_t);
            }
        }
        zoom = std::lerp(close_zoom, 1.f, retreat_t);
        flying = elapsed < approach + travel + retreat;
    }
}
void orbit_globe::draw(ImVec2 center, float radius, ImTextureID earth, bool interactive) {
    auto &draw = *ImGui::GetWindowDrawList();
    auto clip_min = draw.GetClipRectMin(), clip_max = draw.GetClipRectMax();
    float reach = radius * zoom;
    ImVec2 min{std::max(clip_min.x, center.x - reach), std::max(clip_min.y, center.y - reach)};
    ImGui::SetCursorScreenPos(min);
    ImGui::BeginDisabled(!interactive);
    ImGui::InvisibleButton("##earth",
                           {std::max(1.f, std::min(clip_max.x, center.x + reach) - min.x),
                            std::max(1.f, std::min(clip_max.y, center.y + reach) - min.y)},
                           ImGuiButtonFlags_EnableNav);
    auto &io = ImGui::GetIO();
    float yaw = 0, pitch = 0;
    if (interactive && ImGui::IsItemActive() && ImGui::IsMouseDragging(0)) {
        yaw = -io.MouseDelta.x * 65 * rad / (radius * zoom);
        pitch = io.MouseDelta.y * 65 * rad / (radius * zoom);
    }
    if (interactive && ImGui::IsItemFocused()) {
        yaw += 3 * rad *
               (int(ImGui::IsKeyPressed(ImGuiKey_RightArrow)) - int(ImGui::IsKeyPressed(ImGuiKey_LeftArrow)));
        pitch += 3 * rad *
                 (int(ImGui::IsKeyPressed(ImGuiKey_UpArrow)) - int(ImGui::IsKeyPressed(ImGuiKey_DownArrow)));
    }
    ImGui::EndDisabled();
    if (yaw || pitch) {
        flying = false;
        auto up = normalized(eye.cross(right));
        right = normalized(rotate(right, up, yaw));
        eye = normalized(rotate(rotate(eye, up, yaw), right, -pitch));
        right = normalized(eye.cross(right).cross(eye));
    }
    direction up = eye.cross(right);
    auto project = [&](direction p, float elevation = 0.f) {
        float r = radius * zoom * (1 + elevation);
        return ImVec2(center.x + r * p.dot(right), center.y - r * p.dot(up));
    };
    // Emit only the facing hemisphere. A single indexed mesh retains the dot mask across the date line.
    std::array<ImDrawIdx, slices * rings * 6> indices;
    int count = 0;
    for (int y = 0; y < rings; ++y)
        for (int x = 0; x < slices; ++x) {
            int a = y * cols + x, b = a + 1, c = a + cols, d = c + 1;
            if ((sphere[a].normal + sphere[d].normal).dot(eye) <= 0)
                continue;
            for (int i : {a, b, c, b, d, c})
                indices[count++] = ImDrawIdx(i);
        }
    draw.PushTextureID(earth);
    draw.PrimReserve(count, static_cast<int>(sphere.size()));
    const auto base = draw._VtxCurrentIdx;
    for (int i = 0; i < count; ++i)
        draw.PrimWriteIdx(ImDrawIdx(base + indices[i]));
    const float tint = ease(warmth);
    const float green = 1.f - .09f * tint, blue = 1.f - .42f * tint;
    for (const auto &v : sphere) {
        float light = std::clamp(
            .24f + .53f * v.normal.dot(eye) - .45f * v.normal.dot(right) + .52f * v.normal.dot(up), 0.f, 1.f);
        int tone = int(79 + 176 * light);
        draw.PrimWriteVtx(project(v.normal), v.uv,
                          IM_COL32(tone, std::lround(tone * green), std::lround(tone * blue), 255));
    }
    draw.PopTextureID();
    if (origin && server && progress > 0) {
        great_circle path(unit(*origin), unit(*server));
        ImVec2 previous{};
        bool visible = false;
        for (int i = 0; i <= 96; ++i) {
            float t = progress * i / 96;
            direction p = path.point(t);
            ImVec2 q = project(p, .16f * sinf(t * pi));
            bool front = p.dot(eye) > 0;
            if (visible && front)
                draw.AddLine(previous, q, brand_yellow, std::max(1.6f, radius * .008f));
            visible = front;
            previous = q;
        }
    }
    auto marker = [&](const std::optional<geo_location> &loc, bool remote) {
        if (!loc || unit(*loc).dot(eye) < .015f)
            return;
        auto p = project(unit(*loc));
        float r = std::clamp(radius * .021f, 3.8f, 8.f);
        draw.AddCircleFilled(p, r + 2, IM_COL32(16, 16, 16, 240), 24);
        draw.AddCircleFilled(p, r, remote ? IM_COL32_WHITE : IM_COL32(40, 40, 40, 255), 24);
        draw.AddCircle(p, r, IM_COL32_WHITE, 24, 1.3f);
    };
    marker(origin, false);
    marker(server, true);
}
} // namespace yl
