#pragma once
#include "resource_ids.h"
#include <imgui.h>
#include <cmath>
#include <stdexcept>
#include <windows.h>

namespace yl {
// Unicode assignments from Font Awesome Free 6.7.2 Solid.
enum class action_icon : ImWchar {
    plus = 0x2b,
    check = 0xf00c,
    close = 0xf00d,
    power = 0xf011,
    back = 0xf060,
    minus = 0xf068,
    down = 0xf078,
    globe = 0xf0ac,
    copy = 0xf0c5,
    save = 0xf0c7,
    terminal = 0xf120,
    paper_plane = 0xf1d8,
    trash = 0xf2ed,
    pen = 0xf304,
    network = 0xf6ff
};
inline ImFont *load_icons(float scale) {
    static constexpr ImWchar ranges[] = {0x2b,   0x2b,   0xf00c, 0xf00d, 0xf011, 0xf011, 0xf060,
                                         0xf060, 0xf068, 0xf068, 0xf078, 0xf078, 0xf0ac, 0xf0ac,
                                         0xf0c5, 0xf0c5, 0xf0c7, 0xf0c7, 0xf120, 0xf120, 0xf1d8,
                                         0xf1d8, 0xf2ed, 0xf2ed, 0xf304, 0xf304, 0xf6ff, 0xf6ff, 0};
    auto resource = FindResourceW(nullptr, MAKEINTRESOURCEW(yl_icon_font), RT_RCDATA);
    auto bytes = LockResource(LoadResource(nullptr, resource));
    if (!bytes)
        throw std::runtime_error("Не удалось загрузить иконки Font Awesome.");
    ImFontConfig cfg;
    cfg.FontDataOwnedByAtlas = false;
    return ImGui::GetIO().Fonts->AddFontFromMemoryTTF(
        bytes, static_cast<int>(SizeofResource(nullptr, resource)), 15.f * scale, &cfg, ranges);
}
inline void draw_icon(ImDrawList &draw, ImFont *font, action_icon icon, ImVec2 center, ImU32 color) {
    auto code = static_cast<ImWchar>(icon);
    const auto *glyph = font->FindGlyph(code);
    // Center the visible outline, including the asymmetric bearings of the pen and chevron.
    ImVec2 pos{std::round(center.x - (glyph->X0 + glyph->X1) * .5f),
               std::round(center.y - (glyph->Y0 + glyph->Y1) * .5f)};
    font->RenderChar(&draw, font->FontSize, pos, color, code);
}
} // namespace yl
