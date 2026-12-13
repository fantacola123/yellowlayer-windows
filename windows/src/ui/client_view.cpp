#include "ui/client_view.hpp"
#include "resource_ids.h"
#include "ui/brand.hpp"
#include <misc/cpp/imgui_stdlib.h>
#include <winrt/base.h>
#include <shellapi.h>
#include <algorithm>
#include <cmath>

namespace yl {
namespace {
ImVec4 gray(float v, float a = 1) { return {v, v, v, a}; }
constexpr auto fixed_window = ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove |
                              ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoScrollWithMouse |
                              ImGuiWindowFlags_NoScrollbar;
void wipe(std::string &s) {
    if (!s.empty())
        SecureZeroMemory(s.data(), s.size());
    s.clear();
}
void mute(const char *s) { ImGui::TextColored(gray(.62f), "%s", s); }
void brand(ImDrawList &draw, ImVec2 center, float scale) {
    // The tilted brim and recessed crown follow the supplied yellow hat.
    constexpr float angle = -.27f;
    auto point = [&](float x, float y) {
        return ImVec2(center.x + scale * (x * std::cos(angle) - y * std::sin(angle)),
                      center.y + scale * (x * std::sin(angle) + y * std::cos(angle)));
    };
    constexpr ImU32 shade = IM_COL32(221, 148, 5, 255);
    draw.AddEllipseFilled(point(0, 2.4f), {16 * scale, 5.3f * scale}, brand_yellow, angle, 48);
    draw.PathLineTo(point(-8.4f, 1.8f));
    draw.PathLineTo(point(-8, -3.3f));
    draw.PathBezierCubicCurveTo(point(-5, -6.8f), point(5, -6.8f), point(8, -3.3f));
    draw.PathLineTo(point(8.4f, 1.8f));
    draw.PathBezierCubicCurveTo(point(5.5f, 4.2f), point(-5.5f, 4.2f), point(-8.4f, 1.8f));
    draw.PathFillConvex(shade);
    draw.AddEllipseFilled(point(0, -3.1f), {8.2f * scale, 3.2f * scale}, brand_yellow, angle, 36);
}
} // namespace
bool client_view::button(action_icon symbol, const char *label, ImVec2 size, bool primary, bool icon_only) {
    ImGui::PushID(label);
    auto id = ImGui::GetID(label);
    auto storage = ImGui::GetStateStorage();
    float t = storage->GetFloat(id);
    ImGui::PushStyleColor(ImGuiCol_Button, gray(primary ? .90f + t * .09f : .15f + t * .08f));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, gray(primary ? .90f + t * .09f : .15f + t * .08f));
    ImGui::PushStyleColor(ImGuiCol_ButtonActive, gray(primary ? .78f : .27f));
    if (primary)
        ImGui::PushStyleColor(ImGuiCol_Text, gray(.055f));
    bool pressed = ImGui::Button("##action", size);
    auto p = ImGui::GetItemRectMin();
    auto box = ImGui::GetItemRectSize();
    auto &draw = *ImGui::GetWindowDrawList();
    auto color = ImGui::GetColorU32(ImGuiCol_Text);
    auto text = ImGui::CalcTextSize(label);
    float slot = std::round(16 * scale), gap = std::round(8 * scale);
    float center_y = p.y + box.y * .5f;
    float left = p.x + (box.x - slot - (icon_only ? 0.f : gap + text.x)) * .5f;
    draw_icon(draw, icons, symbol, {left + slot * .5f, center_y}, color);
    if (!icon_only)
        draw.AddText({std::round(left + slot + gap), std::round(center_y - text.y * .5f)}, color, label);
    if (icon_only)
        ImGui::SetItemTooltip("%s", label);
    const float target = ImGui::IsItemHovered() ? 1.f : 0.f;
    storage->SetFloat(id, std::lerp(t, target, 1 - std::exp(-18 * ImGui::GetIO().DeltaTime)));
    ImGui::PopStyleColor(primary ? 4 : 3);
    ImGui::PopID();
    return pressed;
}
client_view::~client_view() {
    if (icon)
        DestroyIcon(icon);
    wipe(key);
}
void client_view::initialize(HWND handle) {
    window = handle;
    profiles = store.load();
    BOOL enabled = TRUE;
    SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &enabled, 0);
    motion = enabled != FALSE;
    auto &io = ImGui::GetIO();
    io.IniFilename = nullptr;
    io.LogFilename = nullptr;
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    set_scale(GetDpiForWindow(window) / 96.f);
}
void client_view::set_scale(float value) {
    scale = value;
    auto &io = ImGui::GetIO();
    io.Fonts->Clear();
    wchar_t windir[MAX_PATH]{};
    GetWindowsDirectoryW(windir, MAX_PATH);
    auto fonts = std::filesystem::path(windir) / L"Fonts";
    auto add_font = [&](const wchar_t *file, float size) {
        auto bytes = winrt::to_string((fonts / file).wstring());
        static constexpr ImWchar ranges[] = {0x20, 0xff, 0x400, 0x52f, 0x2000, 0x206f, 0};
        return io.Fonts->AddFontFromFileTTF(bytes.c_str(), size * scale, nullptr, ranges);
    };
    if (!add_font(L"segoeui.ttf", 17) || !(heading = add_font(L"seguisb.ttf", 24)))
        throw std::runtime_error("Не удалось загрузить системный шрифт Segoe UI.");
    auto &s = ImGui::GetStyle();
    icons = load_icons(scale);
    s = ImGuiStyle{};
    s.WindowPadding = {22, 22};
    s.FramePadding = {12, 9};
    s.ItemSpacing = {10, 10};
    s.WindowRounding = 18;
    s.ChildRounding = 10;
    s.FrameRounding = 9;
    s.GrabRounding = 8;
    s.ScrollbarSize = 7;
    s.WindowBorderSize = 1;
    s.ChildBorderSize = 0;
    s.FrameBorderSize = 0;
    s.Colors[ImGuiCol_WindowBg] = gray(.077f);
    s.Colors[ImGuiCol_ChildBg] = gray(.077f);
    s.Colors[ImGuiCol_Border] = gray(.20f);
    s.Colors[ImGuiCol_Text] = gray(.94f);
    s.Colors[ImGuiCol_TextDisabled] = gray(.48f);
    s.Colors[ImGuiCol_FrameBg] = gray(.14f);
    s.Colors[ImGuiCol_FrameBgHovered] = gray(.18f);
    s.Colors[ImGuiCol_FrameBgActive] = gray(.19f);
    s.Colors[ImGuiCol_Header] = gray(.20f);
    s.Colors[ImGuiCol_HeaderHovered] = gray(.24f);
    s.Colors[ImGuiCol_HeaderActive] = gray(.27f);
    s.Colors[ImGuiCol_NavCursor] = gray(.85f);
    s.Colors[ImGuiCol_TextSelectedBg] = gray(.45f);
    s.ScaleAllSizes(scale);
}
window_buttons::window_buttons(float width, float scale)
    : inset(std::round(10 * scale)), side(std::round(32 * scale)), gap(std::round(6 * scale)),
      language_width(std::round(82 * scale)), close_x(width - inset - side), minimize_x(close_x - gap - side),
      journal_x(minimize_x - gap - side), language_x(journal_x - gap - language_width),
      network_x(language_x - gap - side) {}
bool client_view::can_drag(int x, int y, int width) const {
    return page == screen::home && y < 46 * scale &&
           x < window_buttons(static_cast<float>(width), scale).network_x;
}
void client_view::language_combo(const window_buttons &controls) {
    struct choice {
        ui_language language;
        const char *code, *flag, *name;
    };
    static constexpr choice choices[] = {{ui_language::russian, "RU", "RU", "Русский"},
                                         {ui_language::english, "EN", "GB", "English"}};
    const auto &current = profiles.language == ui_language::english ? choices[1] : choices[0];
    const float s = scale, half = controls.side * .5f;
    ImGui::SetCursorPos({controls.language_x, controls.inset});
    auto p = ImGui::GetCursorScreenPos();
    auto &header = *ImGui::GetWindowDrawList();
    ImGui::SetNextItemWidth(controls.language_width);
    ImGui::SetNextWindowSizeConstraints({155 * s, 0}, {155 * s, FLT_MAX});
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, {8 * s, (controls.side - ImGui::GetFontSize()) * .5f});
    ImGui::PushStyleVar(ImGuiStyleVar_PopupRounding, 9 * s);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, {6 * s, 6 * s});
    const bool open = ImGui::BeginCombo("##language", "", ImGuiComboFlags_NoArrowButton);
    ImGui::PopStyleVar(3);
    graphics.flag(header, {p.x + 9 * s, p.y + half - 7 * s}, 14 * s, current.flag, icons);
    header.AddText({p.x + 34 * s, std::round(p.y + half - ImGui::GetFontSize() * .5f)},
                   ImGui::GetColorU32(ImGuiCol_Text), current.code);
    draw_icon(header, icons, action_icon::down, {p.x + controls.language_width - 12 * s, p.y + half},
              ImGui::GetColorU32(ImGuiCol_Text));
    if (!open) {
        ImGui::SetItemTooltip("%s", tr("Язык", "Language"));
        return;
    }
    for (const auto &option : choices) {
        const bool selected = profiles.language == option.language;
        const auto row = ImGui::GetCursorScreenPos();
        ImGui::PushID(option.code);
        const bool picked = ImGui::Selectable("##language_option", selected, 0, {0, 30 * s});
        if (selected)
            ImGui::SetItemDefaultFocus();
        auto &list = *ImGui::GetWindowDrawList();
        graphics.flag(list, {row.x + 6 * s, row.y + 8 * s}, 14 * s, option.flag, icons);
        list.AddText({row.x + 34 * s, std::round(row.y + (30 * s - ImGui::GetFontSize()) * .5f)},
                     ImGui::GetColorU32(ImGuiCol_Text), option.name);
        ImGui::PopID();
        if (picked && !selected) {
            auto next = profiles;
            next.language = option.language;
            if (!save(std::move(next)))
                go(screen::logs);
        }
    }
    ImGui::EndCombo();
}
const char *client_view::status_text() const {
    switch (state) {
    case connection_state::locating:
        return tr("Ищем хост через посредника…", "Finding the host via the relay…");
    case connection_state::starting:
        return tr("Запускаем VPN-туннель…", "Starting VPN tunnel…");
    case connection_state::online:
        return tr("Подключено", "Connected");
    case connection_state::stopping:
        return tr("Отключаемся…", "Disconnecting…");
    case connection_state::failed:
        return tr("Ошибка подключения", "Connection failed");
    default:
        return tr("Отключено", "Disconnected");
    }
}
void client_view::home() {
    auto size = ImGui::GetIO().DisplaySize;
    auto &d = *ImGui::GetWindowDrawList();
    const float s = scale;
    brand(d, {40 * s, 26 * s}, s);
    ImGui::SetCursorPos({64 * s, std::round(26 * s - ImGui::GetFontSize() * .5f)});
    ImGui::TextUnformatted("YellowLayer");
    const window_buttons controls(size.x, s);
    ImGui::SetCursorPos({controls.network_x, controls.inset});
    if (profiles.allow_lan)
        ImGui::PushStyleColor(ImGuiCol_Text, brand_yellow);
    if (button(action_icon::network, tr("Доступ к локальной сети", "Local network access"),
               {controls.side, controls.side}, false, true)) {
        pending_lan = profiles.allow_lan;
        go(screen::network);
    }
    if (profiles.allow_lan)
        ImGui::PopStyleColor();
    language_combo(controls);
    ImGui::SetCursorPos({controls.journal_x, controls.inset});
    if (button(action_icon::terminal, tr("Журнал", "Log"), {controls.side, controls.side}, false, true))
        go(screen::logs);
    ImGui::SetCursorPos({controls.minimize_x, controls.inset});
    if (button(action_icon::minus, tr("Свернуть", "Minimize"), {controls.side, controls.side}, false, true))
        ShowWindow(window, SW_MINIMIZE);
    ImGui::SetCursorPos({controls.close_x, controls.inset});
    if (button(action_icon::close, tr("Закрыть окно", "Close window"), {controls.side, controls.side}, false,
               true))
        PostMessageW(window, WM_CLOSE, 0, 0);
    const float dock_margin = std::round(24 * s);
    const float links_right = controls.inset + 2 * controls.side + controls.gap;
    const float dock_left_limit = links_right + 2 * controls.gap;
    const float dock_width = std::min(size.x - dock_left_limit - dock_margin, 510 * s),
                dock_y = size.y - 86 * s;
    const float space = dock_y - 94 * s;
    const float radius = std::max(1.f, std::min(space * .475f, size.x * .405f));
    float map_top = 48 * s, map_bottom = dock_y - 40 * s;
    d.PushClipRect({0, map_top}, {size.x, map_bottom}, true);
    globe.draw({size.x * .5f, 53 * s + space * .5f}, radius, graphics.earth_texture(), page == screen::home);
    const ImU32 bg = IM_COL32(7, 7, 7, 255), clear = IM_COL32(7, 7, 7, 0);
    d.AddRectFilledMultiColor({0, map_top}, {size.x, map_top + 20 * s}, bg, bg, clear, clear);
    d.AddRectFilledMultiColor({0, map_bottom - 20 * s}, {size.x, map_bottom}, clear, clear, bg, bg);
    d.PopClipRect();
    const char *status = status_text();
    auto status_size = ImGui::CalcTextSize(status);
    float status_x = (size.x - status_size.x - 16 * s) * .5f;
    float status_y = dock_y - 32 * s;
    auto dot = ImVec2(status_x + 4 * s, status_y + status_size.y * .5f);
    if (worker.active()) {
        float pulse =
            state == connection_state::online ? 1.f : .55f + .4f * sinf(float(ImGui::GetTime()) * 5);
        d.AddCircleFilled(dot, 3.3f * s, ImGui::GetColorU32(gray(pulse)), 16);
    } else
        d.AddCircle(dot, 3.2f * s, IM_COL32(155, 155, 155, 255), 16, 1.3f * s);
    d.AddText({status_x + 15 * s, status_y}, IM_COL32(184, 184, 184, 255), status);
    const float links_y = size.y - controls.inset - controls.side;
    auto link_button = [&](float left, action_icon symbol, const char *label, const wchar_t *url) {
        ImGui::SetCursorScreenPos({left, links_y});
        if (button(symbol, label, {controls.side, controls.side}, false, true) &&
            reinterpret_cast<INT_PTR>(ShellExecuteW(window, L"open", url, nullptr, nullptr, SW_SHOWNORMAL)) <=
                32) {
            log(std::string(tr("Не удалось открыть ссылку: ", "Could not open link: ")) +
                winrt::to_string(url));
            go(screen::logs);
        }
    };
    link_button(controls.inset, action_icon::paper_plane, "Telegram · @EmilKorolov",
                L"https://t.me/EmilKorolov");
    link_button(links_right - controls.side, action_icon::globe,
                tr("Сайт · yellowhat.cz", "Website · yellowhat.cz"), L"https://yellowhat.cz");
    float x = std::max(dock_left_limit, (size.x - dock_width) * .5f);
    d.AddRectFilled({x, dock_y}, {x + dock_width, dock_y + 62 * s}, IM_COL32(23, 23, 23, 255), 16 * s);
    d.AddRect({x, dock_y}, {x + dock_width, dock_y + 62 * s}, IM_COL32(49, 49, 49, 255), 16 * s);
    float bx = x + 8 * s, by = dock_y + 8 * s, connect_width = 153 * s,
          picker_width = dock_width - connect_width - 24 * s;
    ImGui::SetCursorScreenPos({bx, by});
    bool chosen = ImGui::InvisibleButton("##profiles", {picker_width, 46 * s}, ImGuiButtonFlags_EnableNav);
    if (ImGui::IsItemHovered())
        d.AddRectFilled({bx, by}, {bx + picker_width, by + 46 * s}, IM_COL32(40, 40, 40, 255), 9 * s);
    auto *profile = profiles.selected < 0 ? nullptr : &profiles.items[profiles.selected];
    graphics.flag(d, {bx + 12 * s, by + 14 * s}, 18 * s, profile ? profile->country : "", icons);
    std::string label = profile ? winrt::to_string(profile->name) : tr("Выбрать конфиг", "Select a profile");
    d.PushClipRect({bx + 48 * s, by}, {bx + picker_width - 30 * s, by + 46 * s}, true);
    d.AddText({bx + 48 * s, by + (46 * s - ImGui::GetFontSize()) * .5f}, IM_COL32_WHITE, label.c_str());
    d.PopClipRect();
    draw_icon(d, icons, action_icon::down, {bx + picker_width - 18 * s, by + 23 * s},
              ImGui::GetColorU32(ImGuiCol_Text));
    if (chosen)
        go(screen::profiles);
    ImGui::SetCursorScreenPos({x + dock_width - connect_width - 8 * s, by});
    ImGui::BeginDisabled(switching || (worker.active() && worker.stopping()) ||
                         (!worker.active() && globe.has_route_line()));
    if (button(action_icon::power,
               worker.active() ? tr("Отключиться", "Disconnect") : tr("Подключиться", "Connect"),
               {connect_width, 46 * s}, true)) {
        if (worker.active())
            stop();
        else if (profile)
            start();
        else
            go(screen::create);
    }
    ImGui::EndDisabled();
}
void client_view::library() {
    const bool busy = worker.active() || switching;
    float s = scale, available = ImGui::GetContentRegionAvail().y;
    ImGui::BeginChild("profiles",
                      {0, std::max(56 * s, available - 39 * s - ImGui::GetStyle().ItemSpacing.y)});
    if (profiles.items.empty())
        mute(tr("Пока нет конфигов", "No profiles yet"));
    std::optional<int> picked;
    for (int i = 0; i < static_cast<int>(profiles.items.size()); ++i) {
        const auto &p = profiles.items[i];
        ImGui::PushID(i);
        ImVec2 pos = ImGui::GetCursorScreenPos();
        auto &draw = *ImGui::GetWindowDrawList();
        if (ImGui::InvisibleButton("##select", {ImGui::GetContentRegionAvail().x, 42 * s},
                                   ImGuiButtonFlags_EnableNav))
            picked = i;
        const auto end = ImGui::GetItemRectMax();
        bool selected = i == profiles.selected;
        if (ImGui::IsItemHovered() || selected)
            draw.AddRectFilled(pos, end, ImGui::GetColorU32(gray(ImGui::IsItemHovered() ? .21f : .16f)),
                               8 * s);
        if (selected)
            draw_icon(draw, icons, action_icon::check, {end.x - 18 * s, pos.y + 21 * s},
                      ImGui::GetColorU32(ImGuiCol_Text));
        graphics.flag(draw, {pos.x + 10 * s, pos.y + 13 * s}, 16 * s, p.country, icons);
        auto name_utf8 = winrt::to_string(p.name);
        draw.PushClipRect(pos, {end.x - 34 * s, end.y}, true);
        draw.AddText({pos.x + 43 * s, pos.y + (42 * s - ImGui::GetFontSize()) * .5f},
                     ImGui::GetColorU32(ImGuiCol_Text), name_utf8.c_str());
        draw.PopClipRect();
        if (ImGui::CalcTextSize(name_utf8.c_str()).x > end.x - pos.x - 77 * s)
            ImGui::SetItemTooltip("%s", name_utf8.c_str());
        ImGui::PopID();
    }
    ImGui::EndChild();
    if (picked)
        select(*picked);
    ImGui::BeginDisabled(busy);
    float width = std::floor((ImGui::GetContentRegionAvail().x - 2 * ImGui::GetStyle().ItemSpacing.x) / 3);
    if (button(action_icon::plus, tr("Добавить", "Add"), {width, 39 * s}, true))
        go(screen::create);
    ImGui::SameLine();
    ImGui::BeginDisabled(profiles.selected < 0);
    if (button(action_icon::pen, tr("Изменить", "Edit"), {width, 39 * s}))
        go(screen::edit);
    ImGui::SameLine();
    if (button(action_icon::trash, tr("Удалить", "Delete"), {-1, 39 * s}))
        go(screen::remove);
    ImGui::EndDisabled();
    ImGui::EndDisabled();
}
void client_view::editor() {
    mute(tr("Ключ подключения", "Connection key"));
    if (focus_page || focus_key) {
        ImGui::SetKeyboardFocusHere();
        focus_key = false;
    }
    ImGui::SetNextItemWidth(-1);
    bool enter =
        ImGui::InputTextWithHint("##key", tr("Вставьте ключ YellowLayer", "Paste your YellowLayer key"), &key,
                                 ImGuiInputTextFlags_Password | ImGuiInputTextFlags_EnterReturnsTrue);
    mute(tr("Название", "Name"));
    ImGui::SetNextItemWidth(-1);
    enter |= ImGui::InputTextWithHint("##name", tr("Сервер", "Server"), &name,
                                      ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::Spacing();
    if (button(page == screen::create ? action_icon::power : action_icon::save,
               page == screen::create ? tr("Подключиться", "Connect") : tr("Сохранить", "Save"),
               {-1, 42 * scale}, true) ||
        enter)
        submit();
}
void client_view::network() {
    ImGui::PushStyleColor(ImGuiCol_CheckMark, brand_yellow);
    ImGui::Checkbox(tr("Доступ к локальной сети", "Local network access"), &pending_lan);
    ImGui::PopStyleColor();
    ImGui::TextWrapped("%s", tr("Подключайтесь к устройствам в своей сети по SSH и другим протоколам при работающем VPN.",
                                "Reach devices on your network over SSH and other protocols while the VPN is connected."));
    ImGui::PushStyleColor(ImGuiCol_Text, gray(.70f));
    ImGui::TextWrapped("%s", tr("В этом режиме Kill Switch отключён. DNS и трафик по более точным маршрутам могут идти в обход VPN. При обрыве VPN возможен прямой выход в интернет.",
                                "This mode disables the kill switch. DNS and more specific routes may bypass the VPN. Internet traffic may go directly if the tunnel drops."));
    ImGui::PopStyleColor();
    const bool reconnect = worker.active();
    const auto *label = reconnect ? tr("Сохранить и переподключиться", "Save and reconnect")
                                  : tr("Сохранить", "Save");
    ImGui::SetCursorPosY(ImGui::GetCursorPosY() + std::max(0.f, ImGui::GetContentRegionAvail().y - 42 * scale));
    ImGui::BeginDisabled(pending_lan == profiles.allow_lan || switching || (reconnect && worker.stopping()));
    if (button(action_icon::save, label, {-1, 42 * scale}, true)) {
        auto next = profiles;
        next.allow_lan = pending_lan;
        if (save(std::move(next))) {
            go(screen::home);
            if (reconnect) {
                switching = true;
                stop();
            }
        } else {
            go(screen::logs);
        }
    }
    ImGui::EndDisabled();
}
void client_view::journal() {
    float available = ImGui::GetContentRegionAvail().y;
    ImGui::BeginChild("entries",
                      {0, std::max(40.f, available - 38 * scale - ImGui::GetStyle().ItemSpacing.y)});
    bool follow = ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 2 * scale;
    ImGui::PushTextWrapPos(0);
    if (logs.empty())
        mute(tr("Здесь появятся события подключения.", "Connection events will appear here."));
    for (const auto &line : logs)
        ImGui::TextUnformatted(line.c_str());
    ImGui::PopTextWrapPos();
    if (follow && !logs.empty())
        ImGui::SetScrollHereY(1);
    ImGui::EndChild();
    ImGui::BeginDisabled(logs.empty());
    if (button(action_icon::copy, tr("Скопировать журнал", "Copy log"), {-1, 38 * scale})) {
        std::string text;
        for (const auto &line : logs) {
            text += line;
            text += "\r\n";
        }
        ImGui::SetClipboardText(text.c_str());
    }
    ImGui::EndDisabled();
}
void client_view::panel() {
    auto &io = ImGui::GetIO();
    bool logs_page = page == screen::logs;
    float s = scale;
    float blend = sheet * sheet * (3 - 2 * sheet);
    auto dim = ImGui::GetWindowDrawList();
    dim->AddRectFilled({0, 0}, io.DisplaySize, IM_COL32(0, 0, 0, int(160 * blend)));
    float width = std::min(io.DisplaySize.x - 36 * s, (logs_page ? 660 : 460) * s);
    float height = std::min(io.DisplaySize.y - 70 * s, (logs_page                ? 405
                                                        : page == screen::remove ? 218
                                                                                 : 332) *
                                                           s);
    ImGui::SetNextWindowSize({width, height});
    ImGui::SetNextWindowPos({io.DisplaySize.x * .5f, io.DisplaySize.y * .5f + 22 * s * (1 - blend)}, 0,
                            {.5f, .5f});
    if (focus_page)
        ImGui::SetNextWindowFocus();
    ImGui::PushStyleVar(ImGuiStyleVar_Alpha, std::max(.01f, blend));
    ImGui::Begin("##sheet", nullptr, fixed_window);
    ImGui::BeginDisabled(page != next_page || closing);
    const char *title = page == screen::profiles ? tr("Конфигурации", "Profiles")
                        : page == screen::create ? tr("Новый конфиг", "New profile")
                        : page == screen::edit   ? tr("Изменить конфиг", "Edit profile")
                        : page == screen::remove ? tr("Удалить конфиг?", "Delete profile?")
                        : page == screen::network ? tr("Сеть", "Network")
                                                 : tr("Журнал", "Log");
    ImGui::PushFont(heading);
    ImGui::TextUnformatted(title);
    ImGui::PopFont();
    ImGui::SameLine(ImGui::GetWindowWidth() - ImGui::GetStyle().WindowPadding.x - 32 * s);
    auto back = page == screen::edit || page == screen::remove || page == screen::create ? screen::profiles
                                                                                         : screen::home;
    if (button(back == screen::home ? action_icon::close : action_icon::back,
               back == screen::home ? tr("Закрыть", "Close") : tr("Назад", "Back"), {32 * s, 32 * s}, false,
               true) ||
        ImGui::IsKeyPressed(ImGuiKey_Escape, false))
        go(back);
    ImGui::Spacing();
    if (!error.empty())
        ImGui::TextWrapped("%s", error.c_str());
    if (page == screen::profiles)
        library();
    else if (page == screen::logs)
        journal();
    else if (page == screen::network)
        network();
    else if (page == screen::remove && profiles.selected >= 0) {
        auto title_utf8 = winrt::to_string(profiles.items[profiles.selected].name);
        ImGui::TextUnformatted(title_utf8.c_str());
        if (ImGui::IsItemHovered())
            ImGui::SetTooltip("%s", title_utf8.c_str());
        ImGui::Spacing();
        if (button(action_icon::trash, tr("Удалить", "Delete"), {120 * s, 40 * s}, true)) {
            auto next = profiles;
            next.items.erase(next.items.begin() + next.selected);
            next.selected = std::min(next.selected, static_cast<int>(next.items.size()) - 1);
            if (save(std::move(next))) {
                globe.route({}, {});
                go(screen::profiles);
            }
        }
        ImGui::SameLine();
        if (button(action_icon::back, tr("Отмена", "Cancel"), {98 * s, 40 * s}))
            go(screen::profiles);
    } else
        editor();
    ImGui::EndDisabled();
    ImGui::End();
    ImGui::PopStyleVar();
    focus_page = false;
}
void client_view::frame() {
    float dt = ImGui::GetIO().DeltaTime;
    globe.advance(dt, state == connection_state::online, motion);
    if (switching && !worker.active() && !globe.has_route_line() && !closing) {
        switching = false;
        start();
    }
    std::string code = profiles.selected < 0 ? "" : profiles.items[profiles.selected].country;
    if (icon_code != code) {
        auto next = graphics.icon(code);
        auto shown = next ? next : LoadIconW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(yl_app_icon));
        for (auto kind : {ICON_SMALL, ICON_BIG})
            SendMessageW(window, WM_SETICON, kind, (LPARAM)shown);
        if (icon)
            DestroyIcon(icon);
        icon = next;
        icon_code = std::move(code);
    }
    float travel = motion ? dt / .14f : 1.f;
    if (page != next_page) {
        sheet = std::max(0.f, sheet - travel);
        if (sheet == 0) {
            wipe(key);
            name.clear();
            error.clear();
            page = next_page;
            focus_page = true;
            if (page == screen::edit && profiles.selected >= 0) {
                auto &p = profiles.items[profiles.selected];
                name = winrt::to_string(p.name);
                key = p.bundle;
            }
        }
    }
    if (page != screen::home && page == next_page)
        sheet = std::min(1.f, sheet + travel);
    ImGui::SetNextWindowPos({0, 0});
    ImGui::SetNextWindowSize(ImGui::GetIO().DisplaySize);
    ImGui::SetNextWindowBgAlpha(0);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 0);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, {0, 0});
    ImGui::Begin("##main", nullptr, fixed_window | ImGuiWindowFlags_NoBringToFrontOnFocus);
    ImGui::PopStyleVar(2);
    ImGui::BeginDisabled(page != screen::home || closing);
    home();
    ImGui::EndDisabled();
    if (page != screen::home)
        panel();
    ImGui::End();
}
} // namespace yl
