#pragma once
#include "vpn/connection.hpp"
#include "ui/globe.hpp"
#include "render/renderer.hpp"
#include "render/icons.hpp"
#include "storage/profile_store.hpp"
#include <deque>

namespace yl {
enum class screen { home, profiles, create, edit, remove, logs, network };
struct window_buttons {
    float inset, side, gap, language_width, close_x, minimize_x, journal_x, language_x, network_x;
    window_buttons(float width, float scale);
};
class client_view {
    HWND window{};
    renderer &graphics;
    orbit_globe globe;
    profile_list profiles;
    profile_store store;
    connection_worker worker;
    enum class connection_state { offline, locating, starting, online, stopping, failed };
    connection_state state = connection_state::offline;
    bool switching = false, closing = false, motion = true;
    int running_profile = -1;
    float scale = 1, sheet = 0;
    ImFont *heading{}, *icons{};
    screen page = screen::home, next_page = screen::home;
    bool focus_page = false, focus_key = false;
    bool pending_lan = false;
    std::string name, key, error, icon_code;
    std::deque<std::string> logs;
    HICON icon{};

  public:
    explicit client_view(renderer &graphics, profile_store storage = profile_store{})
        : graphics(graphics), store(std::move(storage)) {}
    ~client_view();
    void initialize(HWND handle);
    void request_close();
    void update_minimized();
    bool can_drag(int x, int y, int width) const;
    void set_scale(float value);
    void frame();
    void log(const std::string &line);
    void on_map(const map_points &points);
    void on_status(const std::wstring &text);
    void on_done(const std::wstring &text);

  private:
    const char *tr(const char *russian, const char *english) const {
        return profiles.language == ui_language::english ? english : russian;
    }
    const char *status_text() const;
    void language_combo(const window_buttons &controls);
    void stop();
    bool button(action_icon icon, const char *label, ImVec2 size, bool primary = false,
                bool icon_only = false);
    void start();
    void go(screen target);
    void select(int index);
    void submit();
    bool save(profile_list updated);
    void home();
    void panel();
    void library();
    void editor();
    void journal();
    void network();
};
} // namespace yl
