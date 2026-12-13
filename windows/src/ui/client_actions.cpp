#include "ui/client_view.hpp"
#include <winrt/base.h>
#include <algorithm>
#include <cctype>
#include <cstdio>

namespace yl {
void client_view::log(const std::string &line) {
    SYSTEMTIME now{};
    GetLocalTime(&now);
    char stamp[16];
    sprintf_s(stamp, "[%02d:%02d:%02d] ", now.wHour, now.wMinute, now.wSecond);
    logs.emplace_back(stamp + line);
    if (logs.size() > 2000)
        logs.pop_front();
}
bool client_view::save(profile_list updated) {
    try {
        store.save(updated);
        profiles = std::move(updated);
        return true;
    } catch (const winrt::hresult_error &e) {
        error = winrt::to_string(e.message());
    } catch (const std::exception &e) {
        error = e.what();
    }
    log(error);
    return false;
}
void client_view::go(screen target) { next_page = target; }
void client_view::start() {
    if (closing || worker.active() || profiles.selected < 0)
        return;
    running_profile = profiles.selected;
    globe.route({}, {});
    logs.clear();
    log(tr("Начало подключения.", "Starting connection."));
    state = connection_state::locating;
    worker.start(window, profiles.items[running_profile].bundle, profiles.allow_lan);
}
void client_view::stop() {
    if (!worker.active() || !worker.cancel())
        return;
    state = connection_state::stopping;
    log(tr("Запрошено отключение.", "Disconnect requested."));
}
void client_view::on_status(const std::wstring &text) {
    if (closing || worker.stopping())
        return;
    state = text == L"Подключено" ? connection_state::online : connection_state::starting;
}
void client_view::on_map(const map_points &p) {
    if (closing || worker.stopping() || running_profile < 0)
        return;
    globe.route(p.origin, p.server);
    log(p.origin && p.server
            ? tr("Примерный маршрут · Геоданные DB-IP", "Approximate route · DB-IP geolocation")
        : p.origin ? tr("Карта: доступна только ваша точка", "Map: only your location is available")
        : p.server ? tr("Карта: доступна только точка сервера", "Map: only the server location is available")
                   : tr("Карта: обе точки недоступны", "Map: neither location is available"));
    if (p.server && !p.server->country.empty() &&
        profiles.items[running_profile].country != p.server->country) {
        auto updated = profiles;
        updated.items[running_profile].country = p.server->country;
        save(std::move(updated));
    }
}
void client_view::on_done(const std::wstring &text) {
    worker.finish();
    running_profile = -1;
    bool ok = text == L"Отключено";
    state = ok ? connection_state::offline : connection_state::failed;
    log(ok ? tr("Отключено", "Disconnected") : winrt::to_string(text));
    if (closing) {
        DestroyWindow(window);
        return;
    }
    if (!ok) {
        switching = false;
        go(screen::logs);
    }
}
void client_view::select(int index) {
    if (switching || (worker.active() && worker.stopping()))
        return;
    if (index != profiles.selected) {
        auto next = profiles;
        next.selected = index;
        if (!save(std::move(next)))
            return;
        if (worker.active()) {
            switching = true;
            stop();
        } else
            globe.route({}, {});
    }
    go(screen::home);
}
void client_view::submit() {
    std::string bundle = key;
    std::erase_if(bundle, [](unsigned char c) { return std::isspace(c) != 0; });
    if (!valid_bundle(bundle)) {
        error = tr("Проверьте ключ подключения YellowLayer.", "Check your YellowLayer connection key.");
        focus_key = true;
        return;
    }
    auto next = profiles;
    const bool add = page == screen::create;
    auto first = name.find_first_not_of(" \t\r\n");
    auto label = first == name.npos ? tr("Сервер ", "Server ") +
                                          std::to_string(add ? next.items.size() + 1 : next.selected + 1)
                                    : name.substr(first, name.find_last_not_of(" \t\r\n") - first + 1);
    auto display = std::wstring(winrt::to_hstring(label));
    if (add) {
        next.selected = static_cast<int>(next.items.size());
        next.items.push_back({std::move(display), std::move(bundle)});
    } else {
        auto &profile = next.items[next.selected];
        if (profile.bundle != bundle)
            profile.country.clear();
        profile.name = std::move(display);
        profile.bundle = std::move(bundle);
    }
    if (!save(std::move(next)))
        return;
    globe.route({}, {});
    go(screen::home);
    if (add)
        start();
}
void client_view::request_close() {
    closing = true;
    switching = false;
    if (worker.active())
        stop();
    else
        DestroyWindow(window);
}
void client_view::update_minimized() {
    if (switching && !worker.active() && !closing) {
        globe.advance(1.f, false, motion);
        switching = false;
        start();
    }
}
} // namespace yl
