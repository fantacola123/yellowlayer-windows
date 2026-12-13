#include "vpn/connection.hpp"
#include "vpn/tunnel.hpp"
#include <chrono>
#include <memory>
#include <thread>

namespace yl {
namespace {
using namespace std::chrono;
std::wstring wide(const char *text) {
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, nullptr, 0);
    if (size <= 0)
        return L"Ошибка Windows.";
    std::wstring result(size, L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, result.data(), size);
    result.resize(size - 1);
    return result;
}

void post(HWND hwnd, UINT message, std::wstring text) {
    auto content = std::make_unique<std::wstring>(std::move(text));
    if (PostMessageW(hwnd, message, 0, reinterpret_cast<LPARAM>(content.get())))
        content.release();
}

void pause(std::stop_token token, steady_clock::time_point deadline) {
    while (!token.stop_requested() && steady_clock::now() < deadline)
        Sleep(100);
}

bool run_session(HWND hwnd, std::string &bundle, std::stop_token token,
                 vpn_tunnel &tunnel, const log_callback &log, bool allow_lan) {
    map_points points;
    std::jthread discovery;
    auto begin_discovery = [&](uint32_t index) {
        discovery = std::jthread([&, index](std::stop_token local_stop) {
            std::stop_source stop;
            std::stop_callback on_cancel(token, [&] { stop.request_stop(); });
            std::stop_callback on_exit(local_stop, [&] { stop.request_stop(); });
            points.origin = yl::locate_client(index, stop.get_token());
        });
    };
    auto session = yl::negotiate(bundle, token, log, true, std::nullopt, begin_discovery, allow_lan);
    points.server = yl::lookup_location(session.endpoint_ipv4);
    if (discovery.joinable())
        discovery.join();
    if (!token.stop_requested()) {
        auto markers = std::make_unique<map_points>(points);
        if (PostMessageW(hwnd, map_message, 0, reinterpret_cast<LPARAM>(markers.get())))
            markers.release();
    }
    if (token.stop_requested())
        throw yl::cancelled{};
    post(hwnd, status_message, L"Запускаем VPN-туннель…");
    log("Запуск временной службы Windows.");
    tunnel.start(session);
    const auto deadline = steady_clock::now() + seconds(35);
    bool confirmed = false;
    bool service_ready = false;
    std::string previous_diagnostic;
    while (!token.stop_requested() && steady_clock::now() < deadline) {
        tunnel.read_log(log);
        if (tunnel.running()) {
            if (!service_ready) {
                log("Служба Windows запущена. Проверяем рукопожатие.");
                service_ready = true;
            }
            std::string diagnostic;
            if (tunnel.handshaken(session.host_key, diagnostic)) {
                confirmed = true;
                break;
            }
            if (diagnostic != previous_diagnostic) {
                log(diagnostic);
                previous_diagnostic = std::move(diagnostic);
            }
            yl::send_control(false);
        }
        pause(token, steady_clock::now() + seconds(1));
    }
    if (!confirmed && !token.stop_requested()) {
        if (!service_ready)
            throw std::runtime_error("Служба Windows не завершила запуск за 35 секунд.");
        return false;
    }
    if (confirmed) {
        SecureZeroMemory(bundle.data(), bundle.size());
        log("Рукопожатие AmneziaWG подтверждено.");
        post(hwnd, status_message, L"Подключено");
        while (!token.stop_requested()) {
            tunnel.read_log(log);
            tunnel.running();
            yl::send_control(false);
            pause(token, steady_clock::now() + seconds(5));
        }
        yl::send_control(true);
    }
    return true;
}

} // namespace

void connection_worker::start(HWND window, std::string bundle, bool allow_lan) {
    thread = std::jthread([window, bundle = std::move(bundle), allow_lan](std::stop_token stop) mutable {
        run(window, std::move(bundle), stop, allow_lan);
    });
}

void connection_worker::run(HWND hwnd, std::string bundle, std::stop_token token, bool allow_lan) {
    const yl::log_callback log = [hwnd](const std::string &line) {
        post(hwnd, log_message, wide(line.c_str()));
    };
    std::optional<yl::vpn_tunnel> tunnel;
    std::wstring result = L"Отключено";
    try {
        log("Подготовка встроенного движка AmneziaWG 3.1.0.");
        constexpr unsigned max_attempts = 2;
        for (unsigned attempt = 1; attempt <= max_attempts; ++attempt) {
            if (token.stop_requested())
                throw cancelled{};
            tunnel.emplace();
            if (run_session(hwnd, bundle, token, *tunnel, log, allow_lan))
                break;
            if (attempt == max_attempts)
                throw std::runtime_error("Две попытки подключения без подтверждения рукопожатия AmneziaWG.");
            tunnel->read_log(log);
            if (!tunnel->stop())
                throw std::runtime_error("Не удалось остановить службу туннеля перед повтором.");
            tunnel->read_log(log);
            tunnel.reset();
            log("Рукопожатие не подтверждено за 35 секунд. Повторяем подключение с тем же профилем (2 из 2).");
        }
    } catch (const yl::cancelled &) {
        log("Подключение отменено.");
    } catch (const std::exception &failure) {
        log(std::string("Ошибка: ") + failure.what());
        result = wide(failure.what());
    }
    SecureZeroMemory(bundle.data(), bundle.size());
    if (tunnel) {
        tunnel->read_log(log);
        if (!tunnel->stop()) {
            log("Ошибка: не удалось остановить службу туннеля.");
            result = L"Не удалось остановить службу туннеля.";
        }
        tunnel->read_log(log);
        tunnel.reset();
    }
    post(hwnd, done_message, std::move(result));
}

} // namespace yl
