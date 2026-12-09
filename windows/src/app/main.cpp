#include "app/application.hpp"
#include <roapi.h>
#include <winrt/base.h>
#include <memory>

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int show) {
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    std::unique_ptr<void, decltype(&CloseHandle)> lock(
        CreateMutexW(nullptr, FALSE, L"Local\\YellowLayerOrbitClient"), CloseHandle);
    if (!lock)
        return 1;
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        if (auto existing = FindWindowW(yl::window_class, nullptr)) {
            ShowWindow(existing, SW_RESTORE);
            SetForegroundWindow(existing);
        }
        return 0;
    }
    if (FAILED(RoInitialize(RO_INIT_SINGLETHREADED)))
        return 1;
    struct apartment_guard {
        ~apartment_guard() { RoUninitialize(); }
    } apartment;
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0)
        return 1;
    struct winsock_guard {
        ~winsock_guard() { WSACleanup(); }
    } sockets;
    try {
        yl::application app;
        return app.run(instance, show);
    } catch (const winrt::hresult_error &e) {
        MessageBoxW(nullptr, e.message().c_str(), L"YellowLayer", MB_ICONERROR);
    } catch (const std::exception &e) {
        MessageBoxW(nullptr, winrt::to_hstring(e.what()).c_str(), L"YellowLayer", MB_ICONERROR);
    }
    return 1;
}
