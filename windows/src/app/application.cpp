#include "app/application.hpp"
#include "resource_ids.h"
#include <imgui_impl_win32.h>
#include <windowsx.h>
#include <winrt/base.h>
#include <memory>

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND, UINT, WPARAM, LPARAM);
namespace yl {
LRESULT CALLBACK application::window_proc(HWND window, UINT message, WPARAM wp, LPARAM lp) {
    auto host = reinterpret_cast<application *>(GetWindowLongPtrW(window, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        host = static_cast<application *>(reinterpret_cast<CREATESTRUCTW *>(lp)->lpCreateParams);
        SetWindowLongPtrW(window, GWLP_USERDATA, (LONG_PTR)host);
    }
    if (!host)
        return DefWindowProcW(window, message, wp, lp);
    return host->handle_message(window, message, wp, lp);
}
LRESULT application::handle_message(HWND window, UINT message, WPARAM wp, LPARAM lp) {
    if (ImGui::GetCurrentContext() && ImGui_ImplWin32_WndProcHandler(window, message, wp, lp))
        return 1;
    switch (message) {
    case WM_NCCALCSIZE:
        return 0;
    case WM_NCHITTEST: {
        POINT p{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
        ScreenToClient(window, &p);
        RECT rect{};
        GetClientRect(window, &rect);
        int edge = MulDiv(6, GetDpiForWindow(window), 96);
        bool l = p.x < edge, r = p.x >= rect.right - edge, t = p.y < edge, b = p.y >= rect.bottom - edge;
        if (t)
            return l ? HTTOPLEFT : r ? HTTOPRIGHT : HTTOP;
        if (b)
            return l ? HTBOTTOMLEFT : r ? HTBOTTOMRIGHT : HTBOTTOM;
        if (l || r)
            return l ? HTLEFT : HTRIGHT;
        if (ui.can_drag(p.x, p.y, rect.right))
            return HTCAPTION;
        return HTCLIENT;
    }
    case WM_GETMINMAXINFO: {
        auto m = reinterpret_cast<MINMAXINFO *>(lp);
        UINT dpi = GetDpiForWindow(window);
        m->ptMinTrackSize = {MulDiv(470, dpi, 96), MulDiv(472, dpi, 96)};
        return 0;
    }
    case WM_DPICHANGED: {
        pending_dpi = HIWORD(wp);
        auto bounds = reinterpret_cast<const RECT *>(lp);
        SetWindowPos(window, nullptr, bounds->left, bounds->top, bounds->right - bounds->left,
                     bounds->bottom - bounds->top, SWP_NOZORDER | SWP_NOACTIVATE);
        return 0;
    }
    case WM_SIZE: {
        minimized = wp == SIZE_MINIMIZED;
        width = LOWORD(lp);
        height = HIWORD(lp);
        if (!minimized && width && height) {
            int corner = MulDiv(24, GetDpiForWindow(window), 96);
            auto region = CreateRoundRectRgn(0, 0, width + 1, height + 1, corner, corner);
            if (!SetWindowRgn(window, region, TRUE))
                DeleteObject(region);
        }
        return 0;
    }
    case WM_ERASEBKGND:
        return 1;
    case WM_SYSCOMMAND:
        if ((wp & 0xfff0) == SC_KEYMENU)
            return 0;
        break;
    case yl::map_message: {
        std::unique_ptr<yl::map_points> points(reinterpret_cast<yl::map_points *>(lp));
        ui.on_map(*points);
        return 0;
    }
    case yl::log_message:
    case yl::status_message:
    case yl::done_message: {
        std::unique_ptr<std::wstring> value(reinterpret_cast<std::wstring *>(lp));
        if (message == yl::log_message)
            ui.log(winrt::to_string(*value));
        else if (message == yl::status_message)
            ui.on_status(*value);
        else
            ui.on_done(*value);
        return 0;
    }
    case WM_CLOSE:
        ui.request_close();
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(window, message, wp, lp);
}
int application::run(HINSTANCE instance, int show) {
    WNDCLASSEXW wc{sizeof(wc)};
    wc.lpfnWndProc = window_proc;
    wc.hInstance = instance;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = LoadIconW(instance, MAKEINTRESOURCEW(yl_app_icon));
    wc.lpszClassName = window_class;
    winrt::check_bool(RegisterClassExW(&wc) != 0);
    auto dpi = GetDpiForSystem();
    auto window =
        CreateWindowExW(0, window_class, L"YellowLayer",
                        WS_POPUP | WS_THICKFRAME | WS_SYSMENU | WS_MINIMIZEBOX, CW_USEDEFAULT, CW_USEDEFAULT,
                        MulDiv(900, dpi, 96), MulDiv(650, dpi, 96), nullptr, nullptr, instance, this);
    winrt::check_bool(window != nullptr);
    struct window_lifetime {
        HWND handle;
        ~window_lifetime() {
            if (IsWindow(handle))
                DestroyWindow(handle);
        }
    } lifetime{window};
    gpu.initialize(window);
    ui.initialize(window);
    ShowWindow(window, show);
    for (;;) {
        MSG m;
        while (PeekMessageW(&m, nullptr, 0, 0, PM_REMOVE)) {
            if (m.message == WM_QUIT)
                return 0;
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
        if (pending_dpi) {
            gpu.invalidate_fonts();
            ui.set_scale(pending_dpi / 96.f);
            pending_dpi = 0;
        }
        if (minimized) {
            ui.update_minimized();
            WaitMessage();
            continue;
        }
        if (width && height) {
            gpu.resize(width, height);
            width = height = 0;
        }
        gpu.begin_frame();
        ui.frame();
        if (!gpu.present())
            MsgWaitForMultipleObjectsEx(0, nullptr, 100, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
    }
}
} // namespace yl
