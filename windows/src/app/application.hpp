#pragma once
#include "ui/client_view.hpp"

namespace yl {
inline constexpr wchar_t window_class[] = L"YellowLayerClient";
class application {
  public:
    int run(HINSTANCE instance, int show);

  private:
    static LRESULT CALLBACK window_proc(HWND window, UINT message, WPARAM wp, LPARAM lp);
    LRESULT handle_message(HWND window, UINT message, WPARAM wp, LPARAM lp);
    renderer gpu;
    client_view ui{gpu};
    UINT width{}, height{}, pending_dpi{};
    bool minimized = false;
};
} // namespace yl
