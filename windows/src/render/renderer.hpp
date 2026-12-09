#pragma once
#include <d3d11.h>
#include <wrl/client.h>
#include <imgui.h>
#include <vector>
#include <string>

namespace yl {
class renderer {
    Microsoft::WRL::ComPtr<ID3D11Device> device;
    Microsoft::WRL::ComPtr<ID3D11DeviceContext> context;
    Microsoft::WRL::ComPtr<IDXGISwapChain> swap;
    Microsoft::WRL::ComPtr<ID3D11RenderTargetView> target;
    Microsoft::WRL::ComPtr<ID3D11ShaderResourceView> earth, flags;
    std::vector<unsigned char> flag_pixels;
    UINT atlas_width{}, atlas_height{};
    bool gui_context = false, win32_ready = false, dx11_ready = false;
    void create_target();

  public:
    renderer() = default;
    renderer(const renderer &) = delete;
    renderer &operator=(const renderer &) = delete;
    ~renderer();
    void initialize(HWND window);
    void begin_frame();
    void invalidate_fonts();
    bool present();
    ImTextureID earth_texture() const { return (ImTextureID)earth.Get(); }
    void resize(UINT width, UINT height);
    HICON icon(const std::string &country) const;
    void flag(ImDrawList &draw, ImVec2 pos, float height, const std::string &country, ImFont *icons) const;
};
} // namespace yl
