#include "render/renderer.hpp"
#include "resource_ids.h"
#include "render/icons.hpp"
#include <imgui_impl_win32.h>
#include <imgui_impl_dx11.h>
#include <wincodec.h>
#include <winrt/base.h>
#include <shlwapi.h>
#include <algorithm>
#include <stdexcept>
using Microsoft::WRL::ComPtr;
namespace yl {
namespace {
struct rgba_image {
    UINT width{}, height{};
    std::vector<BYTE> rgba;
};
rgba_image image(int id) {
    auto res = FindResourceW(nullptr, MAKEINTRESOURCEW(id), RT_RCDATA);
    auto bytes = static_cast<const BYTE *>(LockResource(LoadResource(nullptr, res)));
    if (!bytes)
        throw std::runtime_error("Ресурс изображения недоступен.");
    ComPtr<IStream> stream;
    stream.Attach(SHCreateMemStream(bytes, SizeofResource(nullptr, res)));
    ComPtr<IWICImagingFactory> factory;
    winrt::check_hresult(
        CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory)));
    ComPtr<IWICBitmapDecoder> decoder;
    winrt::check_hresult(
        factory->CreateDecoderFromStream(stream.Get(), nullptr, WICDecodeMetadataCacheOnDemand, &decoder));
    ComPtr<IWICBitmapFrameDecode> frame;
    winrt::check_hresult(decoder->GetFrame(0, &frame));
    ComPtr<IWICFormatConverter> convert;
    winrt::check_hresult(factory->CreateFormatConverter(&convert));
    winrt::check_hresult(convert->Initialize(frame.Get(), GUID_WICPixelFormat32bppRGBA,
                                             WICBitmapDitherTypeNone, nullptr, 0,
                                             WICBitmapPaletteTypeCustom));
    rgba_image img;
    winrt::check_hresult(convert->GetSize(&img.width, &img.height));
    img.rgba.resize(size_t(img.width) * img.height * 4);
    winrt::check_hresult(
        convert->CopyPixels(nullptr, img.width * 4, static_cast<UINT>(img.rgba.size()), img.rgba.data()));
    return img;
}
ComPtr<ID3D11ShaderResourceView> texture(ID3D11Device *device, ID3D11DeviceContext *context,
                                         const rgba_image &img) {
    D3D11_TEXTURE2D_DESC desc{};
    desc.Width = img.width;
    desc.Height = img.height;
    desc.ArraySize = 1;
    desc.SampleDesc.Count = 1;
    desc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    desc.BindFlags = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE;
    desc.MiscFlags = D3D11_RESOURCE_MISC_GENERATE_MIPS;
    ComPtr<ID3D11Texture2D> tex;
    winrt::check_hresult(device->CreateTexture2D(&desc, nullptr, &tex));
    context->UpdateSubresource(tex.Get(), 0, nullptr, img.rgba.data(), img.width * 4, 0);
    ComPtr<ID3D11ShaderResourceView> view;
    winrt::check_hresult(device->CreateShaderResourceView(tex.Get(), nullptr, &view));
    context->GenerateMips(view.Get());
    return view;
}
bool known(const std::string &c) {
    return c.size() == 2 && c != "ZZ" && c[0] >= 'A' && c[0] <= 'Z' && c[1] >= 'A' && c[1] <= 'Z';
}
} // namespace
void renderer::initialize(HWND window) {
    DXGI_SWAP_CHAIN_DESC d{};
    d.BufferCount = 2;
    d.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    d.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    d.OutputWindow = window;
    d.SampleDesc.Count = 1;
    d.Windowed = TRUE;
    d.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
    HRESULT result = E_FAIL;
    for (auto driver : {D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP}) {
        result = D3D11CreateDeviceAndSwapChain(nullptr, driver, nullptr, 0, nullptr, 0, D3D11_SDK_VERSION, &d,
                                               &swap, &device, nullptr, &context);
        if (SUCCEEDED(result))
            break;
    }
    winrt::check_hresult(result);
    create_target();
    auto land = image(yl_earth_texture);
    for (size_t i = 0; i < land.rgba.size(); i += 4) {
        const BYTE gray = static_cast<BYTE>(47 + land.rgba[i + 1] * 174 / 255);
        land.rgba[i] = land.rgba[i + 1] = land.rgba[i + 2] = gray;
        land.rgba[i + 3] = 255;
    }
    earth = texture(device.Get(), context.Get(), land);
    auto atlas = image(yl_flag_atlas);
    flags = texture(device.Get(), context.Get(), atlas);
    atlas_width = atlas.width;
    atlas_height = atlas.height;
    flag_pixels = std::move(atlas.rgba);
    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    gui_context = true;
    win32_ready = ImGui_ImplWin32_Init(window);
    dx11_ready = ImGui_ImplDX11_Init(device.Get(), context.Get());
    if (!win32_ready || !dx11_ready)
        throw std::runtime_error("Не удалось запустить Dear ImGui.");
}
void renderer::create_target() {
    ComPtr<ID3D11Texture2D> buffer;
    winrt::check_hresult(swap->GetBuffer(0, IID_PPV_ARGS(&buffer)));
    winrt::check_hresult(device->CreateRenderTargetView(buffer.Get(), nullptr, &target));
}
renderer::~renderer() {
    if (dx11_ready)
        ImGui_ImplDX11_Shutdown();
    if (win32_ready)
        ImGui_ImplWin32_Shutdown();
    if (gui_context)
        ImGui::DestroyContext();
}
void renderer::begin_frame() {
    ImGui_ImplDX11_NewFrame();
    ImGui_ImplWin32_NewFrame();
    ImGui::NewFrame();
}
void renderer::invalidate_fonts() { ImGui_ImplDX11_InvalidateDeviceObjects(); }
bool renderer::present() {
    ImGui::Render();
    constexpr float clear[] = {.02745f, .02745f, .02745f, 1};
    context->OMSetRenderTargets(1, target.GetAddressOf(), nullptr);
    context->ClearRenderTargetView(target.Get(), clear);
    ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
    auto result = swap->Present(1, 0);
    winrt::check_hresult(result);
    return result != DXGI_STATUS_OCCLUDED;
}
void renderer::resize(UINT w, UINT h) {
    context->OMSetRenderTargets(0, nullptr, nullptr);
    target.Reset();
    winrt::check_hresult(swap->ResizeBuffers(0, w, h, DXGI_FORMAT_UNKNOWN, 0));
    create_target();
}
void renderer::flag(ImDrawList &draw, ImVec2 p, float h, const std::string &c, ImFont *icons) const {
    float w = h * 4 / 3;
    if (!known(c)) {
        ImVec2 mid(p.x + w * .5f, p.y + h * .5f);
        draw_icon(draw, icons, action_icon::globe, mid, ImGui::GetColorU32(ImVec4(.65f, .65f, .65f, 1)));
        return;
    }
    float u = float(c[1] - 'A'), v = float(c[0] - 'A');
    draw.AddImageRounded((ImTextureID)flags.Get(), p, {p.x + w, p.y + h}, {(u + .01f) / 26, (v + .01f) / 26},
                         {(u + .99f) / 26, (v + .99f) / 26}, ImGui::GetColorU32(ImVec4(1, 1, 1, 1)),
                         h * .16f);
}
HICON renderer::icon(const std::string &c) const {
    if (!known(c))
        return nullptr;
    // CreateIcon expects a bottom-up BGRA bitmap and a word-aligned monochrome mask.
    BYTE pixels[32 * 32 * 4]{}, mask[32 * 4]{};
    for (int y = 0; y < 24; ++y)
        for (int x = 0; x < 32; ++x) {
            size_t sx = (c[1] - 'A') * (atlas_width / 26) + x * (atlas_width / 26) / 32;
            size_t sy = (c[0] - 'A') * (atlas_height / 26) + y * (atlas_height / 26) / 24;
            auto src = &flag_pixels[(sy * atlas_width + sx) * 4];
            auto dst = &pixels[((31 - (y + 4)) * 32 + x) * 4];
            dst[0] = src[2];
            dst[1] = src[1];
            dst[2] = src[0];
            dst[3] = src[3];
        }
    return CreateIcon(GetModuleHandleW(nullptr), 32, 32, 1, 32, mask, pixels);
}
} // namespace yl
