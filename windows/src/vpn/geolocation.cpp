#include "vpn/geolocation.hpp"
#include "resource_ids.h"
#include "platform/network.h"
#include <windows.h>
#include <iphlpapi.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Devices.Geolocation.h>
#include <winrt/Windows.Devices.Enumeration.h>
#include <winrt/Windows.Networking.Connectivity.h>
#include <winrt/Windows.Networking.Sockets.h>
#include <winrt/Windows.Storage.Streams.h>
#include <algorithm>
#include <chrono>
#include <cmath>
#include <vector>

namespace yl {
namespace {
using namespace std::chrono;
using namespace winrt;
using namespace Windows::Foundation;
using namespace Windows::Networking;
using namespace Windows::Networking::Connectivity;
using namespace Windows::Networking::Sockets;
using namespace Windows::Storage::Streams;

NetworkAdapter adapter_for(uint32_t index) {
    NET_LUID luid{};
    GUID id{};
    if (ConvertInterfaceIndexToLuid(index, &luid) || ConvertInterfaceLuidToGuid(&luid, &id))
        return nullptr;
    for (const auto &host : NetworkInformation::GetHostNames()) {
        auto info = host.IPInformation();
        if (!info)
            continue;
        auto adapter = info.NetworkAdapter();
        if (adapter && adapter.NetworkAdapterId() == guid(id))
            return adapter;
    }
    return nullptr;
}

// Every operation shares the deadline, including DNS, TLS and reads. Cancelling discovery
// on disconnect never cancels signaling or changes the machine's routes.
template <class operation_type>
auto finish(const operation_type &operation, steady_clock::time_point deadline, std::stop_token stop) {
    std::stop_callback cancel(stop, [&]() noexcept {
        try {
            operation.Cancel();
        } catch (...) {
        }
    });
    const auto left = deadline - steady_clock::now();
    if (left <= steady_clock::duration::zero() ||
        operation.wait_for(duration_cast<winrt::Windows::Foundation::TimeSpan>(left)) !=
            AsyncStatus::Completed) {
        operation.Cancel();
        throw hresult_canceled();
    }
    return operation.GetResults();
}
std::string observed_ip(uint32_t index, std::stop_token stop) {
    auto deadline = steady_clock::now() + seconds(4);
    auto adapter = adapter_for(index);
    if (!adapter || stop.stop_requested())
        return {};
    StreamSocket socket;
    finish(socket.ConnectAsync(HostName(L"api.ipify.org"), L"443", SocketProtectionLevel::Tls12, adapter),
           deadline, stop);
    DataWriter writer(socket.OutputStream());
    writer.WriteString(L"GET / HTTP/1.0\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n");
    finish(writer.StoreAsync(), deadline, stop);
    DataReader reader(socket.InputStream());
    reader.InputStreamOptions(InputStreamOptions::Partial);
    std::string response;
    while (response.size() < 8192) {
        auto size = finish(reader.LoadAsync(1024), deadline, stop);
        if (!size)
            break;
        std::vector<uint8_t> bytes(size);
        reader.ReadBytes(bytes);
        response.append(reinterpret_cast<const char *>(bytes.data()), size);
    }
    auto headers = response.find("\r\n\r\n");
    if (headers == std::string::npos ||
        !(response.starts_with("HTTP/1.0 200 ") || response.starts_with("HTTP/1.1 200 ")))
        return {};
    auto ip = response.substr(headers + 4);
    ip.erase(ip.find_last_not_of(" \r\n\t") + 1);
    return ip;
}
std::optional<geo_location> device_location(std::stop_token stop) {
    using namespace Windows::Devices::Geolocation;
    using namespace Windows::Devices::Enumeration;
    try {
        auto access = DeviceAccessInformation::CreateFromDeviceClass(DeviceClass::Location);
        if (access.CurrentStatus() != DeviceAccessStatus::Allowed || stop.stop_requested())
            return {};
        Geolocator locator;
        auto deadline = steady_clock::now() + milliseconds(1000);
        auto fix = finish(locator.GetGeopositionAsync(minutes(2), seconds(1)), deadline, stop);
        const auto point = fix.Coordinate().Point().Position();
        if (std::isfinite(point.Latitude) && std::isfinite(point.Longitude) &&
            std::abs(point.Latitude) <= 90 && std::abs(point.Longitude) <= 180)
            return geo_location{point.Latitude, point.Longitude};
    } catch (const winrt::hresult_error &) {
        // Location services may be disabled or have no recent fix on a desktop.
    }
    return {};
}
#pragma pack(push, 1)
struct ipv4_range {
    uint32_t first;
    int16_t lat, lon;
    char country[2];
};
#pragma pack(pop)
static_assert(sizeof(ipv4_range) == 10);
} // namespace
std::optional<geo_location> lookup_location(const std::string &ipv4) {
    IN_ADDR parsed{};
    if (InetPtonA(AF_INET, ipv4.c_str(), &parsed) != 1)
        return {};
    const auto number = ntohl(parsed.s_addr);
    const auto module = GetModuleHandleW(nullptr);
    auto res = FindResourceW(module, MAKEINTRESOURCEW(yl_geoip_index), RT_RCDATA);
    if (!res)
        return {};
    const auto *begin = static_cast<const ipv4_range *>(LockResource(LoadResource(module, res)));
    if (!begin)
        return {};
    auto end = begin + SizeofResource(module, res) / sizeof(ipv4_range);
    auto it = std::upper_bound(begin, end, number,
                               [](uint32_t key, const ipv4_range &range) { return key < range.first; });
    if (it == begin || (--it)->lat == INT16_MIN)
        return {};
    return geo_location{it->lat / 100., it->lon / 100., std::string(it->country, 2)};
}
std::optional<geo_location> locate_client(uint32_t index, std::stop_token stop) {
    try {
        winrt::init_apartment();
        struct apartment_guard {
            ~apartment_guard() { winrt::uninit_apartment(); }
        } apartment;
        if (auto location = device_location(stop))
            return location;
        if (stop.stop_requested())
            return {};
        return lookup_location(observed_ip(index, stop));
    } catch (const std::exception &) {
        return {};
    }
}
} // namespace yl
