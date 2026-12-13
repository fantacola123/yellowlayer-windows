#include "storage/profile_store.hpp"
#include "vpn/protocol.hpp"
#include <windows.h>
#include <wincrypt.h>
#include <shlobj.h>
#include <winrt/Windows.Data.Json.h>
#include <cmath>
#include <fstream>
#include <stdexcept>
#include <winrt/Windows.Foundation.Collections.h>

namespace yl {
namespace {
using namespace winrt;
using namespace Windows::Data::Json;
void check(bool ok) {
    if (!ok)
        throw std::runtime_error("Не удалось прочитать или записать configs.json.");
}
std::wstring protect(const std::string &value) {
    DATA_BLOB input{static_cast<DWORD>(value.size()), (BYTE *)value.data()}, output{};
    check(CryptProtectData(&input, L"YellowLayer", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN,
                           &output) != 0);
    std::unique_ptr<void, decltype(&LocalFree)> memory(output.pbData, LocalFree);
    DWORD length = 0;
    constexpr DWORD flags = CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF;
    check(CryptBinaryToStringW(output.pbData, output.cbData, flags, nullptr, &length) != 0);
    std::wstring encoded(length, L'\0');
    check(CryptBinaryToStringW(output.pbData, output.cbData, flags, encoded.data(), &length) != 0);
    encoded.resize(length);
    return encoded;
}
std::string unprotect(const hstring &encoded) {
    DWORD length = 0;
    check(CryptStringToBinaryW(encoded.c_str(), encoded.size(), CRYPT_STRING_BASE64, nullptr, &length,
                               nullptr, nullptr) != 0);
    std::vector<BYTE> bytes(length);
    check(CryptStringToBinaryW(encoded.c_str(), encoded.size(), CRYPT_STRING_BASE64, bytes.data(), &length,
                               nullptr, nullptr) != 0);
    DATA_BLOB input{length, bytes.data()}, output{};
    if (!CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output))
        throw std::runtime_error("Windows не смогла расшифровать ключ профиля для текущего пользователя.");
    std::unique_ptr<void, decltype(&LocalFree)> memory(output.pbData, LocalFree);
    std::string result((char *)output.pbData, output.cbData);
    SecureZeroMemory(output.pbData, output.cbData);
    return result;
}
} // namespace
std::filesystem::path profile_store::default_path() {
    PWSTR folder = nullptr;
    winrt::check_hresult(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &folder));
    std::filesystem::path path(folder);
    CoTaskMemFree(folder);
    return path / L"YellowLayer" / L"configs.json";
}
profile_list profile_store::load() const {
    profile_list result;
    if (!std::filesystem::exists(path)) {
        save(result);
        return result;
    }
    check(std::filesystem::file_size(path) <= 8 * 1024 * 1024);
    std::ifstream stream(path, std::ios::binary);
    check(stream.good());
    std::string bytes{std::istreambuf_iterator<char>(stream), {}};
    auto root = JsonObject::Parse(to_hstring(bytes));
    check(root.GetNamedNumber(L"version") == 1);
    result.allow_lan = root.GetNamedBoolean(L"allow_lan", false);
    if (root.GetNamedString(L"language", L"ru") == L"en")
        result.language = ui_language::english;
    for (auto v : root.GetNamedArray(L"profiles")) {
        auto obj = v.GetObject();
        profile_entry profile{std::wstring(obj.GetNamedString(L"name")),
                              unprotect(obj.GetNamedString(L"bundle"))};
        check(!profile.name.empty() && valid_bundle(profile.bundle));
        profile.country = to_string(obj.GetNamedString(L"country", L""));
        result.items.push_back(std::move(profile));
    }
    const double index = root.GetNamedNumber(L"selected");
    check(std::floor(index) == index &&
          (result.items.empty() ? index == -1 : (index >= 0 && index < result.items.size())));
    result.selected = static_cast<int>(index);
    return result;
}
void profile_store::save(const profile_list &profiles) const {
    JsonObject root;
    root.Insert(L"version", JsonValue::CreateNumberValue(1));
    root.Insert(L"selected", JsonValue::CreateNumberValue(profiles.selected));
    root.Insert(L"allow_lan", JsonValue::CreateBooleanValue(profiles.allow_lan));
    root.Insert(L"language",
                JsonValue::CreateStringValue(profiles.language == ui_language::english ? L"en" : L"ru"));
    JsonArray items;
    for (const auto &p : profiles.items) {
        JsonObject obj;
        obj.Insert(L"name", JsonValue::CreateStringValue(p.name));
        obj.Insert(L"bundle", JsonValue::CreateStringValue(protect(p.bundle)));
        if (!p.country.empty())
            obj.Insert(L"country", JsonValue::CreateStringValue(to_hstring(p.country)));
        items.Append(obj);
    }
    root.Insert(L"profiles", items);
    const auto bytes = to_string(root.Stringify());
    check(bytes.size() <= 8 * 1024 * 1024);
    std::filesystem::create_directories(path.parent_path());
    auto temp = path;
    temp += L".tmp";
    HANDLE file =
        CreateFileW(temp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    check(file != INVALID_HANDLE_VALUE);
    DWORD count = 0;
    bool ok = WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) &&
              count == bytes.size() && FlushFileBuffers(file);
    CloseHandle(file);
    if (!ok || !MoveFileExW(temp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(temp.c_str());
        check(false);
    }
}
} // namespace yl
