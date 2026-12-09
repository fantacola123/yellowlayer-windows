#include "vpn/tunnel.hpp"
#include "resource_ids.h"

#include <bcrypt.h>
#include <sddl.h>
#include <shlobj.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <fstream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <system_error>

namespace yl {
namespace {

namespace fs = std::filesystem;

[[noreturn]] void error(const char *message, DWORD code = GetLastError()) {
    throw std::runtime_error(std::string(message) + " (Windows " + std::to_string(code) + ").");
}

void extract(unsigned id, const fs::path &path) {
    HRSRC resource = FindResourceW(nullptr, MAKEINTRESOURCEW(id), RT_RCDATA);
    HGLOBAL data = resource ? LoadResource(nullptr, resource) : nullptr;
    if (!data)
        error("В приложение не включён движок AmneziaWG");
    const auto *bytes = static_cast<const char *>(LockResource(data));
    const DWORD size = SizeofResource(nullptr, resource);
    std::ofstream out(path, std::ios::binary);
    if (bytes && size)
        out.write(bytes, size);
    out.close();
    if (!bytes || !size || !out)
        throw std::runtime_error("Не удалось распаковать движок AmneziaWG.");
}

std::wstring quote(const fs::path &path) { return L"\"" + path.wstring() + L"\""; }

std::string read_handshake(const fs::path &command, const std::wstring &name, std::string &diagnostic) {
    SECURITY_ATTRIBUTES security{sizeof(security), nullptr, TRUE};
    HANDLE read = nullptr;
    HANDLE write = nullptr;
    if (!CreatePipe(&read, &write, &security, 4096))
        error("Не удалось открыть канал диагностики");
    if (!SetHandleInformation(read, HANDLE_FLAG_INHERIT, 0)) {
        const DWORD code = GetLastError();
        CloseHandle(read);
        CloseHandle(write);
        error("Не удалось настроить канал диагностики", code);
    }
    HANDLE input = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &security,
                               OPEN_EXISTING, 0, nullptr);
    if (input == INVALID_HANDLE_VALUE) {
        const DWORD code = GetLastError();
        CloseHandle(read);
        CloseHandle(write);
        error("Не удалось открыть ввод для awg.exe", code);
    }

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = input;
    startup.hStdOutput = write;
    startup.hStdError = write;
    PROCESS_INFORMATION process{};
    auto arguments = quote(command) + L" show " + name + L" latest-handshakes";
    const BOOL created = CreateProcessW(command.c_str(), arguments.data(), nullptr, nullptr, TRUE,
                                        CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process);
    const DWORD create_error = GetLastError();
    CloseHandle(input);
    CloseHandle(write);
    std::string result;
    if (created) {
        if (WaitForSingleObject(process.hProcess, 1800) == WAIT_OBJECT_0) {
            DWORD exit_code = 1;
            DWORD bytes = 0;
            char buffer[2048];
            GetExitCodeProcess(process.hProcess, &exit_code);
            if (ReadFile(read, buffer, sizeof(buffer), &bytes, nullptr))
                result.assign(buffer, bytes);
            if (exit_code != 0) {
                const auto end = result.find_last_not_of("\r\n");
                result.resize(end == std::string::npos ? 0 : end + 1);
                diagnostic = "awg.exe завершился с кодом " + std::to_string(exit_code);
                if (!result.empty())
                    diagnostic += ": " + result;
                result.clear();
            }
        } else {
            TerminateProcess(process.hProcess, 1);
            diagnostic = "awg.exe не ответил при проверке рукопожатия.";
        }
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
    }
    CloseHandle(read);
    if (!created)
        error("Не удалось запустить awg.exe", create_error);
    return result;
}

// On-disk ringlogger layout of the bundled AmneziaWG 3.1.0.
struct engine_log_buffer {
    uint32_t magic;
    uint32_t next;
    struct log_line {
        int64_t unix_nanoseconds;
        std::array<char, 512> text;
    };
    std::array<log_line, 2048> lines;
};
static_assert(sizeof(engine_log_buffer) == 8 + 2048 * 520);

} // namespace

vpn_tunnel::vpn_tunnel() {
    uint64_t random;
    if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&random), sizeof(random),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        throw std::runtime_error("Не удалось создать имя туннеля.");
    wchar_t suffix[17];
    swprintf_s(suffix, L"%016llx", static_cast<unsigned long long>(random));
    name_ = std::wstring(L"YL-") + suffix;
    PWSTR program_data = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &program_data)))
        throw std::runtime_error("Не удалось найти каталог ProgramData.");
    folder_ = fs::path(program_data) / (L"YellowLayer-" + name_);
    CoTaskMemFree(program_data);
    PWSTR program_files = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramFiles, 0, nullptr, &program_files))) {
        engine_log_ = fs::path(program_files) / L"AmneziaWG" / L"Data" / L"log.bin";
        CoTaskMemFree(program_files);
    }

    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
                                                              SDDL_REVISION_1, &descriptor, nullptr))
        error("Не удалось создать разрешения каталога");
    SECURITY_ATTRIBUTES permissions{sizeof(permissions), descriptor, FALSE};
    const BOOL created = CreateDirectoryW(folder_.c_str(), &permissions);
    const DWORD code = GetLastError();
    LocalFree(descriptor);
    if (!created)
        error("Не удалось создать защищённый каталог туннеля", code);
    try {
        extract(yl_vpn_engine, folder_ / L"amneziawg.exe");
        extract(yl_vpn_tool, folder_ / L"awg.exe");
        extract(yl_wintun_driver, folder_ / L"wintun.dll");
    } catch (...) {
        std::error_code ignored;
        fs::remove_all(folder_, ignored);
        throw;
    }
}

vpn_tunnel::~vpn_tunnel() {
    if (stop()) {
        std::error_code ignored;
        fs::remove_all(folder_, ignored);
    }
    if (service_)
        CloseServiceHandle(service_);
}

void vpn_tunnel::start(vpn_session &session) {
    const auto config_path = folder_ / (name_ + L".conf");
    std::ofstream file(config_path, std::ios::binary);
    file.write(session.config.data(), static_cast<std::streamsize>(session.config.size()));
    SecureZeroMemory(session.config.data(), session.config.size());
    session.config.clear();
    file.close();
    if (!file)
        throw std::runtime_error("Не удалось записать конфигурацию туннеля.");

    const auto service_name = L"AmneziaWGTunnel$" + name_;
    const auto command = quote(folder_ / L"amneziawg.exe") + L" /tunnelservice " + quote(config_path);
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!manager)
        error("Не удалось открыть диспетчер служб");
    service_ =
        CreateServiceW(manager, service_name.c_str(), (L"YellowLayer " + name_).c_str(),
                       SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG | DELETE,
                       SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, command.c_str(),
                       nullptr, nullptr, L"Nsi\0TcpIp\0", nullptr, nullptr);
    const DWORD code = GetLastError();
    CloseServiceHandle(manager);
    if (!service_)
        error("Не удалось создать службу туннеля", code);
    SERVICE_SID_INFO sid{SERVICE_SID_TYPE_UNRESTRICTED};
    if (!ChangeServiceConfig2W(service_, SERVICE_CONFIG_SERVICE_SID_INFO, &sid))
        error("Не удалось настроить службу туннеля");
    if (!StartServiceW(service_, 0, nullptr))
        error("Не удалось запустить службу туннеля");
}

bool vpn_tunnel::running() const {
    SERVICE_STATUS status{};
    if (!QueryServiceStatus(service_, &status))
        error("Не удалось узнать состояние службы");
    if (status.dwCurrentState == SERVICE_STOPPED) {
        if (status.dwWin32ExitCode != ERROR_SERVICE_SPECIFIC_ERROR)
            error("Служба AmneziaWG остановилась", status.dwWin32ExitCode);
        constexpr std::array reasons{"",
                                     "Не удалось открыть журнал",
                                     "Не удалось прочитать конфигурацию",
                                     "Не удалось создать адаптер Wintun",
                                     "Не удалось открыть канал управления",
                                     "Ошибка DNS",
                                     "Ошибка правил брандмауэра",
                                     "Не удалось настроить движок",
                                     "Не удалось привязать сокеты к маршруту",
                                     "Не удалось применить сетевые настройки"};
        const auto code = status.dwServiceSpecificExitCode;
        std::string detail = "Служба AmneziaWG остановилась (код AmneziaWG " + std::to_string(code) + ")";
        if (code > 0 && code < reasons.size())
            detail += ". " + std::string(reasons[code]);
        throw std::runtime_error(detail + ".");
    }
    return status.dwCurrentState == SERVICE_RUNNING;
}

bool vpn_tunnel::handshaken(const std::string &host_key, std::string &diagnostic) const {
    diagnostic.clear();
    std::istringstream output(read_handshake(folder_ / L"awg.exe", name_, diagnostic));
    std::string key;
    uint64_t timestamp;
    while (output >> key >> timestamp) {
        if (key == host_key) {
            if (timestamp != 0)
                return true;
            diagnostic = "Движок ожидает первое рукопожатие.";
            return false;
        }
    }
    if (diagnostic.empty())
        diagnostic = "Движок пока не вернул состояние узла.";
    return false;
}

void vpn_tunnel::read_log(const log_callback &log) {
    if (engine_log_.empty())
        return;
    std::ifstream file(engine_log_, std::ios::binary);
    if (!file)
        return;
    auto snapshot = std::make_unique<engine_log_buffer>();
    if (!file.read(reinterpret_cast<char *>(snapshot.get()), sizeof(engine_log_buffer)) ||
        snapshot->magic != 0x0badbabe)
        return;
    const uint32_t end = snapshot->next;
    const uint32_t capacity = static_cast<uint32_t>(snapshot->lines.size());
    if (end - next_log_ > capacity)
        next_log_ = end - capacity;
    std::string prefix = "[TUN] [";
    for (const wchar_t ch : name_)
        prefix.push_back(static_cast<char>(ch)); // Generated ASCII tunnel name.
    prefix += "] ";
    for (; next_log_ != end; ++next_log_) {
        const auto &line = snapshot->lines[next_log_ % capacity];
        if (!line.unix_nanoseconds) {
            if (next_log_ + 1 == end)
                break;
            continue;
        }
        const auto nul = std::find(line.text.begin(), line.text.end(), '\0');
        const std::string_view text(line.text.data(), static_cast<size_t>(nul - line.text.begin()));
        if (!text.starts_with(prefix))
            continue;
        const auto message = text.substr(prefix.size());
        std::string lower(message);
        std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char ch) {
            return ch >= 'A' && ch <= 'Z' ? static_cast<char>(ch + 'a' - 'A') : static_cast<char>(ch);
        });
        if (lower.find("privatekey") != std::string::npos || lower.find("private_key") != std::string::npos ||
            lower.find("preshared") != std::string::npos)
            continue;
        log("AmneziaWG: " + std::string(message));
    }
}

bool vpn_tunnel::stop() noexcept {
    if (!service_)
        return true;
    SERVICE_STATUS status{};
    for (unsigned attempt = 0; attempt < 100; ++attempt) {
        if (QueryServiceStatus(service_, &status)) {
            if (status.dwCurrentState == SERVICE_STOPPED) {
                if (!DeleteService(service_) && GetLastError() != ERROR_SERVICE_MARKED_FOR_DELETE)
                    return false;
                CloseServiceHandle(service_);
                service_ = nullptr;
                return true;
            }
            if (status.dwCurrentState != SERVICE_STOP_PENDING)
                ControlService(service_, SERVICE_CONTROL_STOP, &status);
        }
        Sleep(100);
    }
    return false;
}

} // namespace yl
