#include "vpn/protocol.hpp"

#include <iostream>

int main(int argc, char **argv) {
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0)
        return 1;
    std::string bundle;
    std::getline(std::cin, bundle);
    int result = 0;
    try {
        std::stop_source stop;
        const auto mode = argc == 3 ? std::string_view(argv[2]) : std::string_view{};
        const bool system_route = mode == "--system-route";
        const auto listen_port = mode == "--ephemeral-port" ? std::optional{uint16_t{0}} : std::nullopt;
        auto session = yl::negotiate(
            bundle, stop.get_token(), [](const std::string &line) { std::cerr << line << '\n'; },
            !system_route, listen_port);
        if (argc >= 2 && std::string_view(argv[1]) == "--config") {
            std::cout << session.config;
        } else
            for (const auto *field : {"Address = ", "ListenPort = ", "Endpoint = "}) {
                const auto begin = session.config.find(field);
                if (begin == std::string::npos) {
                    result = 1;
                    break;
                }
                const auto end = session.config.find('\n', begin);
                std::cout << session.config.substr(begin, end - begin) << '\n';
            }
        SecureZeroMemory(session.config.data(), session.config.size());
    } catch (const std::exception &failure) {
        std::cerr << failure.what() << '\n';
        result = 1;
    }
    WSACleanup();
    return result;
}
