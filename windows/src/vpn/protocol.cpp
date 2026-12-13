#include "vpn/protocol.hpp"

#include <iphlpapi.h>

extern "C" {
#include "bundle.h"
#include "common.h"
#include "control.h"
#include "crypto.h"
}

#include <chrono>
#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <thread>

namespace yl {
namespace {

using namespace std::chrono;

class udp_socket {
  public:
    udp_socket() : socket_(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)) {}
    ~udp_socket() {
        if (socket_ != INVALID_SOCKET)
            closesocket(socket_);
    }
    udp_socket(const udp_socket &) = delete;
    udp_socket &operator=(const udp_socket &) = delete;
    SOCKET get() const { return socket_; }

  private:
    SOCKET socket_;
};

sockaddr_in ipv4(const char *ip, int port) {
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<uint16_t>(port));
    if (InetPtonA(AF_INET, ip, &address.sin_addr) != 1)
        throw std::runtime_error("Некорректный IPv4-адрес посредника.");
    return address;
}

// The bundled AmneziaWG service selects the lowest-metric active default route.
// Match that choice before advertising our UDP endpoint to the mediator.
NET_IFINDEX transport_interface() {
    PMIB_IPFORWARD_TABLE2 table = nullptr;
    const DWORD result = GetIpForwardTable2(AF_INET, &table);
    if (result != NO_ERROR)
        throw std::runtime_error("Не удалось прочитать маршруты IPv4 (Windows " + std::to_string(result) +
                                 ").");
    const std::unique_ptr<MIB_IPFORWARD_TABLE2, decltype(&FreeMibTable)> routes(table, FreeMibTable);
    NET_IFINDEX index = 0;
    uint64_t lowest = std::numeric_limits<uint64_t>::max();
    for (ULONG i = 0; i < routes->NumEntries; ++i) {
        const auto &route = routes->Table[i];
        if (route.DestinationPrefix.PrefixLength != 0)
            continue;

        MIB_IF_ROW2 adapter{};
        adapter.InterfaceLuid = route.InterfaceLuid;
        if (GetIfEntry2(&adapter) != NO_ERROR || adapter.OperStatus != IfOperStatusUp)
            continue;
        MIB_IPINTERFACE_ROW iface{};
        InitializeIpInterfaceEntry(&iface);
        iface.Family = AF_INET;
        iface.InterfaceLuid = route.InterfaceLuid;
        if (GetIpInterfaceEntry(&iface) != NO_ERROR)
            continue;

        const uint64_t metric = static_cast<uint64_t>(route.Metric) + iface.Metric;
        if (metric < lowest) {
            lowest = metric;
            index = route.InterfaceIndex;
        }
    }
    if (!index)
        throw std::runtime_error("Нет активного интерфейса с маршрутом IPv4 по умолчанию.");
    return index;
}

void log_route(const sockaddr_in &destination, NET_IFINDEX selected, const log_callback &log) {
    if (!log)
        return;
    SOCKADDR_INET remote{};
    remote.Ipv4 = destination;
    SOCKADDR_INET source{};
    MIB_IPFORWARD_ROW2 best{};
    if (GetBestRoute2(nullptr, 0, nullptr, &remote, 0, &best, &source) != NO_ERROR ||
        best.InterfaceIndex == selected)
        return;
    MIB_IF_ROW2 adapter{};
    adapter.InterfaceIndex = best.InterfaceIndex;
    char name[256]{};
    if (GetIfEntry2(&adapter) == NO_ERROR)
        WideCharToMultiByte(CP_UTF8, 0, adapter.Alias, -1, name, sizeof(name), nullptr, nullptr);
    std::string route = std::to_string(best.InterfaceIndex);
    if (*name)
        route += " (" + std::string(name) + ")";
    log("Обычный маршрут Windows к хосту использует интерфейс " + route +
        ". Для туннеля используется интерфейс " + std::to_string(selected) + ".");
}

void send(SOCKET socket, const uint8_t *data, size_t length, const sockaddr_in &to) {
    if (sendto(socket, reinterpret_cast<const char *>(data), static_cast<int>(length), 0,
               reinterpret_cast<const sockaddr *>(&to), sizeof(to)) == SOCKET_ERROR)
        throw std::runtime_error("Не удалось отправить UDP-пакет. Проверьте сеть.");
}

struct peer_address {
    sockaddr_in endpoint{};
    std::string address;
};

peer_address exchange(SOCKET socket, const sockaddr_in &mediator, const SigKeys &keys, const char *public_key,
                      std::stop_token stop, const log_callback &log) {
    uint8_t outer_key[SIG_KEY_LEN], inner_key[SIG_KEY_LEN], host_id[SIG_HOSTID_LEN];
    sig_derive_outer(keys.km, outer_key);
    sig_derive_inner(keys.kh, inner_key);
    sig_derive_host_id(keys.kh, host_id);
    std::array<std::array<uint8_t, 8>, 3> request_ids{};
    for (size_t attempt = 0; attempt < request_ids.size(); ++attempt) {
        if (stop.stop_requested())
            throw cancelled{};
        auto &request_id = request_ids[attempt];
        if (crypto_random_bytes(request_id.data(), request_id.size()) != 0)
            throw std::runtime_error("Не удалось получить случайные данные Windows.");
        SigMsg request{};
        request.type = MSG_CLIENT_REGISTER;
        std::memcpy(request.host_id, host_id, sizeof(host_id));
        request.blob_len =
            static_cast<uint8_t>(sig_inner_seal(inner_key, SIG_ROLE_REQUEST, request_id.data(), public_key,
                                                44, request.blob, sizeof(request.blob)));
        uint8_t packet[SIG_RX_BUF];
        const size_t length = sig_seal(outer_key, &request, packet, sizeof(packet));
        if (!request.blob_len || !length)
            throw std::runtime_error("Не удалось зашифровать запрос.");
        if (log)
            log("Запрос посреднику, попытка " + std::to_string(attempt + 1) + " из 3.");
        send(socket, packet, length, mediator);

        const auto deadline = steady_clock::now() + milliseconds(crypto_rand_range(8000, 12000));
        while (steady_clock::now() < deadline) {
            if (stop.stop_requested())
                throw cancelled{};
            WSAPOLLFD poll{socket, POLLRDNORM, 0};
            const int ready = WSAPoll(&poll, 1, 150);
            if (ready == SOCKET_ERROR)
                throw std::runtime_error("Ошибка чтения UDP-сокета.");
            if (!(poll.revents & POLLRDNORM))
                continue;
            sockaddr_in source{};
            int source_length = sizeof(source);
            const int received = recvfrom(socket, reinterpret_cast<char *>(packet), sizeof(packet), 0,
                                          reinterpret_cast<sockaddr *>(&source), &source_length);
            if (received <= 0 || source.sin_addr.s_addr != mediator.sin_addr.s_addr ||
                source.sin_port != mediator.sin_port)
                continue;

            SigMsg reply{};
            if (sig_open(outer_key, packet, received, &reply) || reply.type != MSG_CLIENT_INFO ||
                std::memcmp(reply.host_id, host_id, sizeof(host_id)) || !reply.peer_port)
                continue;
            uint8_t role, id[8], data[NATHOLE_PAYLOAD_LEN + 1]{};
            size_t data_length;
            if (sig_inner_open(inner_key, reply.blob, reply.blob_len, &role, id, data, &data_length,
                               NATHOLE_PAYLOAD_LEN) ||
                role != SIG_ROLE_REPLY)
                continue;
            bool matches = false;
            for (size_t i = 0; i <= attempt; ++i)
                if (!std::memcmp(id, request_ids[i].data(), sizeof(id)))
                    matches = true;
            const auto *address = reinterpret_cast<const char *>(data);
            if (!matches || !bundle_valid_assigned_ip(address))
                continue;
            const std::string address_text(address);
            const size_t slash = address_text.find('/');
            const auto assigned = ipv4(address_text.substr(0, slash).c_str(), 0);
            const uint32_t host_order = ntohl(assigned.sin_addr.s_addr);
            if ((host_order >> 8) != 0x0a0800 || (host_order & 255) < 2 || (host_order & 255) > 249 ||
                address_text.substr(slash) != "/24")
                continue;
            const uint32_t endpoint = ntohl(reply.peer_ip.s_addr);
            if (!endpoint || endpoint == INADDR_BROADCAST || (endpoint >> 28) == 14)
                continue;
            sockaddr_in peer{};
            peer.sin_family = AF_INET;
            peer.sin_addr = reply.peer_ip;
            peer.sin_port = reply.peer_port;
            return {peer, address_text};
        }
        if (log)
            log("Время ожидания ответа хоста истекло.");
    }
    throw std::runtime_error("Хост не ответил через посредника. Проверьте строку и состояние хоста.");
}

} // namespace

bool valid_bundle(const std::string &value) {
    char ip[64]{}, pubkey[64]{};
    int port = 0;
    SigKeys keys{};
    AwgParams params{};
    IN_ADDR addr{};
    bool ok = !bundle_decode(value.c_str(), ip, sizeof(ip), &port, pubkey, &keys, &params) && port > 0 &&
              bundle_valid_pubkey(pubkey) && InetPtonA(AF_INET, ip, &addr) == 1;
    SecureZeroMemory(&keys, sizeof(keys));
    return ok;
}

vpn_session negotiate(const std::string &text, std::stop_token stop, const log_callback &log,
                      bool pin_transport, std::optional<uint16_t> listen_port,
                      const std::function<void(uint32_t)> &transport_ready, bool allow_lan) {
    char mediator_ip[64], host_key[KEY_LEN], public_key[KEY_LEN], private_key[KEY_LEN]{};
    struct key_guard {
        char *key;
        ~key_guard() { SecureZeroMemory(key, KEY_LEN); }
    } wipe{private_key};
    int mediator_port;
    SigKeys keys{};
    AwgParams params{};
    if (bundle_decode(text.c_str(), mediator_ip, sizeof(mediator_ip), &mediator_port, host_key, &keys,
                      &params) ||
        !mediator_port || !bundle_valid_pubkey(host_key))
        throw std::runtime_error("Неверная строка подключения.");
    const auto mediator = ipv4(mediator_ip, mediator_port);
    if (log)
        log("Строка принята. Посредник " + std::string(mediator_ip) + ":" + std::to_string(mediator_port) +
            ".");
    if (crypto_generate_keypair(private_key, public_key) != 0)
        throw std::runtime_error("Не удалось создать ключ подключения.");

    udp_socket socket;
    if (socket.get() == INVALID_SOCKET)
        throw std::runtime_error("Не удалось создать UDP-сокет.");
    NET_IFINDEX interface_index = 0;
    if (pin_transport) {
        interface_index = transport_interface();
        const DWORD interface_option = htonl(interface_index);
        if (setsockopt(socket.get(), IPPROTO_IP, IP_UNICAST_IF,
                       reinterpret_cast<const char *>(&interface_option),
                       sizeof(interface_option)) == SOCKET_ERROR)
            throw std::runtime_error("Не удалось выбрать интерфейс UDP (Winsock " +
                                     std::to_string(WSAGetLastError()) + ").");
        if (log)
            log("Интерфейс UDP для посредника и хоста: " + std::to_string(interface_index) + ".");
        if (transport_ready)
            transport_ready(interface_index);
    }

    sockaddr_in local{};
    local.sin_family = AF_INET;
    // A previous peer may still occupy the same public endpoint on the host.
    // Let Windows allocate a port for this session and reuse it for AmneziaWG.
    local.sin_port = htons(listen_port.value_or(0));
    if (bind(socket.get(), reinterpret_cast<const sockaddr *>(&local), sizeof(local)) == SOCKET_ERROR) {
        const int error = WSAGetLastError();
        throw std::runtime_error("Не удалось открыть UDP-порт (Winsock " + std::to_string(error) + ").");
    }
    int local_length = sizeof(local);
    if (getsockname(socket.get(), reinterpret_cast<sockaddr *>(&local), &local_length) == SOCKET_ERROR)
        throw std::runtime_error("Не удалось определить UDP-порт.");

    const auto peer = exchange(socket.get(), mediator, keys, public_key, stop, log);
    if (interface_index)
        log_route(peer.endpoint, interface_index, log);
    for (int i = 0; i < 3; ++i) {
        if (stop.stop_requested())
            throw cancelled{};
        uint8_t packet[96];
        const size_t length = sig_make_punch(packet, sizeof(packet));
        if (!length)
            throw std::runtime_error("Не удалось сформировать UDP-пакет.");
        send(socket.get(), packet, length, peer.endpoint);
        if (i < 2)
            std::this_thread::sleep_for(milliseconds(crypto_rand_range(30, 90)));
    }

    char host_ip[INET_ADDRSTRLEN];
    if (!InetNtopA(AF_INET, &peer.endpoint.sin_addr, host_ip, sizeof(host_ip)))
        throw std::runtime_error("Не удалось определить адрес хоста.");
    if (log) {
        log("Ответ принят. Хост " + std::string(host_ip) + ":" +
            std::to_string(ntohs(peer.endpoint.sin_port)) + ", адрес в туннеле " + peer.address + ".");
        log("UDP-пакеты отправлены хосту. Локальный порт " + std::to_string(ntohs(local.sin_port)) + ".");
    }
    const size_t last_dot = peer.address.rfind('.');
    const std::string octet = peer.address.substr(last_dot + 1, peer.address.find('/') - last_dot - 1);
    // Any /0 triggers AmneziaWG's global kill switch. Paired /1 routes cover both
    // address families while letting Windows prefer more specific on-link routes.
    const char *allowed_ips = allow_lan ? "0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1" : "0.0.0.0/0, ::/0";
    if (log)
        log(allow_lan ? "Доступ к локальной сети включён. Kill Switch AmneziaWG отключён."
                      : "Доступ к локальной сети отключён. Используется Kill Switch AmneziaWG.");
    std::ostringstream config;
    config << "[Interface]\nPrivateKey = " << private_key << "\nAddress = " << peer.address
           << ", fd00:8::" << octet << "/64"
           << "\nListenPort = " << ntohs(local.sin_port) << "\nDNS = 1.1.1.1"
           << "\nJc = " << params.jc << "\nJmin = " << params.jmin << "\nJmax = " << params.jmax
           << "\nS1 = " << params.s1 << "\nS2 = " << params.s2 << "\nH1 = " << params.h1
           << "\nH2 = " << params.h2 << "\nH3 = " << params.h3 << "\nH4 = " << params.h4
           << "\n\n[Peer]\nPublicKey = " << host_key << "\nEndpoint = " << host_ip << ':'
           << ntohs(peer.endpoint.sin_port) << "\nAllowedIPs = " << allowed_ips
           << "\nPersistentKeepalive = " << crypto_rand_range(10, 16) << '\n';
    return {std::move(config).str(), host_key, host_ip};
}

void send_control(bool disconnect) noexcept {
    udp_socket socket;
    if (socket.get() == INVALID_SOCKET)
        return;
    sockaddr_in target{};
    target.sin_family = AF_INET;
    target.sin_port = htons(CONTROL_PORT);
    target.sin_addr.s_addr = htonl(0x0a080001);
    uint8_t message[49];
    const int size = disconnect ? 1 : static_cast<int>(crypto_rand_range(1, sizeof(message)));
    if (crypto_random_bytes(message, size) != 0)
        return;
    message[0] = disconnect ? MSG_DISCONNECT : MSG_KEEPALIVE;
    for (int i = 0; i < (disconnect ? 3 : 1); ++i)
        sendto(socket.get(), reinterpret_cast<const char *>(message), size, 0,
               reinterpret_cast<const sockaddr *>(&target), sizeof(target));
}

} // namespace yl
