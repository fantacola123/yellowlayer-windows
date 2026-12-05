#define _POSIX_C_SOURCE 200809L

#include "mux.h"
#include "nathole/nathole.h"
#include <arpa/inet.h>
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int mux_init(struct HostMux *m, int ext_port, int awg_local_port,
             const struct AwgParams *params) {
    if (!m || !params || ext_port <= 0 || ext_port > 65535 ||
        awg_local_port <= 0 || awg_local_port > 65535) {
        return -1;
    }

    memset(m, 0, sizeof(*m));
    m->ext_sock = -1;
    m->params = *params;
    for (int i = 0; i < MUX_MAX_PEERS; i++) {
        m->peers[i].local_sock = -1;
    }

    m->awg_local_addr.sin_family = AF_INET;
    m->awg_local_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    m->awg_local_addr.sin_port = htons((uint16_t)awg_local_port);

    m->ext_sock = nathole_make_udp(ext_port, 0);
    if (m->ext_sock < 0) return -1;
    nathole_set_nonblock(m->ext_sock);
    return 0;
}

void mux_close(struct HostMux *m) {
    if (!m) return;
    for (int i = 0; i < MUX_MAX_PEERS; i++) {
        mux_peer_close(m, i);
    }
    if (m->ext_sock >= 0) {
        close(m->ext_sock);
        m->ext_sock = -1;
    }
}

int mux_ext_fd(const struct HostMux *m) {
    return m ? m->ext_sock : -1;
}

int mux_peer_open(struct HostMux *m, int slot,
                  const struct sockaddr_in *wan_addr, uint16_t *out_local_port) {
    if (!m || !wan_addr || !out_local_port || slot < 0 || slot >= MUX_MAX_PEERS)
        return -1;

    if (m->peers[slot].active && m->peers[slot].local_sock >= 0) {
        m->peers[slot].wan_addr = *wan_addr;
        m->peers[slot].has_rx = 0;
        *out_local_port = m->peers[slot].local_port;
        return 0;
    }

    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;

    struct sockaddr_in la;
    memset(&la, 0, sizeof(la));
    la.sin_family = AF_INET;
    la.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    la.sin_port = 0;
    if (bind(s, (struct sockaddr *)&la, sizeof(la)) < 0) {
        close(s);
        return -1;
    }

    socklen_t la_len = sizeof(la);
    if (getsockname(s, (struct sockaddr *)&la, &la_len) < 0) {
        close(s);
        return -1;
    }
    nathole_set_nonblock(s);

    m->peers[slot].active = 1;
    m->peers[slot].local_sock = s;
    m->peers[slot].local_port = ntohs(la.sin_port);
    m->peers[slot].wan_addr = *wan_addr;
    m->peers[slot].has_rx = 0;

    *out_local_port = m->peers[slot].local_port;
    return 0;
}

void mux_peer_close(struct HostMux *m, int slot) {
    if (!m || slot < 0 || slot >= MUX_MAX_PEERS) return;
    if (m->peers[slot].local_sock >= 0) {
        close(m->peers[slot].local_sock);
    }
    m->peers[slot].local_sock = -1;
    m->peers[slot].local_port = 0;
    m->peers[slot].active = 0;
    m->peers[slot].has_rx = 0;
}

static int find_peer_for_packet(struct HostMux *m, const struct sockaddr_in *from,
                                const uint8_t *buf, size_t len) {
    for (int i = 0; i < MUX_MAX_PEERS; i++) {
        if (m->peers[i].active && nathole_same_addr(&m->peers[i].wan_addr, from))
            return i;
    }

    int ip_matches = 0;
    int unique_slot = -1;
    int pending_init_slot = -1;

    for (int i = 0; i < MUX_MAX_PEERS; i++) {
        if (!m->peers[i].active) continue;
        if (m->peers[i].wan_addr.sin_addr.s_addr != from->sin_addr.s_addr) continue;

        ip_matches++;
        unique_slot = i;
        if (!m->peers[i].has_rx) pending_init_slot = i;
    }

    int chosen = -1;
    if (awg_packet_is_init(buf, len, &m->params) && pending_init_slot >= 0) {
        chosen = pending_init_slot;
    } else if (ip_matches == 1) {
        chosen = unique_slot;
    }

    if (chosen >= 0) {
        m->peers[chosen].wan_addr.sin_port = from->sin_port;
    }
    return chosen;
}

void mux_forward_to_awg(struct HostMux *m, const struct sockaddr_in *from,
                        const uint8_t *buf, size_t len) {
    if (!m || !from || !buf || len == 0) return;
    if (!awg_packet_is_valid(buf, len, &m->params)) return;

    int slot = find_peer_for_packet(m, from, buf, len);
    if (slot < 0 || m->peers[slot].local_sock < 0) return;

    m->peers[slot].has_rx = 1;
    sendto(m->peers[slot].local_sock, buf, len, 0,
           (const struct sockaddr *)&m->awg_local_addr, sizeof(m->awg_local_addr));
}

void mux_forward_to_wan(struct HostMux *m, int slot) {
    if (!m || slot < 0 || slot >= MUX_MAX_PEERS) return;
    if (!m->peers[slot].active || m->peers[slot].local_sock < 0) return;

    int fd = m->peers[slot].local_sock;
    for (int batch = 0; batch < 64; batch++) {
        struct sockaddr_in from;
        socklen_t from_len = sizeof(from);
        ssize_t n = recvfrom(fd, m->rx_buf, sizeof(m->rx_buf), 0,
                             (struct sockaddr *)&from, &from_len);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) continue;
        if (from.sin_addr.s_addr != htonl(INADDR_LOOPBACK) ||
            from.sin_port != m->awg_local_addr.sin_port) {
            continue;
        }

        sendto(m->ext_sock, m->rx_buf, (size_t)n, 0,
               (const struct sockaddr *)&m->peers[slot].wan_addr,
               sizeof(m->peers[slot].wan_addr));
    }
}

int mux_fill_pollfds(const struct HostMux *m, struct pollfd *pfds,
                     int *slot_map, int max_pfds) {
    if (!m || !pfds || !slot_map || max_pfds <= 0) return 0;

    int count = 0;
    for (int i = 0; i < MUX_MAX_PEERS && count < max_pfds; i++) {
        if (!m->peers[i].active || m->peers[i].local_sock < 0) continue;
        pfds[count].fd = m->peers[i].local_sock;
        pfds[count].events = POLLIN;
        pfds[count].revents = 0;
        slot_map[count] = i;
        count++;
    }
    return count;
}
