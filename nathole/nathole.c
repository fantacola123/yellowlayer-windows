#define _POSIX_C_SOURCE 200809L

#include "nathole/nathole.h"
#include "crypto.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define CLIENT_TRIES      3
#define PUNCH_PACKETS     3
#define PUNCH_GAP_MIN_MS  30
#define PUNCH_GAP_MAX_MS  90

#define HOST_PUNCH_SLOTS  16
#define HOST_PUNCH_COUNT  8
#define HOST_PUNCH_GAP_MIN_MS 30
#define HOST_PUNCH_GAP_MAX_MS 80

struct HostPunchJob {
    int                sock;
    struct sockaddr_in dst;
    int                remaining;
    long               next_ms;
};

static struct HostPunchJob g_host_punches[HOST_PUNCH_SLOTS];

int nathole_fill_addr(struct sockaddr_in *a, const char *ip, int port) {
    if (port < 0 || port > 65535) return -1;
    memset(a, 0, sizeof(*a));
    a->sin_family = AF_INET;
    a->sin_port = htons((uint16_t)port);
    if (!ip) {
        a->sin_addr.s_addr = htonl(INADDR_ANY);
        return 0;
    }
    return inet_pton(AF_INET, ip, &a->sin_addr) == 1 ? 0 : -1;
}

int nathole_same_addr(const struct sockaddr_in *a, const struct sockaddr_in *b) {
    return a->sin_addr.s_addr == b->sin_addr.s_addr && a->sin_port == b->sin_port;
}

int nathole_set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

int nathole_make_udp(int port, int timeout_sec) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;

    int opt = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    if (timeout_sec > 0) {
        struct timeval tv = { .tv_sec = timeout_sec, .tv_usec = 0 };
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    }

    struct sockaddr_in a;
    if (nathole_fill_addr(&a, NULL, port) != 0) {
        close(s);
        return -1;
    }
    if (bind(s, (struct sockaddr *)&a, sizeof(a)) < 0) {
        close(s);
        return -1;
    }
    return s;
}

static void sleep_ms(long ms) {
    struct timespec ts = {
        .tv_sec  = ms / 1000L,
        .tv_nsec = (ms % 1000L) * 1000000L
    };
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {}
}

static long monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static void clear_host_punches(int sock) {
    if (sock < 0) return;
    for (int i = 0; i < HOST_PUNCH_SLOTS; i++) {
        if (g_host_punches[i].sock == sock) {
            g_host_punches[i].remaining = 0;
        }
    }
}

static void schedule_host_punch(int sock, const struct sockaddr_in *dst) {
    if (sock < 0) return;

    int slot = -1;
    for (int i = 0; i < HOST_PUNCH_SLOTS; i++) {
        if (g_host_punches[i].remaining > 0 &&
            g_host_punches[i].sock == sock &&
            nathole_same_addr(&g_host_punches[i].dst, dst)) {
            slot = i;
            break;
        }
        if (g_host_punches[i].remaining <= 0 && slot < 0) {
            slot = i;
        }
    }

    if (slot >= 0) {
        g_host_punches[slot].sock      = sock;
        g_host_punches[slot].dst       = *dst;
        g_host_punches[slot].remaining = HOST_PUNCH_COUNT - 1;
        g_host_punches[slot].next_ms   = monotonic_ms() +
            (long)crypto_rand_range(HOST_PUNCH_GAP_MIN_MS, HOST_PUNCH_GAP_MAX_MS);
    }
}

static void send_punch(int sock, const struct sockaddr_in *dst) {
    uint8_t buf[128];
    size_t n = sig_make_punch(buf, sizeof(buf));
    if (n == 0) return;
    sendto(sock, buf, n, 0, (const struct sockaddr *)dst, sizeof(*dst));
}

static void send_sig(int sock, const uint8_t k_out[SIG_KEY_LEN], const struct SigMsg *m,
                     const struct sockaddr_in *to) {
    uint8_t wire[SIG_MAX_WIRE];
    size_t n = sig_seal(k_out, m, wire, sizeof(wire));
    if (n) sendto(sock, wire, n, 0, (const struct sockaddr *)to, sizeof(*to));
}

static void peer_fill(struct NatPeer *peer, struct in_addr ip, uint16_t port_be,
                      const uint8_t *data, size_t len) {
    memset(peer, 0, sizeof(*peer));
    peer->addr = ip;
    inet_ntop(AF_INET, &peer->addr, peer->ip, sizeof(peer->ip));
    peer->port = ntohs(port_be);
    if (len > NATHOLE_PAYLOAD_LEN) len = NATHOLE_PAYLOAD_LEN;
    if (len) memcpy(peer->payload, data, len);
    peer->payload[len] = '\0';
    peer->payload_len = len;
}

//---------------------------------------------------------------- client

int nathole_client_punch(const char *med_ip, int med_port,
                         const struct SigKeys *keys,
                         int local_port,
                         const void *payload, size_t payload_len,
                         struct NatPeer *host) {
    struct sockaddr_in med;
    if (nathole_fill_addr(&med, med_ip, med_port) != 0) {
        fprintf(stderr, "[x] Invalid mediator IP: %s\n", med_ip);
        return -1;
    }

    uint8_t k_out[SIG_KEY_LEN], k_in[SIG_KEY_LEN], host_id[SIG_HOSTID_LEN];
    sig_derive_outer(keys->km, k_out);
    sig_derive_inner(keys->kh, k_in);
    sig_derive_host_id(keys->kh, host_id);

    int sock = nathole_make_udp(local_port, 0);
    if (sock < 0) { perror("nathole: bind"); return -1; }

    uint8_t cnonces[CLIENT_TRIES][8];
    int     got = 0;
    struct NatPeer result;
    memset(&result, 0, sizeof(result));

    for (int i = 0; i < CLIENT_TRIES && !got; i++) {
        if (crypto_random_bytes(cnonces[i], 8) != 0) { close(sock); return -1; }

        struct SigMsg req;
        memset(&req, 0, sizeof(req));
        req.type = MSG_CLIENT_REGISTER;
        memcpy(req.host_id, host_id, SIG_HOSTID_LEN);
        size_t bl = sig_inner_seal(k_in, SIG_ROLE_REQUEST, cnonces[i],
                                   payload, payload_len, req.blob, sizeof(req.blob));
        if (bl == 0) { close(sock); return -1; }
        req.blob_len = (uint8_t)bl;
        send_sig(sock, k_out, &req, &med);

        long wait_ms = (long)crypto_rand_range(8000, 12000);
        long start_ms = monotonic_ms();
        while (!got) {
            long rem_ms = wait_ms - (monotonic_ms() - start_ms);
            if (rem_ms <= 0) break;

            struct pollfd pfd = { .fd = sock, .events = POLLIN, .revents = 0 };
            int r = poll(&pfd, 1, (int)rem_ms);
            if (r < 0) {
                if (errno == EINTR) { close(sock); return -1; }
                break;
            }
            if (r == 0) break;

            uint8_t buf[SIG_RX_BUF];
            struct sockaddr_in from;
            socklen_t from_len = sizeof(from);
            ssize_t n = recvfrom(sock, buf, sizeof(buf), 0,
                                 (struct sockaddr *)&from, &from_len);
            if (n < 0) {
                if (errno == EINTR) { close(sock); return -1; }
                continue;
            }
            if (!nathole_same_addr(&from, &med)) continue;

            struct SigMsg m;
            if (sig_open(k_out, buf, (size_t)n, &m) != 0) continue;
            if (m.type != MSG_CLIENT_INFO) continue;
            if (memcmp(m.host_id, host_id, SIG_HOSTID_LEN) != 0) continue;

            uint8_t role = 0, cn[8], data[NATHOLE_PAYLOAD_LEN + 1];
            size_t  dl = 0;
            if (sig_inner_open(k_in, m.blob, m.blob_len, &role, cn,
                               data, &dl, NATHOLE_PAYLOAD_LEN) != 0) continue;
            if (role != SIG_ROLE_REPLY) continue;

            int match = 0;
            for (int j = 0; j <= i; j++)
                if (memcmp(cn, cnonces[j], 8) == 0) match = 1;
            if (!match) continue;

            peer_fill(&result, m.peer_ip, m.peer_port, data, dl);
            got = 1;
        }
    }

    if (!got) {
        close(sock);
        fprintf(stderr, "[x] No valid answer from host/mediator (wrong key or host offline?).\n");
        return -1;
    }

    *host = result;
    if (host->port == 0) { close(sock); return -1; }

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr   = host->addr;
    dst.sin_port   = htons(host->port);
    for (int i = 0; i < PUNCH_PACKETS; i++) {
        send_punch(sock, &dst);
        if (i + 1 < PUNCH_PACKETS)
            sleep_ms((long)crypto_rand_range(PUNCH_GAP_MIN_MS, PUNCH_GAP_MAX_MS));
    }

    close(sock);
    return 0;
}

// ------------------------------------------------------------------ host

int nathole_host_init(struct NatHost *h, int shared_sock,
                      const char *med_ip, int med_port,
                      const struct SigKeys *keys, int ext_port) {
    memset(h, 0, sizeof(*h));
    h->sock = -1;
    if (ext_port <= 0 || ext_port > 65535 || !keys) return -1;

    if (nathole_fill_addr(&h->med, med_ip, med_port) != 0) {
        fprintf(stderr, "[x] Invalid mediator IP: %s\n", med_ip);
        return -1;
    }

    if (shared_sock >= 0) {
        h->sock = shared_sock;
        h->owns_sock = 0;
    } else {
        h->sock = nathole_make_udp(ext_port, 0);
        if (h->sock < 0) { perror("nathole: host socket"); return -1; }
        h->owns_sock = 1;
    }

    clear_host_punches(h->sock);
    sig_derive_outer(keys->km, h->k_out);
    sig_derive_inner(keys->kh, h->k_in);
    sig_derive_host_id(keys->kh, h->host_id);
    h->ext_port = (uint16_t)ext_port;
    h->next_hb_ms = 0;
    nathole_host_tick(h);
    return 0;
}

void nathole_host_close(struct NatHost *h) {
    clear_host_punches(h->sock);
    if (h->owns_sock && h->sock >= 0) close(h->sock);
    h->sock = -1;
    h->owns_sock = 0;
}

int nathole_host_fd(const struct NatHost *h) { return h->sock; }

void nathole_host_tick(struct NatHost *h) {
    long now_ms = monotonic_ms();

    for (int i = 0; i < HOST_PUNCH_SLOTS; i++) {
        struct HostPunchJob *j = &g_host_punches[i];
        if (j->remaining <= 0 || j->sock != h->sock) continue;
        if (now_ms >= j->next_ms) {
            send_punch(h->sock, &j->dst);
            j->remaining--;
            j->next_ms = now_ms +
                (long)crypto_rand_range(HOST_PUNCH_GAP_MIN_MS, HOST_PUNCH_GAP_MAX_MS);
        }
    }

    if (h->next_hb_ms != 0 && now_ms < h->next_hb_ms) return;

    struct SigMsg reg;
    memset(&reg, 0, sizeof(reg));
    reg.type = MSG_HOST_REGISTER;
    memcpy(reg.host_id, h->host_id, SIG_HOSTID_LEN);
    reg.peer_port = htons(h->ext_port);
    send_sig(h->sock, h->k_out, &reg, &h->med);

    h->next_hb_ms = now_ms +
        (long)crypto_rand_range(NATHOLE_HEARTBEAT_MIN_MS, NATHOLE_HEARTBEAT_MAX_MS);
    if (h->next_hb_ms == 0) h->next_hb_ms = 1;
}

int nathole_host_parse_packet(struct NatHost *h,
                              const struct sockaddr_in *from,
                              const void *buf, size_t len,
                              struct NatPeer *peer) {
    if (!h || !from || !buf || !peer) return -1;
    if (!nathole_same_addr(from, &h->med)) return -1;

    struct SigMsg m;
    if (sig_open(h->k_out, buf, len, &m) != 0) return -1;
    if (m.type != MSG_PEER_INFO) return -1;
    if (memcmp(m.host_id, h->host_id, SIG_HOSTID_LEN) != 0) return -1;

    uint8_t role = 0, cn[8], data[NATHOLE_PAYLOAD_LEN + 1];
    size_t  dl = 0;
    if (sig_inner_open(h->k_in, m.blob, m.blob_len, &role, cn,
                       data, &dl, NATHOLE_PAYLOAD_LEN) != 0) {
        return -1;                       // wrong Kh: not an invited client
    }
    if (role != SIG_ROLE_REQUEST) return -1;

    uint64_t id;
    memcpy(&id, cn, sizeof(id));
    if (sig_replay_seen(&h->replay, id, (uint32_t)time(NULL))) return -1;

    peer_fill(peer, m.peer_ip, m.peer_port, data, dl);
    memcpy(peer->cnonce, cn, 8);
    return peer->port ? 0 : -1;
}

int nathole_host_reply(struct NatHost *h, const struct NatPeer *peer,
                       const void *payload, size_t payload_len) {
    struct SigMsg r;
    memset(&r, 0, sizeof(r));
    r.type = MSG_HOST_REPLY;
    memcpy(r.host_id, h->host_id, SIG_HOSTID_LEN);
    r.peer_ip   = peer->addr;
    r.peer_port = htons(peer->port);
    size_t bl = sig_inner_seal(h->k_in, SIG_ROLE_REPLY, peer->cnonce,
                               payload, payload_len, r.blob, sizeof(r.blob));
    if (bl == 0) return -1;
    r.blob_len = (uint8_t)bl;
    send_sig(h->sock, h->k_out, &r, &h->med);
    return 0;
}

int nathole_host_punch(struct NatHost *h, const struct NatPeer *peer) {
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr   = peer->addr;
    dst.sin_port   = htons(peer->port);

    send_punch(h->sock, &dst);
    schedule_host_punch(h->sock, &dst);
    return 0;
}
