#include "mediator.h"
#include "nathole/nathole.h"
#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define HOST_TIMEOUT_SEC    30
#define PENDING_TIMEOUT_SEC 20
#define MAX_MED_HOSTS       16
#define MAX_PENDING         8

struct MedHost {
    int                active;
    struct sockaddr_in addr;
    uint16_t           wg_port;
    uint8_t            id[SIG_HOSTID_LEN];
    time_t             seen;
    struct sockaddr_in pending[MAX_PENDING];
    time_t             pending_t[MAX_PENDING];
    int                rr;
};

static int find_by_id(struct MedHost *h, const uint8_t *id) {
    for (int i = 0; i < MAX_MED_HOSTS; i++)
        if (h[i].active && memcmp(h[i].id, id, SIG_HOSTID_LEN) == 0) return i;
    return -1;
}

static int find_by_addr(struct MedHost *h, const struct sockaddr_in *a) {
    for (int i = 0; i < MAX_MED_HOSTS; i++)
        if (h[i].active && nathole_same_addr(&h[i].addr, a)) return i;
    return -1;
}

static int free_slot(struct MedHost *h, time_t now) {
    for (int i = 0; i < MAX_MED_HOSTS; i++)
        if (!h[i].active) return i;
    for (int i = 0; i < MAX_MED_HOSTS; i++)
        if (now - h[i].seen > HOST_TIMEOUT_SEC) return i;
    return -1;
}

static void pending_expire(struct MedHost *h, time_t now) {
    for (int i = 0; i < MAX_PENDING; i++)
        if (h->pending[i].sin_port && now - h->pending_t[i] > PENDING_TIMEOUT_SEC)
            memset(&h->pending[i], 0, sizeof(h->pending[i]));
}

static void pending_add(struct MedHost *h, const struct sockaddr_in *a, time_t now) {
    pending_expire(h, now);

    for (int i = 0; i < MAX_PENDING; i++)
        if (h->pending[i].sin_port && nathole_same_addr(&h->pending[i], a)) {
            h->pending_t[i] = now;
            return;
        }
    for (int i = 0; i < MAX_PENDING; i++)
        if (!h->pending[i].sin_port) {
            h->pending[i]   = *a;
            h->pending_t[i] = now;
            return;
        }
    int i = h->rr++ % MAX_PENDING;
    h->pending[i]   = *a;
    h->pending_t[i] = now;
}

static int pending_take(struct MedHost *h, const struct sockaddr_in *a, time_t now) {
    pending_expire(h, now);
    for (int i = 0; i < MAX_PENDING; i++)
        if (h->pending[i].sin_port && nathole_same_addr(&h->pending[i], a)) {
            memset(&h->pending[i], 0, sizeof(h->pending[i]));
            return 1;
        }
    return 0;
}

static void med_send(int sock, const uint8_t k_out[SIG_KEY_LEN], const struct SigMsg *m,
                     const struct sockaddr_in *to) {
    uint8_t wire[SIG_MAX_WIRE];
    size_t n = sig_seal(k_out, m, wire, sizeof(wire));
    if (n) sendto(sock, wire, n, 0, (const struct sockaddr *)to, sizeof(*to));
}

void mediator_run(int port) {
    uint8_t km[SIG_KEY_LEN], k_out[SIG_KEY_LEN];
    int is_default = 0;
    if (sig_load_mediator_key(km, &is_default) != 0) {
        fprintf(stderr, "[!] %s must be exactly 64 hex characters.\n", SIG_ENV_KEY);
        return;
    }
    sig_derive_outer(km, k_out);
    if (is_default)
        fprintf(stderr, "[!] Using the built-in mediator key (it is public) "
                        "set %s to a private 64 hex key on the mediator and on every host \n",
                SIG_ENV_KEY);

    int sock = nathole_make_udp(port, 0);
    if (sock < 0) { perror("Mediator bind failed"); return; }
    printf("[*] Encrypted mediator listening on UDP %d (capacity %d hosts)\n",
           MEDIATOR_PORT, MAX_MED_HOSTS);

    struct MedHost hosts[MAX_MED_HOSTS];
    memset(hosts, 0, sizeof(hosts));
    static struct SigReplay replay;

    while (1) {
        struct sockaddr_in from;
        socklen_t from_len = sizeof(from);
        uint8_t rx_buf[SIG_RX_BUF];

        ssize_t n = recvfrom(sock, rx_buf, sizeof(rx_buf), 0,
                             (struct sockaddr *)&from, &from_len);
        if (n < 0) {
            if (errno == EINTR) break;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                usleep(1000);
                continue;
            }
            perror("recvfrom");
            continue;
        }

        struct SigMsg m;
        if (sig_open(k_out, rx_buf, (size_t)n, &m) != 0) continue;

        time_t now = time(NULL);
        uint64_t nid;
        memcpy(&nid, m.nonce, sizeof(nid));
        if (sig_replay_seen(&replay, nid, (uint32_t)now)) continue;

        char from_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &from.sin_addr, from_ip, sizeof(from_ip));
        uint16_t from_port = ntohs(from.sin_port);

        if (m.type == MSG_HOST_REGISTER) {
            int is_new = 0;
            int slot = find_by_id(hosts, m.host_id);

            if (slot >= 0 && !nathole_same_addr(&hosts[slot].addr, &from)) {
                char old_ip[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &hosts[slot].addr.sin_addr, old_ip, sizeof(old_ip));
                printf("[*] Host re-registered: %s:%u -> %s:%u, replacing old entry\n",
                       old_ip, ntohs(hosts[slot].addr.sin_port), from_ip, from_port);
                memset(&hosts[slot], 0, sizeof(hosts[slot]));
                is_new = 1;
            }
            if (slot < 0) {
                slot = free_slot(hosts, now);
                if (slot < 0) { printf("[!] Host table full\n"); continue; }
                memset(&hosts[slot], 0, sizeof(hosts[slot]));
                is_new = 1;
            }

            int other = find_by_addr(hosts, &from);
            if (other >= 0 && other != slot)
                memset(&hosts[other], 0, sizeof(hosts[other]));

            hosts[slot].active  = 1;
            hosts[slot].addr    = from;
            hosts[slot].wg_port = from.sin_port;
            hosts[slot].seen    = now;
            memcpy(hosts[slot].id, m.host_id, SIG_HOSTID_LEN);

            if (is_new)
                printf("[+] Host up: %s:%u\n", from_ip, from_port);

        } else if (m.type == MSG_CLIENT_REGISTER) {
            int slot = find_by_id(hosts, m.host_id);
            if (slot >= 0 && now - hosts[slot].seen > HOST_TIMEOUT_SEC) {
                hosts[slot].active = 0;
                slot = -1;
            }
            if (slot < 0) {
                printf("[!] No host for this id, rejected (%s:%u)\n", from_ip, from_port);
                continue;
            }
            pending_add(&hosts[slot], &from, now);

            struct SigMsg out = m;
            out.type      = MSG_PEER_INFO;
            out.peer_ip   = from.sin_addr;
            out.peer_port = from.sin_port;
            med_send(sock, k_out, &out, &hosts[slot].addr);
            printf("[+] Client routed to host from %s:%u\n", from_ip, from_port);

        } else if (m.type == MSG_HOST_REPLY) {
            int slot = find_by_addr(hosts, &from);
            if (slot < 0) continue;

            struct sockaddr_in cli;
            memset(&cli, 0, sizeof(cli));
            cli.sin_family = AF_INET;
            cli.sin_addr   = m.peer_ip;
            cli.sin_port   = m.peer_port;
            if (!pending_take(&hosts[slot], &cli, now)) continue;

            struct SigMsg out = m;
            out.type      = MSG_CLIENT_INFO;
            out.peer_ip   = hosts[slot].addr.sin_addr;
            out.peer_port = hosts[slot].wg_port;
            med_send(sock, k_out, &out, &cli);
            hosts[slot].seen = now;
            printf("[+] Host reply routed to client\n");
        }
    }
    close(sock);
}

