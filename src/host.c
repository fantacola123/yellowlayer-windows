#define _POSIX_C_SOURCE 200809L

#include "host.h"
#include "protocols/amneziawg/awg_params.h"
#include "bundle.h"
#include "config.h"
#include "control.h"
#include "common.h"
#include "crypto.h"
#include "mux.h"
#include "nathole/nathole.h"
#include "platform/os.h"
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define PEER_INIT_TIMEOUT_SEC 90
#define PEER_IDLE_TIMEOUT_SEC 300

_Static_assert(MAX_PEERS == MUX_MAX_PEERS, "MAX_PEERS must match MUX_MAX_PEERS");

struct HostPeer {
    int     active;
    char    pubkey[KEY_LEN];
    uint8_t ip_last_octet;
    time_t  added_at;
};

static int alloc_peer_slot(const struct HostPeer *peers) {
    int start = (int)(crypto_rand_u32() % MAX_PEERS);
    for (int i = 0; i < MAX_PEERS; i++) {
        int idx = (start + i) % MAX_PEERS;
        if (!peers[idx].active) return idx;
    }
    return -1;
}

static void remove_peer_slot(struct HostPeer *peers, struct HostMux *mux, int slot) {
    os_peer_remove(HOST_IF, peers[slot].pubkey);
    mux_peer_close(mux, slot);
    peers[slot].active = 0;
}

static void cleanup_stale_peers(struct HostPeer *peers, struct HostMux *mux, time_t now) {
    struct OsHandshake hs[MAX_PEERS];
    int n_hs = os_get_handshakes(HOST_IF, hs, MAX_PEERS);

    for (int i = 0; i < MAX_PEERS; i++) {
        if (!peers[i].active) continue;

        time_t last_hs = 0;
        for (int j = 0; j < n_hs; j++) {
            if (strcmp(peers[i].pubkey, hs[j].pubkey) == 0) {
                last_hs = hs[j].ts;
                break;
            }
        }

        int expired = (last_hs == 0 && (now - peers[i].added_at) > PEER_INIT_TIMEOUT_SEC) ||
                      (last_hs > 0  && (now - last_hs) > PEER_IDLE_TIMEOUT_SEC);
        if (expired) {
            printf("[-] Peer timed out: 10.8.0.%u\n", peers[i].ip_last_octet);
            remove_peer_slot(peers, mux, i);
        }
    }
}

static void host_handle_request(struct NatHost *nh, struct HostMux *mux,
                                struct HostPeer *peers, const struct NatPeer *req) {
    const char *pubkey = (const char *)req->payload;
    if (req->payload_len != 44 || !bundle_valid_pubkey(pubkey)) {
        fprintf(stderr, "[!] Ignoring request with malformed pubkey.\n");
        return;
    }

    int slot = -1;
    for (int i = 0; i < MAX_PEERS; i++) {
        if (peers[i].active && strcmp(peers[i].pubkey, pubkey) == 0) {
            slot = i;
            break;
        }
    }
    if (slot < 0) slot = alloc_peer_slot(peers);
    if (slot < 0) {
        cleanup_stale_peers(peers, mux, time(NULL));
        slot = alloc_peer_slot(peers);
    }
    if (slot < 0) {
        fprintf(stderr, "[!] Peer table full, rejecting client.\n");
        return;
    }

    int was_active = peers[slot].active;
    struct sockaddr_in wan_addr;
    memset(&wan_addr, 0, sizeof(wan_addr));
    wan_addr.sin_family = AF_INET;
    wan_addr.sin_addr = req->addr;
    wan_addr.sin_port = htons(req->port);

    uint16_t local_port = 0;
    if (mux_peer_open(mux, slot, &wan_addr, &local_port) != 0) {
        fprintf(stderr, "[!] Failed to allocate local proxy socket.\n");
        return;
    }

    uint8_t octet = (uint8_t)(2 + slot);
    char local_endpoint[32], allowed_ip[32], client_ip[32];
    snprintf(local_endpoint, sizeof(local_endpoint), "127.0.0.1:%u", local_port);
    snprintf(allowed_ip, sizeof(allowed_ip), "10.8.0.%u/32", octet);
    snprintf(client_ip, sizeof(client_ip), "10.8.0.%u/24", octet);

    if (os_peer_add(HOST_IF, pubkey, allowed_ip, local_endpoint) != 0) {
        fprintf(stderr, "[!] Failed to add peer %s\n", pubkey);
        if (!was_active) mux_peer_close(mux, slot);
        return;
    }

    peers[slot].active = 1;
    peers[slot].ip_last_octet = octet;
    peers[slot].added_at = time(NULL);
    snprintf(peers[slot].pubkey, KEY_LEN, "%s", pubkey);

    nathole_host_punch(nh, req);
    nathole_host_reply(nh, req, client_ip, strlen(client_ip) + 1);
    printf("[+] Peer connected: 10.8.0.%u (WAN %s:%u via local %s)\n",
           octet, req->ip, req->port, local_endpoint);
}

static void host_handle_ext_io(struct NatHost *nh, struct HostMux *mux,
                               struct HostPeer *peers) {
    int ext_fd = mux_ext_fd(mux);
    for (int batch = 0; batch < 64; batch++) {
        struct sockaddr_in from;
        socklen_t from_len = sizeof(from);
        ssize_t n = recvfrom(ext_fd, mux->rx_buf, sizeof(mux->rx_buf), 0,
                             (struct sockaddr *)&from, &from_len);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) continue;

        if (nathole_same_addr(&from, &nh->med)) {
            struct NatPeer req;
            if (nathole_host_parse_packet(nh, &from, mux->rx_buf, (size_t)n, &req) == 0)
                host_handle_request(nh, mux, peers, &req);
        } else {
            mux_forward_to_awg(mux, &from, mux->rx_buf, (size_t)n);
        }
    }
}

static void host_handle_ctrl_io(int ctrl_sock, struct HostMux *mux, struct HostPeer *peers) {
    for (int batch = 0; batch < 16; batch++) {
        uint8_t octet = 0;
        if (control_recv_disconnect(ctrl_sock, &octet) != 0) break;

        for (int i = 0; i < MAX_PEERS; i++) {
            if (peers[i].active && peers[i].ip_last_octet == octet) {
                remove_peer_slot(peers, mux, i);
                printf("[-] Peer disconnected: 10.8.0.%u\n", octet);
                break;
            }
        }
    }
}

static void host_notify_shutdown(const struct HostPeer *peers) {
    for (int i = 0; i < MAX_PEERS; i++) {
        if (peers[i].active) {
            char ip[32];
            snprintf(ip, sizeof(ip), "10.8.0.%u", peers[i].ip_last_octet);
            control_send_disconnect(ip, CONTROL_PORT);
        }
    }
}

int host_run(const char *med_ip, int med_port,
             char *out_b64, size_t b64_len, volatile sig_atomic_t *running) {
    char srv_priv[KEY_LEN], srv_pub[KEY_LEN];
    struct SigKeys keys;
    int km_default = 0;

    if (crypto_generate_keypair(srv_priv, srv_pub) != 0) return -1;

    if (sig_load_mediator_key(keys.km, &km_default) != 0) {
        fprintf(stderr, "[!] %s must be exactly 64 hex characters.\n", SIG_ENV_KEY);
        return -1;
    }
    if (crypto_random_bytes(keys.kh, sizeof(keys.kh)) != 0) return -1;
    if (km_default)
        fprintf(stderr, "[!] Using the built-in mediator key (it is public). "
                        "For a private mediator set %s (64 hex) here and on the mediator.\n",
                SIG_ENV_KEY);

    struct AwgParams srv_params;
    awg_params_generate(&srv_params);

    os_tunnel_down(HOST_CONF);

    int awg_local_port = os_find_free_udp_port(AWG_LOCAL_PORT, PORT, CONTROL_PORT);
    if (awg_local_port <= 0) {
        fprintf(stderr, "[!] Failed to find free local UDP port for AWG.\n");
        return -1;
    }

    if (config_generate_host(HOST_CONF, srv_priv, awg_local_port, CONTROL_PORT,
                             NULL, NULL, &srv_params, NULL) != 0) {
        return -1;
    }

    if (out_b64 && b64_len) {
        if (bundle_encode(med_ip, med_port, srv_pub, &keys, &srv_params,
                          out_b64, b64_len) != 0)
            return -1;
        bundle_print(out_b64);
    }

    struct HostMux *mux = calloc(1, sizeof(*mux));
    if (!mux) return -1;

    if (mux_init(mux, PORT, awg_local_port, &srv_params) != 0) {
        perror("mux: bind external port failed");
        free(mux);
        return -1;
    }

    if (os_tunnel_up(HOST_CONF) != 0) {
        fprintf(stderr, "[!] Failed to bring up host tunnel (%s).\n", HOST_CONF);
        mux_close(mux);
        free(mux);
        return -1;
    }

    struct NatHost nh;
    if (nathole_host_init(&nh, mux_ext_fd(mux), med_ip, med_port, &keys, PORT) != 0) {
        mux_close(mux);
        free(mux);
        os_tunnel_down(HOST_CONF);
        return -1;
    }

    int ctrl_sock = control_create_socket(CONTROL_PORT);

    struct HostPeer peers[MAX_PEERS];
    memset(peers, 0, sizeof(peers));

    printf("[*] Host PubKey: %s\n"
           "[*] Single external UDP port: %d -> AWG local port 127.0.0.1:%d (%s)\n"
           "[*] Mediator: %s:%d (signaling is encrypted; the join secret is inside the connection string)\n",
           srv_pub, PORT, awg_local_port, HOST_IF, med_ip, med_port);
    printf("[*] Ready for peers. Press Ctrl+C to stop.\n");

    time_t last_gc = time(NULL);

    while (*running) {
        time_t now = time(NULL);
        nathole_host_tick(&nh);
        if (now - last_gc >= 30) {
            cleanup_stale_peers(peers, mux, now);
            last_gc = now;
        }

        struct pollfd pfds[2 + MAX_PEERS];
        int slot_map[2 + MAX_PEERS];
        int base = 0;

        pfds[base].fd = mux_ext_fd(mux);
        pfds[base].events = POLLIN;
        pfds[base].revents = 0;
        slot_map[base] = -1;
        base++;

        int ctrl_idx = -1;
        if (ctrl_sock >= 0) {
            ctrl_idx = base;
            pfds[base].fd = ctrl_sock;
            pfds[base].events = POLLIN;
            pfds[base].revents = 0;
            slot_map[base] = -1;
            base++;
        }

        int peer_nfds = mux_fill_pollfds(mux, &pfds[base], &slot_map[base],
                                         (int)(sizeof(pfds) / sizeof(pfds[0])) - base);
        int nfds = base + peer_nfds;

        int r = poll(pfds, (nfds_t)nfds, 1000);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) continue;

        if (pfds[0].revents & (POLLIN | POLLERR))
            host_handle_ext_io(&nh, mux, peers);

        if (ctrl_idx >= 0 && (pfds[ctrl_idx].revents & (POLLIN | POLLERR)))
            host_handle_ctrl_io(ctrl_sock, mux, peers);

        for (int i = base; i < nfds; i++) {
            if (pfds[i].revents & (POLLIN | POLLERR))
                mux_forward_to_wan(mux, slot_map[i]);
        }
    }

    host_notify_shutdown(peers);
    if (ctrl_sock >= 0) close(ctrl_sock);
    nathole_host_close(&nh);
    mux_close(mux);
    free(mux);
    os_tunnel_down(HOST_CONF);
    return 0;
}
