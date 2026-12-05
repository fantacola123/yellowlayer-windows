#define _POSIX_C_SOURCE 200809L

#include "client.h"
#include "bundle.h"
#include "common.h"
#include "control.h"
#include "crypto.h"
#include "nathole/nathole.h"
#include "platform/os.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

struct ClientSession {
    char             cli_priv[KEY_LEN];
    char             srv_pub[KEY_LEN];
    char             assigned_ip[32];
    char             host_ip[INET_ADDRSTRLEN];
    uint16_t         host_port;
    struct AwgParams params;
};

static int client_negotiate(const char *b64, struct ClientSession *s) {
    char med_ip[64];
    int  med_port = 0;
    struct SigKeys keys;

    if (bundle_decode(b64, med_ip, sizeof(med_ip), &med_port,
                      s->srv_pub, &keys, &s->params) != 0 ||
        !bundle_valid_pubkey(s->srv_pub) || med_port <= 0 || med_port > 65535) {
        fprintf(stderr, "[!] Invalid connection string.\n");
        return -1;
    }
    printf("[*] Mediator %s:%d\n", med_ip, med_port);

    char cli_pub[KEY_LEN];
    if (crypto_generate_keypair(s->cli_priv, cli_pub) != 0) return -1;

    struct NatPeer host;
    if (nathole_client_punch(med_ip, med_port, &keys, PORT,
                             cli_pub, strlen(cli_pub), &host) != 0)
        return -1;

    if (!bundle_valid_assigned_ip((const char *)host.payload)) {
        fprintf(stderr, "[!] Host sent an invalid tunnel address.\n");
        return -1;
    }

    snprintf(s->assigned_ip, sizeof(s->assigned_ip), "%s", (const char *)host.payload);
    snprintf(s->host_ip, sizeof(s->host_ip), "%s", host.ip);
    s->host_port = host.port;
    return 0;
}

int client_connect_bundle(const char *b64) {
    struct ClientSession s;
    if (client_negotiate(b64, &s) != 0) return -1;

    char endpoint[64];
    snprintf(endpoint, sizeof(endpoint), "%s:%u", s.host_ip, s.host_port);
    printf("[+] Host WAN: %s | Tunnel IP: %s\n", endpoint, s.assigned_ip);

    if (config_generate_client(CLIENT_CONF, s.cli_priv, PORT, s.srv_pub,
                               s.assigned_ip, endpoint, &s.params) != 0)
        return -1;

    os_tunnel_down(CLIENT_CONF);
    if (os_tunnel_up(CLIENT_CONF) != 0) {
        fprintf(stderr, "[!] Config saved to %s, but tunnel up failed.\n", CLIENT_CONF);
        return -1;
    }
    return 0;
}

int client_prepare_android(const char *b64, struct AndroidTunnelConfig *out_cfg) {
    struct ClientSession s;
    if (client_negotiate(b64, &s) != 0) return -1;

    return config_build_android_uapi(s.cli_priv, PORT, s.srv_pub,
                                     s.assigned_ip, s.host_ip, s.host_port,
                                     &s.params, out_cfg);
}

void client_idle_loop(volatile sig_atomic_t *running) {
    while (*running) {
        long ms = (long)crypto_rand_range(3000, 8000);
        struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L };
        nanosleep(&ts, NULL);
        if (!*running) break;
        control_send_keepalive("10.8.0.1", CONTROL_PORT);
    }
}
