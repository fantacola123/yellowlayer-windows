#ifndef NATHOLE_H
#define NATHOLE_H

// simple NAT hole punching via a mediator.

#include "nathole/sigproto.h"
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define DEFAULT_MEDIATOR_IP   "185.191.239.231" //public stun-server/mediator
#define MEDIATOR_PORT         8888

#define NATHOLE_HEARTBEAT_MIN_MS 7000
#define NATHOLE_HEARTBEAT_MAX_MS 14000

#define NATHOLE_PAYLOAD_LEN   64

enum MsgType {
    MSG_HOST_REGISTER   = 1,
    MSG_CLIENT_REGISTER = 2,
    MSG_PEER_INFO       = 3,
    MSG_HOST_REPLY      = 5,
    MSG_CLIENT_INFO     = 6,
};

struct NatPeer {
    struct in_addr addr;
    char           ip[INET_ADDRSTRLEN];
    uint16_t       port;
    size_t         payload_len;
    uint8_t        payload[NATHOLE_PAYLOAD_LEN + 1];
    uint8_t        cnonce[8];
};

struct NatHost {
    int                sock;
    int                owns_sock;
    struct sockaddr_in med;
    uint8_t            k_out[SIG_KEY_LEN];
    uint8_t            k_in[SIG_KEY_LEN];
    uint8_t            host_id[SIG_HOSTID_LEN];
    uint16_t           ext_port;
    long               next_hb_ms;
    struct SigReplay   replay;
};

int  nathole_fill_addr(struct sockaddr_in *a, const char *ip, int port);
int  nathole_same_addr(const struct sockaddr_in *a, const struct sockaddr_in *b);
int  nathole_set_nonblock(int fd);
int  nathole_make_udp(int port, int timeout_sec);

int  nathole_client_punch(const char *med_ip, int med_port,
                          const struct SigKeys *keys,
                          int local_port,
                          const void *payload, size_t payload_len,
                          struct NatPeer *host);

int  nathole_host_init(struct NatHost *h, int shared_sock,
                       const char *med_ip, int med_port,
                       const struct SigKeys *keys, int ext_port);
void nathole_host_close(struct NatHost *h);
int  nathole_host_fd(const struct NatHost *h);
void nathole_host_tick(struct NatHost *h);
int  nathole_host_parse_packet(struct NatHost *h,
                               const struct sockaddr_in *from,
                               const void *buf, size_t len,
                               struct NatPeer *peer);
int  nathole_host_reply(struct NatHost *h, const struct NatPeer *peer,
                        const void *payload, size_t payload_len);
int  nathole_host_punch(struct NatHost *h, const struct NatPeer *peer);

#endif
