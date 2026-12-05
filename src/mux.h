#ifndef MUX_H
#define MUX_H

#include "protocols/amneziawg/awg_params.h"
#include <netinet/in.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>

#define MUX_MAX_PEERS 248

struct MuxPeer {
    int                active;
    int                local_sock;
    uint16_t           local_port;
    struct sockaddr_in wan_addr;
    int                has_rx;
};

struct HostMux {
    int                ext_sock;
    struct sockaddr_in awg_local_addr;
    struct AwgParams   params;
    struct MuxPeer     peers[MUX_MAX_PEERS];
    uint8_t            rx_buf[65536];
};

int  mux_init(struct HostMux *m, int ext_port, int awg_local_port,
              const struct AwgParams *params);
void mux_close(struct HostMux *m);
int  mux_ext_fd(const struct HostMux *m);

int  mux_peer_open(struct HostMux *m, int slot,
                   const struct sockaddr_in *wan_addr, uint16_t *out_local_port);
void mux_peer_close(struct HostMux *m, int slot);

void mux_forward_to_awg(struct HostMux *m, const struct sockaddr_in *from,
                        const uint8_t *buf, size_t len);
void mux_forward_to_wan(struct HostMux *m, int slot);

int  mux_fill_pollfds(const struct HostMux *m, struct pollfd *pfds,
                      int *slot_map, int max_pfds);

#endif
