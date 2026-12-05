#ifndef OS_H
#define OS_H

#include <stddef.h>
#include <stdio.h>
#include <time.h>

struct OsHandshake {
    char   pubkey[48];
    time_t ts;
};

FILE *os_open_private(const char *path);
int   os_get_default_interface(char *iface, size_t max_len);
void  os_write_host_nat(FILE *f, const char *iface, int control_port);

int   os_run_awg_quick(const char *action, const char *target);
int   os_tunnel_up(const char *conf_path);
int   os_tunnel_down(const char *conf_path);

int   os_peer_add(const char *iface, const char *pubkey,
                  const char *allowed_ip, const char *endpoint);
int   os_peer_remove(const char *iface, const char *pubkey);
int   os_get_handshakes(const char *iface, struct OsHandshake *out, int max_out);
int   os_find_free_udp_port(int preferred_port, int avoid1, int avoid2);

#endif
