#ifndef CLIENT_H
#define CLIENT_H

#include "config.h"

#include <signal.h>

int client_connect_bundle(const char *b64);
void client_idle_loop(volatile sig_atomic_t *running);
int client_prepare_android(const char *b64, struct AndroidTunnelConfig *out_cfg);

#endif
