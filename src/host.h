#ifndef HOST_H
#define HOST_H

#include <signal.h>
#include <stddef.h>

int host_run(const char *med_ip, int med_port,
             char *out_b64, size_t b64_len, volatile sig_atomic_t *running);

#endif
