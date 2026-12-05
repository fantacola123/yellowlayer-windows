#ifndef CONFIG_H
#define CONFIG_H

#include "protocols/amneziawg/awg_params.h"
#include <stdint.h>

struct AndroidTunnelConfig {
    char assigned_ip[32];
    char uapi_config[1024];
};

int config_rand_keepalive(int lo, int hi);

int config_generate_host(const char *conf_path, const char *srv_priv,
                         int listen_port, int control_port,
                         const char *cli_pub, const char *cli_ip,
                         const struct AwgParams *params, const char *cli_endpoint);

int config_generate_client(const char *conf_path, const char *cli_priv,
                           int listen_port, const char *srv_pub,
                           const char *assigned_ip, const char *srv_endpoint,
                           const struct AwgParams *params);

int config_build_android_uapi(const char *cli_priv, int listen_port,
                              const char *srv_pub, const char *assigned_ip,
                              const char *host_ip, uint16_t host_port,
                              const struct AwgParams *params,
                              struct AndroidTunnelConfig *out_cfg);

#endif
