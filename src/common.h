#ifndef COMMON_H
#define COMMON_H

#include "nathole/nathole.h"

#define PORT           35555
#define AWG_LOCAL_PORT (PORT + 1)
#define CONTROL_PORT   51822
#define MAX_PEERS      248

#define HOST_IF     "awg0-server"
#define HOST_CONF   "./awg0-server.conf"
#define CLIENT_CONF "./awg0.conf"

#endif
