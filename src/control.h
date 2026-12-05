#ifndef CONTROL_H
#define CONTROL_H

#include <stdint.h>

#define MSG_DISCONNECT 4
#define MSG_KEEPALIVE  0x20

int  control_create_socket(int control_port);
void control_send_disconnect(const char *ip, int control_port);
void control_send_keepalive(const char *ip, int control_port);
int  control_recv_disconnect(int ctrl_sock, uint8_t *out_octet);

#endif
