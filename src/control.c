#include "control.h"
#include "crypto.h"
#include "nathole/nathole.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

int control_create_socket(int control_port) {
    int s = nathole_make_udp(control_port, 0);
    if (s < 0) {
        perror("control socket bind failed");
        return -1;
    }
    nathole_set_nonblock(s);
    return s;
}

void control_send_disconnect(const char *ip, int control_port) {
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) return;

    struct sockaddr_in addr;
    if (nathole_fill_addr(&addr, ip, control_port) != 0) {
        close(sock);
        return;
    }

    uint8_t msg = MSG_DISCONNECT;
    for (int i = 0; i < 3; i++)
        sendto(sock, &msg, sizeof(msg), 0, (struct sockaddr *)&addr, sizeof(addr));
    close(sock);
}

void control_send_keepalive(const char *ip, int control_port) {
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) return;

    struct sockaddr_in addr;
    if (nathole_fill_addr(&addr, ip, control_port) != 0) {
        close(sock);
        return;
    }

    uint8_t msg[64];
    size_t len = 1 + crypto_rand_range(0, 48);
    crypto_random_bytes(msg, len);
    msg[0] = MSG_KEEPALIVE;
    sendto(sock, msg, len, 0, (struct sockaddr *)&addr, sizeof(addr));
    close(sock);
}

int control_recv_disconnect(int ctrl_sock, uint8_t *out_octet) {

    for (int i = 0; i < 32; i++) {
        uint8_t msg = 0;
        struct sockaddr_in from;
        socklen_t from_len = sizeof(from);
        ssize_t n = recvfrom(ctrl_sock, &msg, sizeof(msg), 0,
                             (struct sockaddr *)&from, &from_len);
        if (n < 0) return -1;
        if (n != 1 || msg != MSG_DISCONNECT) continue;

        uint32_t ip = ntohl(from.sin_addr.s_addr);
        if ((ip & 0xFFFFFF00U) != 0x0A080000U) continue;

        *out_octet = (uint8_t)(ip & 0xFFU);
        return 0;
    }
    return -1;
}
