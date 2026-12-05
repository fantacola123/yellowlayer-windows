#include "bundle.h"
#include "crypto.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BUNDLE_MAGIC 0xA6u

int bundle_valid_pubkey(const char *s) {
    if (!s || strlen(s) != 44) return 0;
    uint8_t raw[32];
    size_t n = 0;
    return crypto_b64_decode(s, raw, sizeof(raw), &n) == 0 && n == 32;
}

int bundle_valid_assigned_ip(const char *s) {
    if (!s || strlen(s) >= 32) return 0;
    const char *slash = strchr(s, '/');
    if (!slash || slash == s || (size_t)(slash - s) >= INET_ADDRSTRLEN) return 0;

    char ip[INET_ADDRSTRLEN];
    memcpy(ip, s, (size_t)(slash - s));
    ip[slash - s] = '\0';

    struct in_addr a;
    if (inet_pton(AF_INET, ip, &a) != 1) return 0;
    if (slash[1] < '0' || slash[1] > '9') return 0;

    char *end = NULL;
    long m = strtol(slash + 1, &end, 10);
    return *end == '\0' && m >= 1 && m <= 32;
}

void bundle_strip_mask(char *dst, const char *src, size_t len) {
    snprintf(dst, len, "%s", src);
    char *slash = strchr(dst, '/');
    if (slash) *slash = '\0';
}

int bundle_encode(const char *med_ip, int med_port, const char *pubkey,
                  const struct SigKeys *keys, const struct AwgParams *params,
                  char *out_b64, size_t out_len) {
    if (!med_ip || !pubkey || !keys || !params || !out_b64) return -1;
    if (med_port <= 0 || med_port > 65535) return -1;

    uint8_t buf[256];
    size_t o = 0;
    size_t ip_len   = strlen(med_ip);

    if (ip_len < 1 || ip_len > 63) return -1;
    if (strlen(pubkey) != 44) return -1;

    buf[o++] = BUNDLE_MAGIC;
    buf[o++] = (uint8_t)ip_len;
    memcpy(buf + o, med_ip, ip_len);
    o += ip_len;

    uint16_t port_n = htons((uint16_t)med_port);
    memcpy(buf + o, &port_n, 2);
    o += 2;

    memcpy(buf + o, pubkey, 44);
    o += 44;

    memcpy(buf + o, keys->km, SIG_KEY_LEN);
    o += SIG_KEY_LEN;
    memcpy(buf + o, keys->kh, SIG_KEY_LEN);
    o += SIG_KEY_LEN;

    struct AwgParams p = *params;
    awg_params_swap(&p);
    memcpy(buf + o, &p, sizeof(p));
    o += sizeof(p);

    size_t n = crypto_b64_encode(buf, o, out_b64, out_len);
    return n > 0 ? 0 : -1;
}

int bundle_decode(const char *b64, char *med_ip, size_t med_ip_len,
                  int *med_port, char *pubkey, struct SigKeys *keys,
                  struct AwgParams *params) {
    if (!b64 || !med_ip || !med_port || !pubkey || !keys || !params) return -1;

    uint8_t buf[256];
    size_t blen = 0;
    if (crypto_b64_decode(b64, buf, sizeof(buf), &blen) != 0) return -1;

    size_t i = 0;
    if (blen < 1 || buf[i] != BUNDLE_MAGIC) return -1;
    i++;

    if (i >= blen) return -1;
    size_t ip_len = buf[i++];
    if (ip_len < 1 || ip_len > 63 || i + ip_len > blen) return -1;
    if (med_ip_len < ip_len + 1) return -1;
    memcpy(med_ip, buf + i, ip_len);
    med_ip[ip_len] = '\0';
    i += ip_len;

    if (i + 2 > blen) return -1;
    uint16_t port_n;
    memcpy(&port_n, buf + i, 2);
    i += 2;
    *med_port = ntohs(port_n);

    if (i + 44 > blen) return -1;
    memcpy(pubkey, buf + i, 44);
    pubkey[44] = '\0';
    i += 44;

    if (i + 2 * SIG_KEY_LEN > blen) return -1;
    memcpy(keys->km, buf + i, SIG_KEY_LEN);
    i += SIG_KEY_LEN;
    memcpy(keys->kh, buf + i, SIG_KEY_LEN);
    i += SIG_KEY_LEN;

    if (i + sizeof(*params) != blen) return -1;
    memcpy(params, buf + i, sizeof(*params));
    awg_params_swap(params);
    return 0;
}

void bundle_print(const char *b64) {
    printf("\n============================================================\n");
    printf(" CONNECTION STRING  (share out-of-band with the client)\n");
    printf("------------------------------------------------------------\n");
    printf(" %s\n", b64);
    printf("============================================================\n");
    printf(" Client: yl client <CONNECTION_STRING>\n");
    printf(" OR configure the config \n");
}
