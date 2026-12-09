#include "protocols/amneziawg/awg_params.h"
#include "crypto.h"
#include "platform/network.h"

_Static_assert(sizeof(struct AwgParams) == 36, "AwgParams must be 36 bytes");

static uint32_t read_le32(const uint8_t *b) {
    return (uint32_t)b[0] |
           ((uint32_t)b[1] << 8) |
           ((uint32_t)b[2] << 16) |
           ((uint32_t)b[3] << 24);
}

void awg_params_generate(struct AwgParams *p) {
    p->jc   = 3 + (int32_t)(crypto_rand_u32() % 6U);
    p->jmin = 40 + (int32_t)(crypto_rand_u32() % 30U);
    p->jmax = 70 + (int32_t)(crypto_rand_u32() % 800U);

    do {
        p->s1 = 15 + (int32_t)(crypto_rand_u32() % 100U);
        p->s2 = 15 + (int32_t)(crypto_rand_u32() % 100U);
    } while (p->s1 + 56 == p->s2);

    do {
        p->h1 = 1000000000U + (crypto_rand_u32() % 1000000000U);
        p->h2 = 1000000000U + (crypto_rand_u32() % 1000000000U);
        p->h3 = 1000000000U + (crypto_rand_u32() % 1000000000U);
        p->h4 = 1000000000U + (crypto_rand_u32() % 1000000000U);
    } while (p->h1 == p->h2 || p->h1 == p->h3 || p->h1 == p->h4 ||
             p->h2 == p->h3 || p->h2 == p->h4 || p->h3 == p->h4);
}

void awg_params_swap(struct AwgParams *p) {
    p->jc   = (int32_t)htonl((uint32_t)p->jc);
    p->jmin = (int32_t)htonl((uint32_t)p->jmin);
    p->jmax = (int32_t)htonl((uint32_t)p->jmax);
    p->s1   = (int32_t)htonl((uint32_t)p->s1);
    p->s2   = (int32_t)htonl((uint32_t)p->s2);
    p->h1   = htonl(p->h1);
    p->h2   = htonl(p->h2);
    p->h3   = htonl(p->h3);
    p->h4   = htonl(p->h4);
}

void awg_params_write(FILE *f, const struct AwgParams *p) {
    fprintf(f,
            "Jc = %d\nJmin = %d\nJmax = %d\nS1 = %d\nS2 = %d\n"
            "H1 = %u\nH2 = %u\nH3 = %u\nH4 = %u\n",
            p->jc, p->jmin, p->jmax, p->s1, p->s2,
            p->h1, p->h2, p->h3, p->h4);
}

int awg_packet_is_init(const uint8_t *buf, size_t len, const struct AwgParams *p) {
    if (!buf || !p || p->s1 < 0) return 0;
    size_t s1 = (size_t)p->s1;
    if (len != s1 + 148U) return 0;
    return read_le32(buf + s1) == p->h1;
}

int awg_packet_is_valid(const uint8_t *buf, size_t len, const struct AwgParams *p) {
    if (!buf || !p || p->s1 < 0 || p->s2 < 0) return 0;
    if (awg_packet_is_init(buf, len, p)) return 1;

    size_t s2 = (size_t)p->s2;
    if (len == s2 + 92U && read_le32(buf + s2) == p->h2) return 1;
    if (len == 64U && read_le32(buf) == p->h3) return 1;
    if (len >= 32U && read_le32(buf) == p->h4) return 1;
    return 0;
}
