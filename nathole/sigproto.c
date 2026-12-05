#define _POSIX_C_SOURCE 200809L

#include "nathole/sigproto.h"
#include "aead.h"
#include "crypto.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const char DEFAULT_MEDIATOR_KEY_HEX[] =
    "53f6e53d386b3b84228fa847210b17856ebbde3f631ed57339c2c87d33afb059";

static void derive(const uint8_t key[SIG_KEY_LEN], const char *label, uint8_t out[32]) {
    hmac_sha256(key, SIG_KEY_LEN, (const uint8_t *)label, strlen(label), out);
}

void sig_derive_outer(const uint8_t km[SIG_KEY_LEN], uint8_t out[SIG_KEY_LEN]) {
    derive(km, "yl-outer-v1", out);
}

void sig_derive_inner(const uint8_t kh[SIG_KEY_LEN], uint8_t out[SIG_KEY_LEN]) {
    derive(kh, "yl-inner-v1", out);
}

void sig_derive_host_id(const uint8_t kh[SIG_KEY_LEN], uint8_t out[SIG_HOSTID_LEN]) {
    uint8_t t[32];
    derive(kh, "yl-hostid-v1", t);
    memcpy(out, t, SIG_HOSTID_LEN);
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int sig_parse_hex32(const char *hex, uint8_t out[SIG_KEY_LEN]) {
    if (!hex || strlen(hex) != 2 * SIG_KEY_LEN) return -1;
    for (int i = 0; i < SIG_KEY_LEN; i++) {
        int a = hex_val(hex[2 * i]), b = hex_val(hex[2 * i + 1]);
        if (a < 0 || b < 0) return -1;
        out[i] = (uint8_t)((a << 4) | b);
    }
    return 0;
}

int sig_load_mediator_key(uint8_t km[SIG_KEY_LEN], int *is_default) {
    const char *env = getenv(SIG_ENV_KEY);
    if (env && env[0]) {
        if (is_default) *is_default = 0;
        return sig_parse_hex32(env, km);
    }
    if (is_default) *is_default = 1;
    return sig_parse_hex32(DEFAULT_MEDIATOR_KEY_HEX, km);
}

static void put_be64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - 8 * i));
}

static uint64_t get_be64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

static int ts_fresh(uint64_t ts) {
    long long now = (long long)time(NULL);
    long long d = now - (long long)ts;
    return d >= -SIG_TS_SKEW && d <= SIG_TS_SKEW;
}

size_t sig_seal(const uint8_t k_out[SIG_KEY_LEN], const struct SigMsg *m,
                uint8_t *out, size_t out_cap) {
    if (m->blob_len > SIG_BLOB_MAX) return 0;

    uint8_t pt[SIG_HDR_LEN + SIG_BLOB_MAX + SIG_PAD_MAX];
    size_t o = 0;
    put_be64(pt, (uint64_t)time(NULL));
    o += 8;
    pt[o++] = m->type;
    memcpy(pt + o, m->host_id, SIG_HOSTID_LEN);       o += SIG_HOSTID_LEN;
    memcpy(pt + o, &m->peer_ip, 4);                   o += 4;
    memcpy(pt + o, &m->peer_port, 2);                 o += 2;
    pt[o++] = m->blob_len;
    if (m->blob_len) memcpy(pt + o, m->blob, m->blob_len);
    o += m->blob_len;

    size_t pad = crypto_rand_range(0, SIG_PAD_MAX);
    memset(pt + o, 0, pad);
    o += pad;

    size_t wire = 12 + o + AEAD_TAG_LEN;
    if (wire > out_cap) return 0;

    if (crypto_random_bytes(out, 12) != 0) return 0;
    aead_seal(k_out, out, pt, o, out + 12);
    return wire;
}

int sig_open(const uint8_t k_out[SIG_KEY_LEN], const uint8_t *in, size_t len,
             struct SigMsg *m) {
    if (len < 12 + SIG_HDR_LEN + AEAD_TAG_LEN || len > SIG_MAX_WIRE) return -1;

    uint8_t pt[SIG_MAX_WIRE];
    size_t pt_len = len - 12 - AEAD_TAG_LEN;
    if (aead_open(k_out, in, in + 12, len - 12, pt) != 0) return -1;

    if (!ts_fresh(get_be64(pt))) return -1;

    memset(m, 0, sizeof(*m));
    size_t o = 8;
    m->type = pt[o++];
    memcpy(m->host_id, pt + o, SIG_HOSTID_LEN);       o += SIG_HOSTID_LEN;
    memcpy(&m->peer_ip, pt + o, 4);                   o += 4;
    memcpy(&m->peer_port, pt + o, 2);                 o += 2;
    m->blob_len = pt[o++];
    if (m->blob_len > SIG_BLOB_MAX || o + m->blob_len > pt_len) return -1;
    memcpy(m->blob, pt + o, m->blob_len);
    memcpy(m->nonce, in, 12);
    return 0;
}

#define INNER_HDR 17

size_t sig_inner_seal(const uint8_t k_in[SIG_KEY_LEN], uint8_t role,
                      const uint8_t cnonce[8], const void *data, size_t data_len,
                      uint8_t *out, size_t out_cap) {
    size_t total = 12 + INNER_HDR + data_len + AEAD_TAG_LEN;
    if (total > out_cap || total > SIG_BLOB_MAX) return 0;

    uint8_t pt[INNER_HDR + SIG_BLOB_MAX];
    put_be64(pt, (uint64_t)time(NULL));
    pt[8] = role;
    memcpy(pt + 9, cnonce, 8);
    if (data_len) memcpy(pt + INNER_HDR, data, data_len);

    if (crypto_random_bytes(out, 12) != 0) return 0;
    aead_seal(k_in, out, pt, INNER_HDR + data_len, out + 12);
    return total;
}

int sig_inner_open(const uint8_t k_in[SIG_KEY_LEN], const uint8_t *blob,
                   size_t blob_len, uint8_t *role, uint8_t cnonce[8],
                   uint8_t *data, size_t *data_len, size_t data_cap) {
    if (blob_len < 12 + INNER_HDR + AEAD_TAG_LEN || blob_len > SIG_BLOB_MAX) return -1;

    uint8_t pt[INNER_HDR + SIG_BLOB_MAX];
    size_t pt_len = blob_len - 12 - AEAD_TAG_LEN;
    if (aead_open(k_in, blob, blob + 12, blob_len - 12, pt) != 0) return -1;
    if (!ts_fresh(get_be64(pt))) return -1;

    size_t dl = pt_len - INNER_HDR;
    if (dl > data_cap) return -1;
    *role = pt[8];
    memcpy(cnonce, pt + 9, 8);
    if (dl) memcpy(data, pt + INNER_HDR, dl);
    *data_len = dl;
    return 0;
}

int sig_replay_seen(struct SigReplay *c, uint64_t id, uint32_t now) {
    for (int i = 0; i < SIG_REPLAY_CAP; i++) {
        if (c->ts[i] != 0 && c->id[i] == id &&
            (int32_t)(now - c->ts[i]) <= 2 * SIG_TS_SKEW + 5)
            return 1;
    }
    c->id[c->pos] = id;
    c->ts[c->pos] = now ? now : 1;
    c->pos = (c->pos + 1) % SIG_REPLAY_CAP;
    return 0;
}

size_t sig_make_punch(uint8_t *out, size_t out_cap) {
    size_t len = crypto_rand_range(32, 96);
    if (len > out_cap) len = out_cap;
    if (crypto_random_bytes(out, len) != 0) return 0;
    return len;
}
