#ifndef SIGPROTO_H
#define SIGPROTO_H

#include "platform/network.h"
#include <stddef.h>
#include <stdint.h>

#define SIG_KEY_LEN     32
#define SIG_HOSTID_LEN  8
#define SIG_BLOB_MAX    160
#define SIG_PAD_MAX     96
#define SIG_HDR_LEN     24
#define SIG_MAX_WIRE    (12 + SIG_HDR_LEN + SIG_BLOB_MAX + SIG_PAD_MAX + 16)
#define SIG_RX_BUF      512
#define SIG_TS_SKEW     120
#define SIG_REPLAY_CAP  512

#define SIG_ROLE_REQUEST 1
#define SIG_ROLE_REPLY   2

#define SIG_ENV_KEY "YL_MEDIATOR_KEY"

struct SigKeys {
    uint8_t km[SIG_KEY_LEN];
    uint8_t kh[SIG_KEY_LEN];
};

struct SigMsg {
    uint8_t        type;
    uint8_t        host_id[SIG_HOSTID_LEN];
    struct in_addr peer_ip;
    uint16_t       peer_port;
    uint8_t        blob_len;
    uint8_t        blob[SIG_BLOB_MAX];
    uint8_t        nonce[12];
};

struct SigReplay {
    uint64_t id[SIG_REPLAY_CAP];
    uint32_t ts[SIG_REPLAY_CAP];
    uint32_t pos;
};

void sig_derive_outer(const uint8_t km[SIG_KEY_LEN], uint8_t out[SIG_KEY_LEN]);
void sig_derive_inner(const uint8_t kh[SIG_KEY_LEN], uint8_t out[SIG_KEY_LEN]);
void sig_derive_host_id(const uint8_t kh[SIG_KEY_LEN], uint8_t out[SIG_HOSTID_LEN]);

int  sig_load_mediator_key(uint8_t km[SIG_KEY_LEN], int *is_default);
int  sig_parse_hex32(const char *hex, uint8_t out[SIG_KEY_LEN]);

size_t sig_seal(const uint8_t k_out[SIG_KEY_LEN], const struct SigMsg *m,
                uint8_t *out, size_t out_cap);
int    sig_open(const uint8_t k_out[SIG_KEY_LEN], const uint8_t *in, size_t len,
                struct SigMsg *m);

size_t sig_inner_seal(const uint8_t k_in[SIG_KEY_LEN], uint8_t role,
                      const uint8_t cnonce[8], const void *data, size_t data_len,
                      uint8_t *out, size_t out_cap);
int    sig_inner_open(const uint8_t k_in[SIG_KEY_LEN], const uint8_t *blob,
                      size_t blob_len, uint8_t *role, uint8_t cnonce[8],
                      uint8_t *data, size_t *data_len, size_t data_cap);

int  sig_replay_seen(struct SigReplay *c, uint64_t id, uint32_t now);

size_t sig_make_punch(uint8_t *out, size_t out_cap);

#endif
