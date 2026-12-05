#ifndef AEAD_H
#define AEAD_H

#include <stddef.h>
#include <stdint.h>

#define AEAD_KEY_LEN   32
#define AEAD_NONCE_LEN 12
#define AEAD_TAG_LEN   16

void sha256(const uint8_t *in, size_t len, uint8_t out[32]);
void hmac_sha256(const uint8_t *key, size_t key_len,
                 const uint8_t *msg, size_t msg_len, uint8_t out[32]);

void aead_seal(const uint8_t key[32], const uint8_t nonce[12],
               const uint8_t *pt, size_t pt_len, uint8_t *out);

int  aead_open(const uint8_t key[32], const uint8_t nonce[12],
               const uint8_t *in, size_t in_len, uint8_t *out);

int  aead_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);

#endif
