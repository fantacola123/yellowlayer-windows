#ifndef CRYPTO_H
#define CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#define KEY_LEN 48

int      crypto_random_bytes(uint8_t *buf, size_t len);
uint32_t crypto_rand_u32(void);
uint32_t crypto_rand_range(uint32_t lo, uint32_t hi);
int      crypto_generate_keypair(char *privkey, char *pubkey);
void     crypto_b64_to_hex(const char *b64, char *hex, size_t hex_len);
size_t   crypto_b64_encode(const uint8_t *in, size_t len, char *out, size_t out_len);
int      crypto_b64_decode(const char *b64, uint8_t *out, size_t max_out, size_t *out_len);

#endif
