#ifndef BUNDLE_H
#define BUNDLE_H

#include "protocols/amneziawg/awg_params.h"
#include "nathole/nathole.h"
#include <stddef.h>

int  bundle_valid_pubkey(const char *s);
int  bundle_valid_assigned_ip(const char *s);
void bundle_strip_mask(char *dst, const char *src, size_t len);

int  bundle_encode(const char *med_ip, int med_port, const char *pubkey,
                   const struct SigKeys *keys, const struct AwgParams *params,
                   char *out_b64, size_t out_len);
int  bundle_decode(const char *b64, char *med_ip, size_t med_ip_len,
                   int *med_port, char *pubkey, struct SigKeys *keys,
                   struct AwgParams *params);
void bundle_print(const char *b64);

#endif
