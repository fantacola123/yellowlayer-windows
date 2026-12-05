#ifndef AWG_PARAMS_H
#define AWG_PARAMS_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

struct AwgParams {
    int32_t  jc;
    int32_t  jmin;
    int32_t  jmax;
    int32_t  s1;
    int32_t  s2;
    uint32_t h1;
    uint32_t h2;
    uint32_t h3;
    uint32_t h4;
};

void awg_params_generate(struct AwgParams *p);
void awg_params_swap(struct AwgParams *p);
void awg_params_write(FILE *f, const struct AwgParams *p);

int  awg_packet_is_init(const uint8_t *buf, size_t len, const struct AwgParams *p);
int  awg_packet_is_valid(const uint8_t *buf, size_t len, const struct AwgParams *p);

#endif
