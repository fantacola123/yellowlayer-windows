#include "crypto.h"
#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#endif
#include <string.h>

typedef int64_t gf[16];

static void car25519(gf o) {
    for (int i = 0; i < 16; i++) {
        o[i] += (1LL << 16);
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}

static void sel25519(gf p, gf q, int b) {
    int64_t c = ~(int64_t)(b - 1);
    for (int i = 0; i < 16; i++) {
        int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void A(gf o, const gf a, const gf b) { for (int i = 0; i < 16; i++) o[i] = a[i] + b[i]; }
static void Z(gf o, const gf a, const gf b) { for (int i = 0; i < 16; i++) o[i] = a[i] - b[i]; }

static void M(gf o, const gf a, const gf b) {
    int64_t t[31] = {0};
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 16; j++)
            t[i + j] += a[i] * b[j];
    for (int i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; i++) o[i] = t[i];
    car25519(o);
    car25519(o);
}

static void S(gf o, const gf a) { M(o, a, a); }

static void inv25519(gf o, const gf in) {
    gf c;
    memcpy(c, in, sizeof(c));
    for (int a = 253; a >= 0; a--) {
        S(c, c);
        if (a != 2 && a != 4) M(c, c, in);
    }
    memcpy(o, c, sizeof(c));
}

static void pack25519(uint8_t *o, const gf n) {
    gf m, t;
    memcpy(t, n, sizeof(t));
    car25519(t); car25519(t); car25519(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) {
        o[2 * i]     = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
}

static void x25519_base(uint8_t *pub, const uint8_t *priv) {
    static const gf _121665 = {0xDB41, 1};
    gf x = {9}, a = {1}, b = {9}, c = {0}, d = {1}, e, f;
    for (int i = 254; i >= 0; i--) {
        int r = (priv[i >> 3] >> (i & 7)) & 1;
        sel25519(a, b, r); sel25519(c, d, r);
        A(e, a, c); Z(a, a, c); A(c, b, d); Z(b, b, d);
        S(d, e);    S(f, a);    M(a, c, a); M(c, b, e);
        A(e, a, c); Z(a, a, c); S(b, a);    Z(c, d, f);
        M(a, c, _121665); A(a, a, d); M(c, c, a);
        M(a, d, f); M(d, b, x); S(b, e);
        sel25519(a, b, r); sel25519(c, d, r);
    }
    inv25519(c, c);
    M(a, a, c);
    pack25519(pub, a);
}

static void b64_encode(const uint8_t *in, size_t len, char *out) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0, o = 0;
    while (i < len) {
        uint32_t v = (uint32_t)in[i++] << 16;
        int rem = 1;
        if (i < len) { v |= (uint32_t)in[i++] << 8; rem = 2; }
        if (i < len) { v |= (uint32_t)in[i++];      rem = 3; }
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = (rem >= 2) ? tbl[(v >> 6) & 63] : '=';
        out[o++] = (rem >= 3) ? tbl[v & 63]        : '=';
    }
    out[o] = '\0';
}

static int b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

size_t crypto_b64_encode(const uint8_t *in, size_t len, char *out, size_t out_len) {
    if (!out || out_len == 0) return 0;
    out[0] = '\0';
    if (!in && len > 0) return 0;
    if (len > (SIZE_MAX / 4) - 1) return 0;

    size_t needed = 4 * ((len + 2) / 3);
    if (needed + 1 > out_len) return 0;

    b64_encode(in, len, out);
    return needed;
}

int crypto_b64_decode(const char *b64, uint8_t *out, size_t max_out, size_t *out_len) {
    if (!b64 || !out || !out_len) return -1;

    size_t len = strlen(b64);
    if (len == 0 || (len % 4) != 0) return -1;

    size_t k = 0;
    for (size_t i = 0; i < len; i += 4) {
        int a = b64_val(b64[i]);
        int b = b64_val(b64[i + 1]);
        int pad2 = (b64[i + 2] == '=');
        int pad3 = (b64[i + 3] == '=');

        if (a < 0 || b < 0) return -1;
        if (pad2 && !pad3) return -1;
        if ((pad2 || pad3) && (i + 4 != len)) return -1;

        int c = pad2 ? 0 : b64_val(b64[i + 2]);
        int d = pad3 ? 0 : b64_val(b64[i + 3]);
        if (c < 0 || d < 0) return -1;

        uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12) |
                     ((uint32_t)c << 6)  | (uint32_t)d;

        if (k >= max_out) return -1;
        out[k++] = (uint8_t)((v >> 16) & 0xff);

        if (!pad2) {
            if (k >= max_out) return -1;
            out[k++] = (uint8_t)((v >> 8) & 0xff);
        }
        if (!pad3) {
            if (k >= max_out) return -1;
            out[k++] = (uint8_t)(v & 0xff);
        }
    }
    *out_len = k;
    return 0;
}

int crypto_random_bytes(uint8_t *buf, size_t len) {
#ifdef _WIN32
    if (len > UINT32_MAX) return -1;
    return BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 ? 0 : -1;
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    size_t got = 0;

    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            close(fd);
            return -1;
        }
        got += (size_t)n;
    }
    close(fd);
    return 0;
#endif
}

uint32_t crypto_rand_u32(void) {
    uint32_t v = 0;
    crypto_random_bytes((uint8_t *)&v, sizeof(v));
    return v;
}

uint32_t crypto_rand_range(uint32_t lo, uint32_t hi) {
    if (hi <= lo) return lo;
    uint32_t span = hi - lo + 1;
    if (span == 0) return crypto_rand_u32();
    uint32_t limit = UINT32_MAX - (UINT32_MAX % span);
    uint32_t v;
    do { v = crypto_rand_u32(); } while (v >= limit);
    return lo + (v % span);
}

int crypto_generate_keypair(char *privkey, char *pubkey) {
    uint8_t priv[32], pub[32];
    if (crypto_random_bytes(priv, sizeof(priv)) != 0) return -1;
    priv[0] &= 248;
    priv[31] = (uint8_t)((priv[31] & 127) | 64);

    x25519_base(pub, priv);
    b64_encode(priv, sizeof(priv), privkey);
    b64_encode(pub, sizeof(pub), pubkey);
    return 0;
}

void crypto_b64_to_hex(const char *b64, char *hex, size_t hex_len) {
    if (!b64 || !hex || hex_len == 0) return;

    uint8_t raw[32];
    size_t k = 0;
    for (size_t i = 0; b64[i] && b64[i + 1] && b64[i + 2] && b64[i + 3] && k < 32; i += 4) {
        int a = b64_val(b64[i]), b = b64_val(b64[i + 1]);
        int c = (b64[i + 2] == '=') ? 0 : b64_val(b64[i + 2]);
        int d = (b64[i + 3] == '=') ? 0 : b64_val(b64[i + 3]);
        if (a < 0 || b < 0 || c < 0 || d < 0) break;
        uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12) | ((uint32_t)c << 6) | (uint32_t)d;
        if (k < 32) raw[k++] = (uint8_t)((v >> 16) & 0xff);
        if (b64[i + 2] != '=' && k < 32) raw[k++] = (uint8_t)((v >> 8) & 0xff);
        if (b64[i + 3] != '=' && k < 32) raw[k++] = (uint8_t)(v & 0xff);
    }

    static const char hx[] = "0123456789abcdef";
    size_t o = 0;
    for (size_t i = 0; i < k && o + 2 < hex_len; i++) {
        hex[o++] = hx[raw[i] >> 4];
        hex[o++] = hx[raw[i] & 0x0f];
    }
    hex[o] = '\0';
}
