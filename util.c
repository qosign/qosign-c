#include "util.h"
#include <string.h>

static const char hex_chars[] = "0123456789abcdef";

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int hex_decode_len(const char *hex) {
    size_t len;
    if (!hex) return -1;
    if (hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) hex += 2;
    len = strlen(hex);
    if (len & 1) return -1;
    for (size_t i = 0; i < len; i++) {
        if (hex_val(hex[i]) < 0) return -1;
    }
    return (int)(len / 2);
}

int hex_decode(const char *hex, uint8_t *out, size_t out_len) {
    size_t len;
    int hi, lo;
    size_t nbytes;

    if (!hex || !out) return -1;
    if (hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) hex += 2;
    len = strlen(hex);
    if (len & 1) return -1;
    nbytes = len / 2;
    if (nbytes > out_len) return -1;

    for (size_t i = 0; i < nbytes; i++) {
        hi = hex_val(hex[i * 2]);
        lo = hex_val(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return (int)nbytes;
}

int hex_encode(const uint8_t *data, size_t data_len, char *out, size_t out_len) {
    if (!data || !out) return -1;
    if (out_len < data_len * 2 + 1) return -1;

    for (size_t i = 0; i < data_len; i++) {
        out[i * 2]     = hex_chars[(data[i] >> 4) & 0x0f];
        out[i * 2 + 1] = hex_chars[data[i] & 0x0f];
    }
    out[data_len * 2] = '\0';
    return (int)(data_len * 2);
}

int consttime_memequal(const void *a, const void *b, size_t len) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    uint8_t acc = 0;
    for (size_t i = 0; i < len; i++) {
        acc |= pa[i] ^ pb[i];
    }
    return (int)(1 & ((acc - 1) >> 8));
}
