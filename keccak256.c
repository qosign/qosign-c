#include "keccak256.h"
#include <string.h>

// Keccak-f[1600] round constants
static const uint64_t keccak_rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL,
    0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL,
    0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL,
    0x0000000080000001ULL, 0x8000000080008008ULL,
};

// Rotation offsets
static const int keccak_rot[25] = {
     0,  1, 62, 28, 27,
    36, 44,  6, 55, 20,
     3, 10, 43, 25, 39,
    41, 45, 15, 21,  8,
    18,  2, 61, 56, 14,
};

static uint64_t rotl64(uint64_t x, int n) {
    return (x << n) | (x >> (64 - n));
}

// Keccak-f[1600] permutation
static void keccak_f1600(uint64_t state[25]) {
    int round, x, y;
    uint64_t C[5], D[5], B[25];

    for (round = 0; round < 24; round++) {
        // Theta
        for (x = 0; x < 5; x++) {
            C[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for (x = 0; x < 5; x++) {
            D[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1);
        }
        for (x = 0; x < 5; x++) {
            for (y = 0; y < 5; y++) {
                state[x + 5 * y] ^= D[x];
            }
        }

        // Rho and Pi
        for (x = 0; x < 5; x++) {
            for (y = 0; y < 5; y++) {
                int idx = x + 5 * y;
                int new_x = y;
                int new_y = (2 * x + 3 * y) % 5;
                B[new_x + 5 * new_y] = rotl64(state[idx], keccak_rot[idx]);
            }
        }

        // Chi
        for (x = 0; x < 5; x++) {
            for (y = 0; y < 5; y++) {
                int idx = x + 5 * y;
                state[idx] = B[idx] ^ (~B[((x + 1) % 5) + 5 * y] & B[((x + 2) % 5) + 5 * y]);
            }
        }

        // Iota
        state[0] ^= keccak_rc[round];
    }
}

// Absorb a full block into state (little-endian XOR)
static void keccak_absorb(uint64_t state[25], const uint8_t *block) {
    int i;
    for (i = 0; i < KECCAK256_RATE / 8; i++) {
        uint64_t lane = 0;
        lane |= (uint64_t)block[i * 8 + 0];
        lane |= (uint64_t)block[i * 8 + 1] << 8;
        lane |= (uint64_t)block[i * 8 + 2] << 16;
        lane |= (uint64_t)block[i * 8 + 3] << 24;
        lane |= (uint64_t)block[i * 8 + 4] << 32;
        lane |= (uint64_t)block[i * 8 + 5] << 40;
        lane |= (uint64_t)block[i * 8 + 6] << 48;
        lane |= (uint64_t)block[i * 8 + 7] << 56;
        state[i] ^= lane;
    }
}

void keccak256_init(keccak256_context *ctx) {
    memset(ctx, 0, sizeof(*ctx));
}

void keccak256_update(keccak256_context *ctx, const uint8_t *data, size_t len) {
    size_t i;
    for (i = 0; i < len; i++) {
        ctx->buf[ctx->buflen++] = data[i];
        if (ctx->buflen == KECCAK256_RATE) {
            keccak_absorb(ctx->state, ctx->buf);
            keccak_f1600(ctx->state);
            ctx->buflen = 0;
        }
    }
}

void keccak256_final(keccak256_context *ctx, uint8_t out[KECCAK256_DIGEST_SIZE]) {
    int i;
    // Pad: Keccak uses 0x01 domain byte (NOT SHA-3's 0x06)
    memset(ctx->buf + ctx->buflen, 0, KECCAK256_RATE - ctx->buflen);
    ctx->buf[ctx->buflen] |= 0x01;
    ctx->buf[KECCAK256_RATE - 1] |= 0x80;

    keccak_absorb(ctx->state, ctx->buf);
    keccak_f1600(ctx->state);

    // Squeeze: extract 32 bytes (little-endian)
    for (i = 0; i < KECCAK256_DIGEST_SIZE / 8; i++) {
        out[i * 8 + 0] = (uint8_t)(ctx->state[i]);
        out[i * 8 + 1] = (uint8_t)(ctx->state[i] >> 8);
        out[i * 8 + 2] = (uint8_t)(ctx->state[i] >> 16);
        out[i * 8 + 3] = (uint8_t)(ctx->state[i] >> 24);
        out[i * 8 + 4] = (uint8_t)(ctx->state[i] >> 32);
        out[i * 8 + 5] = (uint8_t)(ctx->state[i] >> 40);
        out[i * 8 + 6] = (uint8_t)(ctx->state[i] >> 48);
        out[i * 8 + 7] = (uint8_t)(ctx->state[i] >> 56);
    }
}

void keccak256(const uint8_t *data, size_t len, uint8_t out[KECCAK256_DIGEST_SIZE]) {
    keccak256_context ctx;
    keccak256_init(&ctx);
    keccak256_update(&ctx, data, len);
    keccak256_final(&ctx, out);
}
