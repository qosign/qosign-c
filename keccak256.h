#ifndef QOSIGN_KECCAK256_H
#define QOSIGN_KECCAK256_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KECCAK256_RATE 136
#define KECCAK256_DIGEST_SIZE 32

typedef struct {
    uint64_t state[25];
    uint8_t buf[KECCAK256_RATE];
    size_t buflen;
} keccak256_context;

void keccak256_init(keccak256_context *ctx);
void keccak256_update(keccak256_context *ctx, const uint8_t *data, size_t len);
void keccak256_final(keccak256_context *ctx, uint8_t out[KECCAK256_DIGEST_SIZE]);

// One-shot convenience
void keccak256(const uint8_t *data, size_t len, uint8_t out[KECCAK256_DIGEST_SIZE]);

#ifdef __cplusplus
}
#endif

#endif // QOSIGN_KECCAK256_H
