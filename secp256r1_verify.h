#ifndef QOSIGN_SECP256R1_VERIFY_H
#define QOSIGN_SECP256R1_VERIFY_H

#include "libmincrypt/p256.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Decompress a 33-byte compressed P-256 public key (0x02/0x03 prefix).
// Returns 1 on success, 0 on failure.
int p256_decompress_point(const uint8_t compressed[33],
                          p256_int *out_x, p256_int *out_y);

// High-level P-256 ECDSA verify from byte arrays.
// pubkey: 33-byte compressed (02/03 prefix) or 65-byte uncompressed (04 prefix)
// message_hash: 32-byte SHA-256 hash
// signature: 64-byte r||s
// Returns 1 on success, 0 on failure.
int secp256r1_verify(const uint8_t *pubkey, size_t pubkey_len,
                     const uint8_t *message_hash,
                     const uint8_t *signature);

#ifdef __cplusplus
}
#endif

#endif // QOSIGN_SECP256R1_VERIFY_H
