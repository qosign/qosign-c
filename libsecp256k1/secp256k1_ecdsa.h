#ifndef QOSIGN_SECP256K1_ECDSA_H
#define QOSIGN_SECP256K1_ECDSA_H

#include "secp256k1.h"

#ifdef __cplusplus
extern "C" {
#endif

// Low-level ECDSA verify. Returns 1 on success, 0 on failure.
int secp256k1_ecdsa_verify(const p256_int *key_x, const p256_int *key_y,
                           const p256_int *message,
                           const p256_int *r, const p256_int *s);

// High-level verify from byte arrays.
// pubkey: 33-byte compressed (02/03 prefix) or 65-byte uncompressed (04 prefix)
// message_hash: 32-byte hash
// signature: 64-byte r||s
// Returns 1 on success, 0 on failure.
int secp256k1_verify(const uint8_t *pubkey, size_t pubkey_len,
                     const uint8_t *message_hash,
                     const uint8_t *signature);

#ifdef __cplusplus
}
#endif

#endif // QOSIGN_SECP256K1_ECDSA_H
