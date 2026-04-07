#ifndef QOSIGN_SECP256K1_H
#define QOSIGN_SECP256K1_H

#include "../libmincrypt/p256.h"

#ifdef __cplusplus
extern "C" {
#endif

extern const p256_int SECP256k1_p;  // Field prime
extern const p256_int SECP256k1_n;  // Curve order
extern const p256_int SECP256k1_b;  // Curve param (= 7)
extern const p256_int SECP256k1_Gx; // Generator x
extern const p256_int SECP256k1_Gy; // Generator y

// Return whether point {x,y} is on secp256k1 (y^2 = x^3 + 7 mod p)
int secp256k1_is_valid_point(const p256_int *x, const p256_int *y);

// {out_x,out_y} = n * G
void secp256k1_base_point_mul(const p256_int *n,
                              p256_int *out_x, p256_int *out_y);

// {out_x,out_y} = n1*G + n2*{in_x,in_y}
void secp256k1_points_mul_vartime(
    const p256_int *n1, const p256_int *n2,
    const p256_int *in_x, const p256_int *in_y,
    p256_int *out_x, p256_int *out_y);

// Decompress a 33-byte compressed public key (0x02/0x03 prefix).
// Returns 1 on success, 0 on failure.
int secp256k1_decompress_point(const uint8_t compressed[33],
                               p256_int *out_x, p256_int *out_y);

#ifdef __cplusplus
}
#endif

#endif // QOSIGN_SECP256K1_H
