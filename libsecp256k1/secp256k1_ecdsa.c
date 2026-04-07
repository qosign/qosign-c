#include <string.h>
#include "secp256k1_ecdsa.h"

int secp256k1_ecdsa_verify(const p256_int *key_x, const p256_int *key_y,
                           const p256_int *message,
                           const p256_int *r, const p256_int *s) {
    p256_int u, v;

    // Check public key is on curve
    if (!secp256k1_is_valid_point(key_x, key_y)) return 0;

    // Check r and s are in [1, n-1]
    p256_mod(&SECP256k1_n, r, &u);
    p256_mod(&SECP256k1_n, s, &v);
    if (p256_is_zero(&u) || p256_is_zero(&v)) return 0;

    // w = s^-1 mod n
    p256_modinv_vartime(&SECP256k1_n, s, &v);

    // u1 = message * w mod n
    p256_modmul(&SECP256k1_n, message, 0, &v, &u);

    // u2 = r * w mod n
    p256_modmul(&SECP256k1_n, r, 0, &v, &v);

    // (x, y) = u1*G + u2*Q
    secp256k1_points_mul_vartime(&u, &v, key_x, key_y, &u, &v);

    // Check: r == x mod n
    p256_mod(&SECP256k1_n, &u, &u);
    return p256_cmp(r, &u) == 0;
}

int secp256k1_verify(const uint8_t *pubkey, size_t pubkey_len,
                     const uint8_t *message_hash,
                     const uint8_t *signature) {
    p256_int key_x, key_y, msg, r, s;

    // Parse public key
    if (pubkey_len == 33) {
        // Compressed
        if (!secp256k1_decompress_point(pubkey, &key_x, &key_y)) return 0;
    } else if (pubkey_len == 65) {
        // Uncompressed (04 || x || y)
        if (pubkey[0] != 0x04) return 0;
        p256_from_bin(pubkey + 1, &key_x);
        p256_from_bin(pubkey + 33, &key_y);
    } else {
        return 0;
    }

    // Parse message hash
    p256_from_bin(message_hash, &msg);

    // Parse signature (r || s, 32 bytes each)
    p256_from_bin(signature, &r);
    p256_from_bin(signature + 32, &s);

    return secp256k1_ecdsa_verify(&key_x, &key_y, &msg, &r, &s);
}
