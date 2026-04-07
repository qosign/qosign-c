#include <string.h>
#include "secp256r1_verify.h"
#include "libmincrypt/p256_ecdsa.h"

int p256_decompress_point(const uint8_t compressed[33],
                          p256_int *out_x, p256_int *out_y) {
    uint8_t prefix = compressed[0];
    p256_int x, y, x3, ax, rhs, exp;
    int is_odd;

    if (prefix != 0x02 && prefix != 0x03) return 0;
    is_odd = (prefix == 0x03);

    p256_from_bin(compressed + 1, &x);

    // Check x < p
    if (p256_cmp(&SECP256r1_p, &x) <= 0) return 0;

    // rhs = x^3 + ax + b mod p   (a = -3 for P-256)
    // x^3
    p256_modmul(&SECP256r1_p, &x, 0, &x, &x3);    // x^2
    p256_modmul(&SECP256r1_p, &x, 0, &x3, &x3);    // x^3

    // ax = -3*x mod p = p - 3*x mod p
    // Compute 3*x mod p: x + x + x
    {
        p256_int x2, x3_tmp, maybe;
        int carry, borrow;

        carry = p256_add(&x, &x, &x2);
        if (carry) p256_sub(&x2, &SECP256r1_p, &x2);
        else {
            borrow = p256_sub(&x2, &SECP256r1_p, &maybe);
            if (borrow == 0) x2 = maybe;
        }

        carry = p256_add(&x2, &x, &x3_tmp);
        if (carry) p256_sub(&x3_tmp, &SECP256r1_p, &x3_tmp);
        else {
            borrow = p256_sub(&x3_tmp, &SECP256r1_p, &maybe);
            if (borrow == 0) x3_tmp = maybe;
        }

        // ax = p - 3x
        p256_sub(&SECP256r1_p, &x3_tmp, &ax);
    }

    // rhs = x^3 + ax + b mod p
    {
        p256_int sum, maybe;
        int carry, borrow;

        // x^3 + ax
        carry = p256_add(&x3, &ax, &sum);
        if (carry) p256_sub(&sum, &SECP256r1_p, &sum);
        else {
            borrow = p256_sub(&sum, &SECP256r1_p, &maybe);
            if (borrow == 0) sum = maybe;
        }

        // + b
        carry = p256_add(&sum, &SECP256r1_b, &rhs);
        if (carry) p256_sub(&rhs, &SECP256r1_p, &rhs);
        else {
            borrow = p256_sub(&rhs, &SECP256r1_p, &maybe);
            if (borrow == 0) rhs = maybe;
        }
    }

    // y = rhs^((p+1)/4) mod p  (works because P-256 p ≡ 3 mod 4)
    {
        p256_int p_plus_1;
        p256_add_d(&SECP256r1_p, 1, &p_plus_1);
        p256_shr(&p_plus_1, 2, &exp);
    }

    // y = rhs^exp mod p using square-and-multiply
    {
        p256_int base = rhs;
        static const p256_int one = P256_ONE;
        p256_int result = one;
        int i;

        for (i = 255; i >= 0; i--) {
            p256_modmul(&SECP256r1_p, &result, 0, &result, &result);
            if (p256_get_bit(&exp, i)) {
                p256_modmul(&SECP256r1_p, &result, 0, &base, &result);
            }
        }
        y = result;
    }

    // Verify: y^2 == rhs
    {
        p256_int y2;
        p256_modmul(&SECP256r1_p, &y, 0, &y, &y2);
        if (p256_cmp(&y2, &rhs) != 0) return 0;
    }

    // Adjust parity
    if (p256_is_odd(&y) != is_odd) {
        p256_sub(&SECP256r1_p, &y, &y);
    }

    *out_x = x;
    *out_y = y;
    return 1;
}

int secp256r1_verify(const uint8_t *pubkey, size_t pubkey_len,
                     const uint8_t *message_hash,
                     const uint8_t *signature) {
    p256_int key_x, key_y, msg, r, s;

    // Parse public key
    if (pubkey_len == 33) {
        // Compressed
        if (!p256_decompress_point(pubkey, &key_x, &key_y)) return 0;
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

    return p256_ecdsa_verify(&key_x, &key_y, &msg, &r, &s);
}
