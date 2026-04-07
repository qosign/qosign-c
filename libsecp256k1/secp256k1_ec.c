// secp256k1 elliptic curve operations using p256_int from libmincrypt.
// All field operations use p256_modmul/p256_modinv_vartime with SECP256k1_p.
// Variable-time is acceptable since this is for verification only (no secrets).

#include <string.h>
#include "secp256k1.h"

// Jacobian point representation
typedef struct {
    p256_int x, y, z;
} jac_point;

static const p256_int kP256One = P256_ONE;

static void set_one(p256_int *a) {
    *a = kP256One;
}

// --- Field operations mod SECP256k1_p ---

static void field_mul(const p256_int *a, const p256_int *b, p256_int *c) {
    p256_modmul(&SECP256k1_p, a, 0, b, c);
}

static void field_sqr(const p256_int *a, p256_int *c) {
    p256_modmul(&SECP256k1_p, a, 0, a, c);
}

// c = a + b mod p
static void field_add(const p256_int *a, const p256_int *b, p256_int *c) {
    if (p256_add(a, b, c)) {
        p256_sub(c, &SECP256k1_p, c);
    } else {
        // reduce if >= p
        p256_int tmp;
        if (p256_sub(c, &SECP256k1_p, &tmp) >= 0) {
            *c = tmp;
        }
    }
}

// c = a - b mod p
static void field_sub(const p256_int *a, const p256_int *b, p256_int *c) {
    if (p256_sub(a, b, c)) {
        p256_add(c, &SECP256k1_p, c);
    }
}

static void field_inv(const p256_int *a, p256_int *b) {
    p256_modinv_vartime(&SECP256k1_p, a, b);
}

// --- Jacobian point operations ---

// Double: P = 2*P
// For secp256k1, a=0 so the formula simplifies.
// Using: http://www.hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-0.html#doubling-dbl-2009-l
static void jac_double(jac_point *r, const jac_point *p) {
    p256_int a, b, c, d, e, f, t;

    if (p256_is_zero(&p->z)) {
        memset(r, 0, sizeof(*r));
        return;
    }

    // A = X1^2
    field_sqr(&p->x, &a);
    // B = Y1^2
    field_sqr(&p->y, &b);
    // C = B^2
    field_sqr(&b, &c);
    // D = 2*((X1+B)^2 - A - C)
    field_add(&p->x, &b, &d);
    field_sqr(&d, &d);
    field_sub(&d, &a, &d);
    field_sub(&d, &c, &d);
    field_add(&d, &d, &d);
    // E = 3*A  (since a=0 for secp256k1)
    field_add(&a, &a, &e);
    field_add(&e, &a, &e);
    // F = E^2
    field_sqr(&e, &f);

    // X3 = F - 2*D
    field_add(&d, &d, &t);
    field_sub(&f, &t, &r->x);

    // Z3 = (Y1+Z1)^2 - B - Z1^2
    field_add(&p->y, &p->z, &r->z);
    field_sqr(&r->z, &r->z);
    field_sub(&r->z, &b, &r->z);
    field_sqr(&p->z, &t);
    field_sub(&r->z, &t, &r->z);

    // Y3 = E*(D-X3) - 8*C
    field_sub(&d, &r->x, &r->y);
    field_mul(&e, &r->y, &r->y);
    // 8*C = 2*(2*(2*C))
    field_add(&c, &c, &c);
    field_add(&c, &c, &c);
    field_add(&c, &c, &c);
    field_sub(&r->y, &c, &r->y);
}

// Mixed addition: R = J + A (affine)
// http://www.hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-0.html#addition-madd-2007-bl
static void jac_add_mixed(jac_point *r, const jac_point *j,
                          const p256_int *ax, const p256_int *ay) {
    p256_int z1z1, u2, s2, h, hh, i, jj, rr, v, t;

    if (p256_is_zero(&j->z)) {
        r->x = *ax;
        r->y = *ay;
        set_one(&r->z);
        return;
    }

    // Z1Z1 = Z1^2
    field_sqr(&j->z, &z1z1);
    // U2 = X2*Z1Z1
    field_mul(ax, &z1z1, &u2);
    // S2 = Y2*Z1*Z1Z1
    field_mul(ay, &j->z, &s2);
    field_mul(&s2, &z1z1, &s2);
    // H = U2-X1
    field_sub(&u2, &j->x, &h);
    // HH = H^2
    field_sqr(&h, &hh);
    // I = 4*HH
    field_add(&hh, &hh, &i);
    field_add(&i, &i, &i);
    // J = H*I
    field_mul(&h, &i, &jj);
    // r = 2*(S2-Y1)
    field_sub(&s2, &j->y, &rr);
    field_add(&rr, &rr, &rr);
    // V = X1*I
    field_mul(&j->x, &i, &v);

    // X3 = r^2 - J - 2*V
    field_sqr(&rr, &r->x);
    field_sub(&r->x, &jj, &r->x);
    field_sub(&r->x, &v, &r->x);
    field_sub(&r->x, &v, &r->x);

    // Y3 = r*(V-X3) - 2*Y1*J
    field_sub(&v, &r->x, &r->y);
    field_mul(&rr, &r->y, &r->y);
    field_mul(&j->y, &jj, &t);
    field_add(&t, &t, &t);
    field_sub(&r->y, &t, &r->y);

    // Z3 = (Z1+H)^2 - Z1Z1 - HH
    field_add(&j->z, &h, &r->z);
    field_sqr(&r->z, &r->z);
    field_sub(&r->z, &z1z1, &r->z);
    field_sub(&r->z, &hh, &r->z);
}

// Full Jacobian addition: R = P + Q
static void jac_add(jac_point *r, const jac_point *p, const jac_point *q) {
    p256_int z1z1, z2z2, u1, u2, s1, s2, h, hh, i, jj, rr, v, t;

    if (p256_is_zero(&p->z)) { *r = *q; return; }
    if (p256_is_zero(&q->z)) { *r = *p; return; }

    field_sqr(&p->z, &z1z1);
    field_sqr(&q->z, &z2z2);
    field_mul(&p->x, &z2z2, &u1);
    field_mul(&q->x, &z1z1, &u2);
    field_mul(&p->y, &q->z, &s1);
    field_mul(&s1, &z2z2, &s1);
    field_mul(&q->y, &p->z, &s2);
    field_mul(&s2, &z1z1, &s2);

    field_sub(&u2, &u1, &h);
    // If H == 0, points are equal or inverse
    if (p256_is_zero(&h)) {
        p256_int test;
        field_sub(&s2, &s1, &test);
        if (p256_is_zero(&test)) {
            // P == Q, use doubling
            jac_double(r, p);
            return;
        }
        // P == -Q, result is infinity
        memset(r, 0, sizeof(*r));
        return;
    }

    field_sqr(&h, &hh);
    field_add(&hh, &hh, &i);
    field_add(&i, &i, &i);
    field_mul(&h, &i, &jj);
    field_sub(&s2, &s1, &rr);
    field_add(&rr, &rr, &rr);
    field_mul(&u1, &i, &v);

    field_sqr(&rr, &r->x);
    field_sub(&r->x, &jj, &r->x);
    field_sub(&r->x, &v, &r->x);
    field_sub(&r->x, &v, &r->x);

    field_sub(&v, &r->x, &r->y);
    field_mul(&rr, &r->y, &r->y);
    field_mul(&s1, &jj, &t);
    field_add(&t, &t, &t);
    field_sub(&r->y, &t, &r->y);

    // Z3 = ((Z1+Z2)^2 - Z1Z1 - Z2Z2) * H
    field_add(&p->z, &q->z, &r->z);
    field_sqr(&r->z, &r->z);
    field_sub(&r->z, &z1z1, &r->z);
    field_sub(&r->z, &z2z2, &r->z);
    field_mul(&r->z, &h, &r->z);
}

// Jacobian to affine
static void jac_to_affine(const jac_point *j, p256_int *ax, p256_int *ay) {
    p256_int z_inv, z_inv2, z_inv3;
    if (p256_is_zero(&j->z)) {
        p256_clear(ax);
        p256_clear(ay);
        return;
    }
    field_inv(&j->z, &z_inv);
    field_sqr(&z_inv, &z_inv2);
    field_mul(&z_inv, &z_inv2, &z_inv3);
    field_mul(&j->x, &z_inv2, ax);
    field_mul(&j->y, &z_inv3, ay);
}

// Scalar multiplication using double-and-add (vartime, OK for verification)
static void scalar_mult_jac(const p256_int *n, const p256_int *px,
                            const p256_int *py, jac_point *r) {
    int i, started = 0;
    jac_point tmp;

    memset(r, 0, sizeof(*r));

    for (i = 255; i >= 0; i--) {
        if (started) {
            jac_double(&tmp, r);
            *r = tmp;
        }
        if (p256_get_bit(n, i)) {
            if (!started) {
                r->x = *px;
                r->y = *py;
                set_one(&r->z);
                started = 1;
            } else {
                jac_add_mixed(&tmp, r, px, py);
                *r = tmp;
            }
        }
    }
}

// --- Public API ---

int secp256k1_is_valid_point(const p256_int *x, const p256_int *y) {
    p256_int y2, x3, rhs;

    if (p256_cmp(&SECP256k1_p, x) <= 0 ||
        p256_cmp(&SECP256k1_p, y) <= 0 ||
        p256_is_zero(x) ||
        p256_is_zero(y)) return 0;

    // y^2 mod p
    field_sqr(y, &y2);
    // x^3 mod p
    field_sqr(x, &x3);
    field_mul(x, &x3, &x3);
    // x^3 + 7 mod p
    field_add(&x3, &SECP256k1_b, &rhs);

    return p256_cmp(&y2, &rhs) == 0;
}

void secp256k1_base_point_mul(const p256_int *n,
                              p256_int *out_x, p256_int *out_y) {
    jac_point r;
    scalar_mult_jac(n, &SECP256k1_Gx, &SECP256k1_Gy, &r);
    jac_to_affine(&r, out_x, out_y);
}

void secp256k1_points_mul_vartime(
    const p256_int *n1, const p256_int *n2,
    const p256_int *in_x, const p256_int *in_y,
    p256_int *out_x, p256_int *out_y) {

    jac_point r1, r2, result;

    if (p256_is_zero(n1) && p256_is_zero(n2)) {
        p256_clear(out_x);
        p256_clear(out_y);
        return;
    }

    if (!p256_is_zero(n1)) {
        scalar_mult_jac(n1, &SECP256k1_Gx, &SECP256k1_Gy, &r1);
    } else {
        memset(&r1, 0, sizeof(r1));
    }

    if (!p256_is_zero(n2)) {
        scalar_mult_jac(n2, in_x, in_y, &r2);
    } else {
        memset(&r2, 0, sizeof(r2));
    }

    jac_add(&result, &r1, &r2);
    jac_to_affine(&result, out_x, out_y);
}

int secp256k1_decompress_point(const uint8_t compressed[33],
                               p256_int *out_x, p256_int *out_y) {
    uint8_t prefix = compressed[0];
    p256_int x, y, x3, rhs, exp;
    int is_odd;

    if (prefix != 0x02 && prefix != 0x03) return 0;
    is_odd = (prefix == 0x03);

    p256_from_bin(compressed + 1, &x);

    // Check x < p
    if (p256_cmp(&SECP256k1_p, &x) <= 0) return 0;

    // rhs = x^3 + 7 mod p
    field_sqr(&x, &x3);
    field_mul(&x, &x3, &x3);
    field_add(&x3, &SECP256k1_b, &rhs);

    // y = rhs^((p+1)/4) mod p  (works because p % 4 == 3)
    // (p+1)/4 = 0x3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFBFFFFF0C
    {
        // Compute (p+1)/4
        p256_int p_plus_1;
        p256_add_d(&SECP256k1_p, 1, &p_plus_1);
        p256_shr(&p_plus_1, 2, &exp);
    }

    // y = rhs^exp mod p using square-and-multiply
    {
        p256_int base = rhs;
        p256_int result = P256_ONE;
        int i;

        for (i = 255; i >= 0; i--) {
            field_sqr(&result, &result);
            if (p256_get_bit(&exp, i)) {
                field_mul(&result, &base, &result);
            }
        }
        y = result;
    }

    // Verify: y^2 == rhs
    {
        p256_int y2;
        field_sqr(&y, &y2);
        if (p256_cmp(&y2, &rhs) != 0) return 0;
    }

    // Adjust parity
    if (p256_is_odd(&y) != is_odd) {
        p256_sub(&SECP256k1_p, &y, &y);
    }

    *out_x = x;
    *out_y = y;
    return 1;
}
