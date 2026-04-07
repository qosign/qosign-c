#include "secp256k1.h"

// secp256k1 field prime: p = 2^256 - 2^32 - 977
// = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
const p256_int SECP256k1_p = {{
    0xfffffc2f, 0xfffffffe, 0xffffffff, 0xffffffff,
    0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff
}};

// secp256k1 curve order:
// 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
const p256_int SECP256k1_n = {{
    0xd0364141, 0xbfd25e8c, 0xaf48a03b, 0xbaaedce6,
    0xfffffffe, 0xffffffff, 0xffffffff, 0xffffffff
}};

// b = 7
const p256_int SECP256k1_b = {{7, 0, 0, 0, 0, 0, 0, 0}};

// Generator point Gx:
// 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
const p256_int SECP256k1_Gx = {{
    0x16f81798, 0x59f2815b, 0x2dce28d9, 0x029bfcdb,
    0xce870b07, 0x55a06295, 0xf9dcbbac, 0x79be667e
}};

// Generator point Gy:
// 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
const p256_int SECP256k1_Gy = {{
    0xfb10d4b8, 0x9c47d08f, 0xa6855419, 0xfd17b448,
    0x0e1108a8, 0x5da4fbfc, 0x26a3c465, 0x483ada77
}};
