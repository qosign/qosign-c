#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "util.h"
#include "keccak256.h"
#include "qosign_core.h"
#include "libmincrypt/p256.h"
#include "libsecp256k1/secp256k1.h"
#include "libsecp256k1/secp256k1_ecdsa.h"

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) do { printf("  %-50s ", name); } while(0)
#define PASS() do { printf("[PASS]\n"); tests_passed++; } while(0)
#define FAIL(msg) do { printf("[FAIL] %s\n", msg); tests_failed++; } while(0)

// ========== Hex Utilities ==========

static void test_hex_encode_decode(void) {
    printf("=== Hex Utilities ===\n");

    {
        TEST("hex_encode basic");
        uint8_t data[] = {0xde, 0xad, 0xbe, 0xef};
        char out[16];
        int n = hex_encode(data, 4, out, sizeof(out));
        assert(n == 8);
        if (strcmp(out, "deadbeef") == 0) PASS(); else FAIL(out);
    }

    {
        TEST("hex_decode basic");
        uint8_t out[4];
        int n = hex_decode("deadbeef", out, sizeof(out));
        assert(n == 4);
        if (out[0]==0xde && out[1]==0xad && out[2]==0xbe && out[3]==0xef) PASS(); else FAIL("wrong bytes");
    }

    {
        TEST("hex_decode with 0x prefix");
        uint8_t out[4];
        int n = hex_decode("0xDeAdBeEf", out, sizeof(out));
        assert(n == 4);
        if (out[0]==0xde && out[1]==0xad && out[2]==0xbe && out[3]==0xef) PASS(); else FAIL("wrong bytes");
    }

    {
        TEST("hex_decode_len");
        int n = hex_decode_len("0xaabb");
        if (n == 2) PASS(); else FAIL("wrong length");
    }

    {
        TEST("hex_decode odd length returns -1");
        int n = hex_decode_len("abc");
        if (n == -1) PASS(); else FAIL("should be -1");
    }

    {
        TEST("hex_decode invalid char returns -1");
        uint8_t out[4];
        int n = hex_decode("zzzz", out, sizeof(out));
        if (n == -1) PASS(); else FAIL("should be -1");
    }

    {
        TEST("hex_encode empty");
        char out[4];
        int n = hex_encode(NULL, 0, out, 0);
        if (n == -1) PASS(); else FAIL("should be -1 for NULL");
    }

    {
        TEST("consttime_memequal equal");
        uint8_t a[] = {1,2,3,4};
        uint8_t b[] = {1,2,3,4};
        if (consttime_memequal(a, b, 4) == 1) PASS(); else FAIL("should be 1");
    }

    {
        TEST("consttime_memequal not equal");
        uint8_t a[] = {1,2,3,4};
        uint8_t b[] = {1,2,3,5};
        if (consttime_memequal(a, b, 4) == 0) PASS(); else FAIL("should be 0");
    }
}

// ========== Keccak-256 ==========

static void test_keccak256(void) {
    printf("\n=== Keccak-256 ===\n");
    uint8_t hash[32];
    char hex[65];

    {
        TEST("keccak256(\"\")");
        keccak256((const uint8_t *)"", 0, hash);
        hex_encode(hash, 32, hex, sizeof(hex));
        if (strcmp(hex, "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470") == 0)
            PASS();
        else
            FAIL(hex);
    }

    {
        TEST("keccak256(\"hello\")");
        keccak256((const uint8_t *)"hello", 5, hash);
        hex_encode(hash, 32, hex, sizeof(hex));
        if (strcmp(hex, "1c8aff950685c2ed4bc3174f3472287b56d9517b9c948127319a09a7a36deac8") == 0)
            PASS();
        else
            FAIL(hex);
    }

    {
        TEST("keccak256 streaming matches one-shot");
        keccak256_context ctx;
        uint8_t hash2[32];
        keccak256_init(&ctx);
        keccak256_update(&ctx, (const uint8_t *)"hel", 3);
        keccak256_update(&ctx, (const uint8_t *)"lo", 2);
        keccak256_final(&ctx, hash2);
        if (memcmp(hash, hash2, 32) == 0) PASS(); else FAIL("mismatch");
    }
}

// ========== p256_to_bin ==========

static void test_p256_to_bin(void) {
    printf("\n=== p256_to_bin ===\n");

    {
        TEST("p256_from_bin/p256_to_bin roundtrip");
        uint8_t input[32] = {
            0x79,0xbe,0x66,0x7e,0xf9,0xdc,0xbb,0xac,
            0x55,0xa0,0x62,0x95,0xce,0x87,0x0b,0x07,
            0x02,0x9b,0xfc,0xdb,0x2d,0xce,0x28,0xd9,
            0x59,0xf2,0x81,0x5b,0x16,0xf8,0x17,0x98
        };
        p256_int val;
        uint8_t output[32];
        p256_from_bin(input, &val);
        p256_to_bin(&val, output);
        if (memcmp(input, output, 32) == 0) PASS(); else FAIL("roundtrip mismatch");
    }
}

// ========== SECP256K1 ==========

static void test_secp256k1(void) {
    printf("\n=== SECP256K1 ===\n");

    {
        TEST("Generator point is on curve");
        if (secp256k1_is_valid_point(&SECP256k1_Gx, &SECP256k1_Gy))
            PASS();
        else
            FAIL("G not on curve");
    }

    {
        TEST("secp256k1 point decompression (02 prefix)");
        // Compress G: 02 || Gx (since Gy is even)
        uint8_t compressed[33];
        uint8_t gx_bytes[32];
        p256_int out_x, out_y;
        p256_to_bin(&SECP256k1_Gx, gx_bytes);
        compressed[0] = p256_is_even(&SECP256k1_Gy) ? 0x02 : 0x03;
        memcpy(compressed + 1, gx_bytes, 32);
        if (secp256k1_decompress_point(compressed, &out_x, &out_y) &&
            p256_cmp(&out_x, &SECP256k1_Gx) == 0 &&
            p256_cmp(&out_y, &SECP256k1_Gy) == 0)
            PASS();
        else
            FAIL("decompression mismatch");
    }

    {
        TEST("secp256k1 scalar mult: 1*G = G");
        p256_int one = P256_ONE;
        p256_int out_x, out_y;
        secp256k1_base_point_mul(&one, &out_x, &out_y);
        if (p256_cmp(&out_x, &SECP256k1_Gx) == 0 &&
            p256_cmp(&out_y, &SECP256k1_Gy) == 0)
            PASS();
        else
            FAIL("1*G != G");
    }

    {
        TEST("secp256k1 scalar mult: 2*G computation");
        // 2*G known x = 0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5
        p256_int two = {{2, 0, 0, 0, 0, 0, 0, 0}};
        p256_int out_x, out_y, expected_x;
        uint8_t exp_x_bytes[32];
        hex_decode("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
                   exp_x_bytes, 32);
        p256_from_bin(exp_x_bytes, &expected_x);
        secp256k1_base_point_mul(&two, &out_x, &out_y);
        if (p256_cmp(&out_x, &expected_x) == 0)
            PASS();
        else {
            uint8_t got[32]; char got_hex[65];
            p256_to_bin(&out_x, got);
            hex_encode(got, 32, got_hex, 65);
            FAIL(got_hex);
        }
    }
}

// ========== SECP256K1 ECDSA ==========

static void test_secp256k1_ecdsa(void) {
    printf("\n=== SECP256K1 ECDSA ===\n");

    // Test vector: we use a known private key and manually sign.
    // Private key (scalar): 1 => public key is G itself.
    // For privkey=1, pubkey = G.
    // We'll create a test by computing: sign with privkey=1 is non-trivial,
    // so instead we test with a known good vector.

    // Use a well-known test vector from Bitcoin:
    // Private key: 0x1
    // Public key (uncompressed): 04 || Gx || Gy
    // Message hash (keccak256 of something or just a 32-byte value)
    // We'll use a simple approach: test that n*G works and then use
    // a hand-crafted signature.

    // Instead, let's use a real test vector.
    // From Bitcoin's secp256k1 test:
    // privkey = 0x0000000000000000000000000000000000000000000000000000000000000001
    // pubkey = (Gx, Gy)
    // message hash = SHA-256("") but we'll just verify structure works
    // by using ECDSA verify with crafted r,s values.

    // Test: verify with known Ethereum test vector
    // We'll construct a signature where we know the answer.
    // Using: privkey k=1, message z, random nonce nonce_k
    // r = (nonce_k * G).x mod n
    // s = nonce_k^-1 * (z + r * k) mod n

    // For simplicity, let's use nonce_k = 1 (INSECURE but fine for test)
    // r = Gx mod n
    // s = 1^-1 * (z + r*1) mod n = z + r mod n
    // Message z = 0 for simplicity
    // => r = Gx mod n, s = r mod n

    {
        TEST("secp256k1 ECDSA verify (crafted vector)");
        p256_int r, s, msg;
        // r = Gx mod n
        p256_mod(&SECP256k1_n, &SECP256k1_Gx, &r);
        // msg = 0
        p256_init(&msg);
        // s = (msg + r * privkey) * nonce_k_inv mod n
        // With privkey=1, nonce_k=1: s = (0 + r*1) * 1 mod n = r
        s = r;

        int result = secp256k1_ecdsa_verify(&SECP256k1_Gx, &SECP256k1_Gy,
                                            &msg, &r, &s);
        if (result) PASS(); else FAIL("should verify");
    }

    {
        TEST("secp256k1 ECDSA verify (invalid signature)");
        p256_int r, s, msg;
        p256_mod(&SECP256k1_n, &SECP256k1_Gx, &r);
        p256_init(&msg);
        // Make s wrong
        s = r;
        p256_add_d(&s, 1, &s);

        int result = secp256k1_ecdsa_verify(&SECP256k1_Gx, &SECP256k1_Gy,
                                            &msg, &r, &s);
        if (!result) PASS(); else FAIL("should NOT verify");
    }

    {
        TEST("secp256k1 high-level verify (uncompressed key)");
        uint8_t pubkey[65];
        uint8_t msg_hash[32];
        uint8_t sig[64];
        p256_int r, s;

        // Build uncompressed pubkey: 04 || Gx || Gy
        pubkey[0] = 0x04;
        p256_to_bin(&SECP256k1_Gx, pubkey + 1);
        p256_to_bin(&SECP256k1_Gy, pubkey + 33);

        // Message = all zeros
        memset(msg_hash, 0, 32);

        // Signature: r = Gx mod n, s = r (same crafted vector as above)
        p256_mod(&SECP256k1_n, &SECP256k1_Gx, &r);
        s = r;
        p256_to_bin(&r, sig);
        p256_to_bin(&s, sig + 32);

        int result = secp256k1_verify(pubkey, 65, msg_hash, sig);
        if (result) PASS(); else FAIL("should verify");
    }

    {
        TEST("secp256k1 high-level verify (compressed key)");
        uint8_t compressed[33];
        uint8_t gx_bytes[32];
        uint8_t msg_hash[32];
        uint8_t sig[64];
        p256_int r, s;

        // Build compressed pubkey
        p256_to_bin(&SECP256k1_Gx, gx_bytes);
        compressed[0] = p256_is_even(&SECP256k1_Gy) ? 0x02 : 0x03;
        memcpy(compressed + 1, gx_bytes, 32);

        // Message = all zeros
        memset(msg_hash, 0, 32);

        // Same crafted signature
        p256_mod(&SECP256k1_n, &SECP256k1_Gx, &r);
        s = r;
        p256_to_bin(&r, sig);
        p256_to_bin(&s, sig + 32);

        int result = secp256k1_verify(compressed, 33, msg_hash, sig);
        if (result) PASS(); else FAIL("should verify");
    }
}

// ========== IdentityScript ==========

static void test_identity_script(void) {
    printf("\n=== IdentityScript ===\n");

    {
        TEST("qosign_signer_init ed25519");
        qosign_signer_t signer;
        // 32-byte ed25519 pubkey
        int rc = qosign_signer_init(&signer, "signer1", SIG_ALGO_ED25519,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "Alice", "alice@example.com");
        if (rc == 0 && signer.public_key_len == 32 && signer.algorithm == SIG_ALGO_ED25519)
            PASS();
        else
            FAIL("init failed");
    }

    {
        TEST("qosign_signer_init secp256k1 compressed (33 bytes)");
        qosign_signer_t signer;
        // 66 hex chars = 33 bytes: 02 prefix + 32 bytes x-coordinate
        int rc = qosign_signer_init(&signer, "signer2", SIG_ALGO_SECP256K1,
            "02abababababababababababababababababababababababababababababababab",
            "Bob", NULL);
        if (rc == 0 && signer.public_key_len == 33) PASS(); else FAIL("init failed");
    }

    {
        TEST("qosign_signer_init ed25519 wrong length");
        qosign_signer_t signer;
        int rc = qosign_signer_init(&signer, "bad", SIG_ALGO_ED25519,
            "0123", "X", NULL);
        if (rc == -1) PASS(); else FAIL("should fail");
    }

    {
        TEST("key node create/free");
        qosign_signer_t signer;
        qosign_signer_init(&signer, "s1", SIG_ALGO_ED25519,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "Test", NULL);
        qosign_script_node_t *node = qosign_key_node_create("key1", &signer);
        if (node && node->type == SCRIPT_NODE_KEY &&
            strcmp(node->id, "key1") == 0)
            PASS();
        else
            FAIL("create failed");
        qosign_script_node_free(node);
    }

    {
        TEST("quorum node create/set_child/free");
        qosign_signer_t s1, s2;
        qosign_signer_init(&s1, "s1", SIG_ALGO_ED25519,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "A", NULL);
        qosign_signer_init(&s2, "s2", SIG_ALGO_ED25519,
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
            "B", NULL);

        qosign_script_node_t *k1 = qosign_key_node_create("k1", &s1);
        qosign_script_node_t *k2 = qosign_key_node_create("k2", &s2);
        qosign_script_node_t *q = qosign_quorum_node_create("q1", 2, 2);

        qosign_quorum_node_set_child(q, 0, k1);
        qosign_quorum_node_set_child(q, 1, k2);

        if (q && q->type == SCRIPT_NODE_QUORUM &&
            q->data.quorum.threshold == 2 &&
            q->data.quorum.children_count == 2 &&
            q->data.quorum.children[0] == k1 &&
            q->data.quorum.children[1] == k2)
            PASS();
        else
            FAIL("quorum structure wrong");

        // Free recursively (frees k1 and k2 too)
        qosign_script_node_free(q);
    }

    {
        TEST("nested quorum tree");
        // Build: root_quorum(threshold=1) -> [key1, sub_quorum(threshold=2) -> [key2, key3]]
        qosign_signer_t s;
        qosign_signer_init(&s, "s", SIG_ALGO_ED25519,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "X", NULL);

        qosign_script_node_t *k1 = qosign_key_node_create("k1", &s);
        qosign_script_node_t *k2 = qosign_key_node_create("k2", &s);
        qosign_script_node_t *k3 = qosign_key_node_create("k3", &s);

        qosign_script_node_t *sub = qosign_quorum_node_create("sub", 2, 2);
        qosign_quorum_node_set_child(sub, 0, k2);
        qosign_quorum_node_set_child(sub, 1, k3);

        qosign_script_node_t *root = qosign_quorum_node_create("root", 1, 2);
        qosign_quorum_node_set_child(root, 0, k1);
        qosign_quorum_node_set_child(root, 1, sub);

        if (root && root->data.quorum.children[1]->type == SCRIPT_NODE_QUORUM)
            PASS();
        else
            FAIL("nested structure wrong");

        qosign_script_node_free(root);
    }
}

// ========== Main ==========

int main(void) {
    printf("Qosign-C P0 Tests\n");
    printf("==============\n\n");

    test_hex_encode_decode();
    test_keccak256();
    test_p256_to_bin();
    test_secp256k1();
    test_secp256k1_ecdsa();
    test_identity_script();

    printf("\n==============\n");
    printf("Results: %d passed, %d failed\n", tests_passed, tests_failed);

    return tests_failed > 0 ? 1 : 0;
}
