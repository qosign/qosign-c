#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "util.h"
#include "keccak256.h"
#include "qosign_core.h"
#include "qosign_json.h"
#include "qosign_verify.h"
#include "ed25519.h"
#include "libmincrypt/p256.h"
#include "libmincrypt/sha256.h"
#include "libsecp256k1/secp256k1.h"
#include "libsecp256k1/secp256k1_ecdsa.h"
#include "secp256r1_verify.h"

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) do { printf("  %-55s ", name); } while(0)
#define PASS() do { printf("[PASS]\n"); tests_passed++; } while(0)
#define FAIL(msg) do { printf("[FAIL] %s\n", msg); tests_failed++; } while(0)

// ========== Helpers ==========

// Deterministic ed25519 keypair from a 32-byte seed
static void make_ed25519_keypair(const uint8_t seed[32],
                                 uint8_t pubkey[32],
                                 uint8_t privkey[64]) {
    ed25519_create_keypair(pubkey, privkey, seed);
}

// Hex-encode a 32-byte pubkey into a 64-char hex string (no prefix)
static void pubkey_to_hex(const uint8_t pubkey[32], char hex[65]) {
    hex_encode(pubkey, 32, hex, 65);
}

// ========== JSON IdentityScript Parsing ==========

static void test_json_parse_script(void) {
    printf("=== JSON IdentityScript Parsing ===\n");

    {
        TEST("Parse single key node");
        const char *json =
            "{\"type\":\"key\",\"id\":\"k1\","
            "\"signer\":{\"id\":\"alice\",\"algorithm\":\"ED25519\","
            "\"publicKeyHex\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\","
            "\"name\":\"Alice\",\"email\":null}}";
        qosign_script_node_t *node = NULL;
        int rc = qosign_json_parse_script(json, strlen(json), &node);
        if (rc != QOSIGN_JSON_OK || !node) { FAIL("parse failed"); return; }
        if (node->type != SCRIPT_NODE_KEY) { FAIL("wrong type"); qosign_script_node_free(node); return; }
        if (strcmp(node->id, "k1") != 0) { FAIL("wrong id"); qosign_script_node_free(node); return; }
        if (strcmp(node->data.key.signer.id, "alice") != 0) { FAIL("wrong signer id"); qosign_script_node_free(node); return; }
        if (node->data.key.signer.algorithm != SIG_ALGO_ED25519) { FAIL("wrong algo"); qosign_script_node_free(node); return; }
        if (node->data.key.signer.public_key_len != 32) { FAIL("wrong key len"); qosign_script_node_free(node); return; }
        if (strcmp(node->data.key.signer.name, "Alice") != 0) { FAIL("wrong name"); qosign_script_node_free(node); return; }
        PASS();
        qosign_script_node_free(node);
    }

    {
        TEST("Parse key node with 'publicKey' field (alias)");
        const char *json =
            "{\"type\":\"key\",\"id\":\"k1\","
            "\"signer\":{\"id\":\"alice\",\"algorithm\":\"ED25519\","
            "\"publicKey\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\","
            "\"name\":\"Alice\",\"email\":null}}";
        qosign_script_node_t *node = NULL;
        int rc = qosign_json_parse_script(json, strlen(json), &node);
        if (rc != QOSIGN_JSON_OK || !node) { FAIL("parse failed"); return; }
        if (node->data.key.signer.public_key_len != 32) { FAIL("wrong key len"); qosign_script_node_free(node); return; }
        PASS();
        qosign_script_node_free(node);
    }

    {
        TEST("Parse quorum node with 2 key children");
        const char *json =
            "{\"type\":\"quorum\",\"id\":\"root\",\"threshold\":2,\"children\":["
            "{\"type\":\"key\",\"id\":\"k1\","
            "\"signer\":{\"id\":\"alice\",\"algorithm\":\"ED25519\","
            "\"publicKeyHex\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\","
            "\"name\":\"Alice\",\"email\":null}},"
            "{\"type\":\"key\",\"id\":\"k2\","
            "\"signer\":{\"id\":\"bob\",\"algorithm\":\"SECP256K1\","
            "\"publicKeyHex\":\"02abababababababababababababababababababababababababababababababab\","
            "\"name\":\"Bob\",\"email\":null}}"
            "]}";
        qosign_script_node_t *node = NULL;
        int rc = qosign_json_parse_script(json, strlen(json), &node);
        if (rc != QOSIGN_JSON_OK || !node) { FAIL("parse failed"); return; }
        if (node->type != SCRIPT_NODE_QUORUM) { FAIL("wrong type"); qosign_script_node_free(node); return; }
        if (node->data.quorum.threshold != 2) { FAIL("wrong threshold"); qosign_script_node_free(node); return; }
        if (node->data.quorum.children_count != 2) { FAIL("wrong count"); qosign_script_node_free(node); return; }
        if (node->data.quorum.children[0]->type != SCRIPT_NODE_KEY) { FAIL("child0 type"); qosign_script_node_free(node); return; }
        if (strcmp(node->data.quorum.children[0]->data.key.signer.id, "alice") != 0) { FAIL("child0 signer"); qosign_script_node_free(node); return; }
        if (strcmp(node->data.quorum.children[1]->data.key.signer.id, "bob") != 0) { FAIL("child1 signer"); qosign_script_node_free(node); return; }
        PASS();
        qosign_script_node_free(node);
    }

    {
        TEST("Parse nested quorum tree");
        const char *json =
            "{\"type\":\"quorum\",\"id\":\"root\",\"threshold\":1,\"children\":["
            "{\"type\":\"key\",\"id\":\"k1\","
            "\"signer\":{\"id\":\"alice\",\"algorithm\":\"ED25519\","
            "\"publicKeyHex\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\","
            "\"name\":\"Alice\",\"email\":null}},"
            "{\"type\":\"quorum\",\"id\":\"sub\",\"threshold\":2,\"children\":["
            "{\"type\":\"key\",\"id\":\"k2\","
            "\"signer\":{\"id\":\"bob\",\"algorithm\":\"ED25519\","
            "\"publicKeyHex\":\"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\","
            "\"name\":\"Bob\",\"email\":null}},"
            "{\"type\":\"key\",\"id\":\"k3\","
            "\"signer\":{\"id\":\"carol\",\"algorithm\":\"ED25519\","
            "\"publicKeyHex\":\"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\","
            "\"name\":\"Carol\",\"email\":null}}"
            "]}"
            "]}";
        qosign_script_node_t *node = NULL;
        int rc = qosign_json_parse_script(json, strlen(json), &node);
        if (rc != QOSIGN_JSON_OK || !node) { FAIL("parse failed"); return; }
        if (node->data.quorum.children_count != 2) { FAIL("root children"); qosign_script_node_free(node); return; }
        qosign_script_node_t *sub = node->data.quorum.children[1];
        if (sub->type != SCRIPT_NODE_QUORUM) { FAIL("sub type"); qosign_script_node_free(node); return; }
        if (sub->data.quorum.threshold != 2) { FAIL("sub threshold"); qosign_script_node_free(node); return; }
        if (sub->data.quorum.children_count != 2) { FAIL("sub children"); qosign_script_node_free(node); return; }
        PASS();
        qosign_script_node_free(node);
    }

    {
        TEST("Invalid JSON returns error");
        const char *json = "{{{invalid";
        qosign_script_node_t *node = NULL;
        int rc = qosign_json_parse_script(json, strlen(json), &node);
        if (rc < 0 && !node) PASS(); else FAIL("should fail");
        qosign_script_node_free(node);
    }

    {
        TEST("Missing type field returns error");
        const char *json = "{\"id\":\"k1\",\"signer\":{\"id\":\"a\",\"algorithm\":\"ED25519\","
            "\"publicKeyHex\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"}}";
        qosign_script_node_t *node = NULL;
        int rc = qosign_json_parse_script(json, strlen(json), &node);
        if (rc < 0) PASS(); else FAIL("should fail");
        qosign_script_node_free(node);
    }
}

// ========== JSON Signature List Parsing ==========

static void test_json_parse_signatures(void) {
    printf("\n=== JSON Signature List Parsing ===\n");

    {
        TEST("Parse 2 signatures");
        const char *json =
            "[{\"signerId\":\"alice\","
            "\"signatureHex\":\"0xaabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccdd\"},"
            "{\"signerId\":\"bob\","
            "\"signatureHex\":\"11223344112233441122334411223344112233441122334411223344112233441122334411223344112233441122334411223344112233441122334411223344\"}]";
        qosign_signer_signature_t *sigs = NULL;
        size_t count = 0;
        int rc = qosign_json_parse_signatures(json, strlen(json), &sigs, &count);
        if (rc != QOSIGN_JSON_OK) { FAIL("parse failed"); return; }
        if (count != 2) { FAIL("wrong count"); free(sigs); return; }
        if (strcmp(sigs[0].signer_id, "alice") != 0) { FAIL("wrong id 0"); free(sigs); return; }
        if (strcmp(sigs[1].signer_id, "bob") != 0) { FAIL("wrong id 1"); free(sigs); return; }
        if (sigs[0].signature[0] != 0xaa) { FAIL("wrong sig byte"); free(sigs); return; }
        PASS();
        free(sigs);
    }

    {
        TEST("Empty array returns 0 count");
        const char *json = "[]";
        qosign_signer_signature_t *sigs = NULL;
        size_t count = 99;
        int rc = qosign_json_parse_signatures(json, strlen(json), &sigs, &count);
        if (rc == QOSIGN_JSON_OK && count == 0 && sigs == NULL) PASS(); else FAIL("should be empty");
    }
}

// ========== Signature Verification Dispatch ==========

static void test_signature_dispatch(void) {
    printf("\n=== Signature Verification Dispatch ===\n");

    // Generate a deterministic ed25519 keypair
    uint8_t seed[32];
    memset(seed, 0x42, 32);
    uint8_t pubkey[32], privkey[64];
    make_ed25519_keypair(seed, pubkey, privkey);

    {
        TEST("Ed25519 valid via dispatch");
        const uint8_t msg[] = "hello surf";
        uint8_t sig[64];
        ed25519_sign(sig, msg, sizeof(msg) - 1, pubkey, privkey);
        int ok = qosign_verify_signature(SIG_ALGO_ED25519,
                                       pubkey, 32,
                                       msg, sizeof(msg) - 1, sig);
        if (ok) PASS(); else FAIL("should verify");
    }

    {
        TEST("Ed25519 invalid signature via dispatch");
        const uint8_t msg[] = "hello surf";
        uint8_t sig[64];
        memset(sig, 0, 64);
        int ok = qosign_verify_signature(SIG_ALGO_ED25519,
                                       pubkey, 32,
                                       msg, sizeof(msg) - 1, sig);
        if (!ok) PASS(); else FAIL("should fail");
    }

    {
        TEST("SECP256K1 valid via dispatch");
        // Crafted vector: privkey=1 (pubkey=G), nonce_k=1, msg="" (empty)
        // qosign_verify_signature hashes with keccak256 internally:
        // z = keccak256("") = c5d24601...
        // r = Gx mod n
        // s = k^(-1) * (z + r*d) mod n = 1*(z+r) mod n (since k=1, d=1)

        p256_int r_int, s_int, z_int, sum, maybe;
        p256_mod(&SECP256k1_n, &SECP256k1_Gx, &r_int);  // r = Gx mod n

        // z = keccak256("")
        uint8_t msg_hash[32];
        keccak256((const uint8_t *)"", 0, msg_hash);
        p256_from_bin(msg_hash, &z_int);

        // s = (z + r) mod n, handling 256-bit overflow
        int carry = p256_add(&z_int, &r_int, &sum);
        int borrow = p256_sub(&sum, &SECP256k1_n, &maybe);
        if (carry || borrow == 0) {
            s_int = maybe;  // sum >= n, so s = sum - n
        } else {
            s_int = sum;    // sum < n
        }

        // Build compressed pubkey for G
        uint8_t compressed_pk[33];
        uint8_t gx_bytes[32];
        p256_to_bin(&SECP256k1_Gx, gx_bytes);
        compressed_pk[0] = p256_is_even(&SECP256k1_Gy) ? 0x02 : 0x03;
        memcpy(compressed_pk + 1, gx_bytes, 32);

        // Build 64-byte signature r||s
        uint8_t sig[64];
        p256_to_bin(&r_int, sig);
        p256_to_bin(&s_int, sig + 32);

        int ok = qosign_verify_signature(SIG_ALGO_SECP256K1,
                                       compressed_pk, 33,
                                       (const uint8_t *)"", 0, sig);
        if (ok) PASS(); else FAIL("should verify");
    }

    {
        TEST("SECP256R1 valid via dispatch");
        // Test vector: privkey = c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721
        // message = "hello p256", SHA-256 hashed internally by dispatch
        // Compressed pubkey (03 prefix)
        const uint8_t pk[] = {
            0x03,
            0x60,0xfe,0xd4,0xba,0x25,0x5a,0x9d,0x31,
            0xc9,0x61,0xeb,0x74,0xc6,0x35,0x6d,0x68,
            0xc0,0x49,0xb8,0x92,0x3b,0x61,0xfa,0x6c,
            0xe6,0x69,0x62,0x2e,0x60,0xf2,0x9f,0xb6
        };
        const uint8_t sig[] = {
            0x2b,0x42,0xf5,0x76,0xd0,0x7f,0x41,0x65,
            0xff,0x65,0xd1,0xf3,0xb1,0x50,0x0f,0x81,
            0xe4,0x4c,0x31,0x6f,0x1f,0x0b,0x3e,0xf5,
            0x73,0x25,0xb6,0x9a,0xca,0x46,0x10,0x4f,
            0xcb,0x54,0xe1,0x6b,0xb9,0xbf,0x68,0xfc,
            0xd9,0xa2,0xc1,0x74,0xe8,0xb6,0x0e,0xc2,
            0xe2,0x64,0xe9,0x69,0x41,0xa3,0x68,0xb6,
            0x05,0xde,0x0f,0xab,0xa0,0xb7,0x00,0x33
        };
        const uint8_t msg[] = "hello p256";
        int ok = qosign_verify_signature(SIG_ALGO_SECP256R1,
                                       pk, 33,
                                       msg, sizeof(msg) - 1, sig);
        if (ok) PASS(); else FAIL("should verify");
    }

    {
        TEST("SECP256R1 invalid signature via dispatch");
        const uint8_t pk[] = {
            0x03,
            0x60,0xfe,0xd4,0xba,0x25,0x5a,0x9d,0x31,
            0xc9,0x61,0xeb,0x74,0xc6,0x35,0x6d,0x68,
            0xc0,0x49,0xb8,0x92,0x3b,0x61,0xfa,0x6c,
            0xe6,0x69,0x62,0x2e,0x60,0xf2,0x9f,0xb6
        };
        uint8_t bad_sig[64];
        memset(bad_sig, 0xFF, 64);
        const uint8_t msg[] = "hello p256";
        int ok = qosign_verify_signature(SIG_ALGO_SECP256R1,
                                       pk, 33,
                                       msg, sizeof(msg) - 1, bad_sig);
        if (!ok) PASS(); else FAIL("should fail");
    }
}

// ========== Signing Message Construction ==========

static void test_signing_message(void) {
    printf("\n=== Signing Message Construction ===\n");

    {
        TEST("Basic signing message construction");
        uint8_t hash[32];
        memset(hash, 0xAA, 32);
        uint8_t buf[256];
        size_t len = 0;
        int rc = qosign_create_signing_message("com.example.app", "1.2.3", hash,
                                             NULL, buf, sizeof(buf), &len);
        if (rc != 0) { FAIL("should succeed"); return; }
        // Expected: "com.example.app" (15) + "1.2.3" (5) + 32 bytes hash = 52
        if (len != 52) { FAIL("wrong length"); return; }
        if (memcmp(buf, "com.example.app", 15) != 0) { FAIL("wrong package_id"); return; }
        if (memcmp(buf + 15, "1.2.3", 5) != 0) { FAIL("wrong version"); return; }
        if (memcmp(buf + 20, hash, 32) != 0) { FAIL("wrong hash"); return; }
        PASS();
    }

    {
        TEST("Buffer too small returns -1");
        uint8_t hash[32];
        memset(hash, 0, 32);
        uint8_t buf[10];
        size_t len = 0;
        int rc = qosign_create_signing_message("com.example.app", "1.2.3", hash,
                                             NULL, buf, sizeof(buf), &len);
        if (rc == -1) PASS(); else FAIL("should fail");
    }

    {
        TEST("Null parameters return -1");
        uint8_t buf[256];
        size_t len = 0;
        int rc = qosign_create_signing_message(NULL, "1.0", NULL, NULL, buf, sizeof(buf), &len);
        if (rc == -1) PASS(); else FAIL("should fail");
    }

    {
        TEST("Signing message with SBOM hash binding");
        uint8_t hash[32], sbom[32];
        memset(hash, 0xAA, 32);
        memset(sbom, 0xBB, 32);
        uint8_t buf[256];
        size_t len = 0;
        int rc = qosign_create_signing_message("pkg", "1.0.0", hash,
                                             sbom, buf, sizeof(buf), &len);
        if (rc != 0) { FAIL("should succeed"); return; }
        // Expected: "pkg" (3) + "1.0.0" (5) + 32 + 32 = 72
        if (len != 72) { FAIL("wrong length"); return; }
        if (memcmp(buf + 8 + 32, sbom, 32) != 0) { FAIL("wrong sbom hash"); return; }
        PASS();
    }

    {
        TEST("Signing message without SBOM (sbom_hash=NULL)");
        uint8_t hash[32];
        memset(hash, 0xCC, 32);
        uint8_t buf[256];
        size_t len = 0;
        int rc = qosign_create_signing_message("pkg", "1.0.0", hash,
                                             NULL, buf, sizeof(buf), &len);
        if (rc != 0) { FAIL("should succeed"); return; }
        // Expected: "pkg" (3) + "1.0.0" (5) + 32 = 40
        if (len != 40) { FAIL("wrong length"); return; }
        PASS();
    }
}

// ========== Full IdentityScript Verification (Integration) ==========

static void test_script_verification(void) {
    printf("\n=== IdentityScript Verification ===\n");

    // Generate 3 deterministic ed25519 keypairs
    uint8_t seed1[32], seed2[32], seed3[32];
    memset(seed1, 0x01, 32);
    memset(seed2, 0x02, 32);
    memset(seed3, 0x03, 32);

    uint8_t pub1[32], priv1[64];
    uint8_t pub2[32], priv2[64];
    uint8_t pub3[32], priv3[64];
    make_ed25519_keypair(seed1, pub1, priv1);
    make_ed25519_keypair(seed2, pub2, priv2);
    make_ed25519_keypair(seed3, pub3, priv3);

    char hex1[65], hex2[65], hex3[65];
    pubkey_to_hex(pub1, hex1);
    pubkey_to_hex(pub2, hex2);
    pubkey_to_hex(pub3, hex3);

    const uint8_t msg[] = "test message for verification";
    size_t msg_len = sizeof(msg) - 1;

    // Sign with each key
    uint8_t sig1[64], sig2[64], sig3[64];
    ed25519_sign(sig1, msg, msg_len, pub1, priv1);
    ed25519_sign(sig2, msg, msg_len, pub2, priv2);
    ed25519_sign(sig3, msg, msg_len, pub3, priv3);

    {
        TEST("Single ed25519 signer, valid signature");
        qosign_signer_t signer;
        qosign_signer_init(&signer, "alice", SIG_ALGO_ED25519, hex1, "Alice", NULL);
        qosign_script_node_t *root = qosign_key_node_create("k1", &signer);

        qosign_signer_signature_t sigs[1];
        strncpy(sigs[0].signer_id, "alice", sizeof(sigs[0].signer_id));
        memcpy(sigs[0].signature, sig1, 64);

        int ok = qosign_verify_script(root, msg, msg_len, sigs, 1);
        if (ok) PASS(); else FAIL("should pass");
        qosign_script_node_free(root);
    }

    {
        TEST("2-of-3 quorum, 2 valid signatures → passes");
        qosign_signer_t s1, s2, s3;
        qosign_signer_init(&s1, "alice", SIG_ALGO_ED25519, hex1, "Alice", NULL);
        qosign_signer_init(&s2, "bob", SIG_ALGO_ED25519, hex2, "Bob", NULL);
        qosign_signer_init(&s3, "carol", SIG_ALGO_ED25519, hex3, "Carol", NULL);

        qosign_script_node_t *k1 = qosign_key_node_create("k1", &s1);
        qosign_script_node_t *k2 = qosign_key_node_create("k2", &s2);
        qosign_script_node_t *k3 = qosign_key_node_create("k3", &s3);
        qosign_script_node_t *root = qosign_quorum_node_create("root", 2, 3);
        qosign_quorum_node_set_child(root, 0, k1);
        qosign_quorum_node_set_child(root, 1, k2);
        qosign_quorum_node_set_child(root, 2, k3);

        qosign_signer_signature_t sigs[2];
        strncpy(sigs[0].signer_id, "alice", sizeof(sigs[0].signer_id));
        memcpy(sigs[0].signature, sig1, 64);
        strncpy(sigs[1].signer_id, "bob", sizeof(sigs[1].signer_id));
        memcpy(sigs[1].signature, sig2, 64);

        int ok = qosign_verify_script(root, msg, msg_len, sigs, 2);
        if (ok) PASS(); else FAIL("should pass");
        qosign_script_node_free(root);
    }

    {
        TEST("2-of-3 quorum, only 1 signature → fails");
        qosign_signer_t s1, s2, s3;
        qosign_signer_init(&s1, "alice", SIG_ALGO_ED25519, hex1, "Alice", NULL);
        qosign_signer_init(&s2, "bob", SIG_ALGO_ED25519, hex2, "Bob", NULL);
        qosign_signer_init(&s3, "carol", SIG_ALGO_ED25519, hex3, "Carol", NULL);

        qosign_script_node_t *k1 = qosign_key_node_create("k1", &s1);
        qosign_script_node_t *k2 = qosign_key_node_create("k2", &s2);
        qosign_script_node_t *k3 = qosign_key_node_create("k3", &s3);
        qosign_script_node_t *root = qosign_quorum_node_create("root", 2, 3);
        qosign_quorum_node_set_child(root, 0, k1);
        qosign_quorum_node_set_child(root, 1, k2);
        qosign_quorum_node_set_child(root, 2, k3);

        qosign_signer_signature_t sigs[1];
        strncpy(sigs[0].signer_id, "alice", sizeof(sigs[0].signer_id));
        memcpy(sigs[0].signature, sig1, 64);

        int ok = qosign_verify_script(root, msg, msg_len, sigs, 1);
        if (!ok) PASS(); else FAIL("should fail");
        qosign_script_node_free(root);
    }

    {
        TEST("Nested quorum passes with correct signatures");
        // root(threshold=1) -> [key(alice), sub(threshold=2) -> [key(bob), key(carol)]]
        qosign_signer_t s1, s2, s3;
        qosign_signer_init(&s1, "alice", SIG_ALGO_ED25519, hex1, "Alice", NULL);
        qosign_signer_init(&s2, "bob", SIG_ALGO_ED25519, hex2, "Bob", NULL);
        qosign_signer_init(&s3, "carol", SIG_ALGO_ED25519, hex3, "Carol", NULL);

        qosign_script_node_t *k1 = qosign_key_node_create("k1", &s1);
        qosign_script_node_t *k2 = qosign_key_node_create("k2", &s2);
        qosign_script_node_t *k3 = qosign_key_node_create("k3", &s3);
        qosign_script_node_t *sub = qosign_quorum_node_create("sub", 2, 2);
        qosign_quorum_node_set_child(sub, 0, k2);
        qosign_quorum_node_set_child(sub, 1, k3);
        qosign_script_node_t *root = qosign_quorum_node_create("root", 1, 2);
        qosign_quorum_node_set_child(root, 0, k1);
        qosign_quorum_node_set_child(root, 1, sub);

        // Provide bob + carol signatures (satisfies sub-quorum)
        qosign_signer_signature_t sigs[2];
        strncpy(sigs[0].signer_id, "bob", sizeof(sigs[0].signer_id));
        memcpy(sigs[0].signature, sig2, 64);
        strncpy(sigs[1].signer_id, "carol", sizeof(sigs[1].signer_id));
        memcpy(sigs[1].signature, sig3, 64);

        int ok = qosign_verify_script(root, msg, msg_len, sigs, 2);
        if (ok) PASS(); else FAIL("should pass (sub-quorum satisfied)");
        qosign_script_node_free(root);
    }

    {
        TEST("Invalid signature fails verification");
        qosign_signer_t signer;
        qosign_signer_init(&signer, "alice", SIG_ALGO_ED25519, hex1, "Alice", NULL);
        qosign_script_node_t *root = qosign_key_node_create("k1", &signer);

        qosign_signer_signature_t sigs[1];
        strncpy(sigs[0].signer_id, "alice", sizeof(sigs[0].signer_id));
        memset(sigs[0].signature, 0xFF, 64);  // garbage signature

        int ok = qosign_verify_script(root, msg, msg_len, sigs, 1);
        if (!ok) PASS(); else FAIL("should fail");
        qosign_script_node_free(root);
    }

    {
        TEST("Unknown signer ID fails verification");
        qosign_signer_t signer;
        qosign_signer_init(&signer, "alice", SIG_ALGO_ED25519, hex1, "Alice", NULL);
        qosign_script_node_t *root = qosign_key_node_create("k1", &signer);

        qosign_signer_signature_t sigs[1];
        strncpy(sigs[0].signer_id, "unknown", sizeof(sigs[0].signer_id));
        memcpy(sigs[0].signature, sig1, 64);

        int ok = qosign_verify_script(root, msg, msg_len, sigs, 1);
        if (!ok) PASS(); else FAIL("should fail");
        qosign_script_node_free(root);
    }
}

// ========== JSON Parse + Verify End-to-End ==========

static void test_end_to_end(void) {
    printf("\n=== End-to-End (JSON → Verify) ===\n");

    // Generate deterministic ed25519 keypair
    uint8_t seed[32];
    memset(seed, 0x42, 32);
    uint8_t pubkey[32], privkey[64];
    make_ed25519_keypair(seed, pubkey, privkey);

    char hex_pk[65];
    pubkey_to_hex(pubkey, hex_pk);

    // Build JSON IdentityScript with this real public key
    char script_json[512];
    snprintf(script_json, sizeof(script_json),
        "{\"type\":\"key\",\"id\":\"k1\","
        "\"signer\":{\"id\":\"alice\",\"algorithm\":\"ED25519\","
        "\"publicKeyHex\":\"%s\",\"name\":\"Alice\",\"email\":null}}",
        hex_pk);

    // Build message and sign it
    const uint8_t msg[] = "end to end test message";
    size_t msg_len = sizeof(msg) - 1;
    uint8_t sig_bytes[64];
    ed25519_sign(sig_bytes, msg, msg_len, pubkey, privkey);

    // Build signature hex (128 chars + possible prefix)
    char sig_hex[131];
    sig_hex[0] = '0';
    sig_hex[1] = 'x';
    hex_encode(sig_bytes, 64, sig_hex + 2, 129);

    // Build signatures JSON
    char sigs_json[512];
    snprintf(sigs_json, sizeof(sigs_json),
        "[{\"signerId\":\"alice\",\"signatureHex\":\"%s\"}]", sig_hex);

    {
        TEST("JSON parse script + parse sigs + verify (capstone)");

        qosign_script_node_t *root = NULL;
        int rc = qosign_json_parse_script(script_json, strlen(script_json), &root);
        if (rc != QOSIGN_JSON_OK || !root) { FAIL("script parse failed"); return; }

        qosign_signer_signature_t *sigs = NULL;
        size_t sig_count = 0;
        rc = qosign_json_parse_signatures(sigs_json, strlen(sigs_json), &sigs, &sig_count);
        if (rc != QOSIGN_JSON_OK || sig_count != 1) {
            FAIL("sig parse failed");
            qosign_script_node_free(root);
            free(sigs);
            return;
        }

        int ok = qosign_verify_script(root, msg, msg_len, sigs, sig_count);
        if (ok) PASS(); else FAIL("verification should pass");

        qosign_script_node_free(root);
        free(sigs);
    }

    {
        TEST("JSON parse + verify with wrong message fails");

        qosign_script_node_t *root = NULL;
        qosign_json_parse_script(script_json, strlen(script_json), &root);

        qosign_signer_signature_t *sigs = NULL;
        size_t sig_count = 0;
        qosign_json_parse_signatures(sigs_json, strlen(sigs_json), &sigs, &sig_count);

        const uint8_t wrong_msg[] = "wrong message";
        int ok = qosign_verify_script(root, wrong_msg, sizeof(wrong_msg) - 1,
                                    sigs, sig_count);
        if (!ok) PASS(); else FAIL("should fail with wrong message");

        qosign_script_node_free(root);
        free(sigs);
    }

    {
        TEST("JSON parse + signing message + verify end-to-end");

        // Construct a signing message, sign it, verify via script
        uint8_t content_hash[32];
        memset(content_hash, 0xBB, 32);
        uint8_t signing_msg[256];
        size_t signing_msg_len = 0;
        int rc = qosign_create_signing_message("com.example", "2.0.0",
                                             content_hash, NULL,
                                             signing_msg, sizeof(signing_msg),
                                             &signing_msg_len);
        if (rc != 0) { FAIL("signing msg failed"); return; }

        // Sign the signing message
        uint8_t sm_sig[64];
        ed25519_sign(sm_sig, signing_msg, signing_msg_len, pubkey, privkey);

        // Build IdentityScript tree
        qosign_signer_t signer;
        qosign_signer_init(&signer, "alice", SIG_ALGO_ED25519, hex_pk, "Alice", NULL);
        qosign_script_node_t *root = qosign_key_node_create("k1", &signer);

        // Build signature
        qosign_signer_signature_t sm_sigs[1];
        strncpy(sm_sigs[0].signer_id, "alice", sizeof(sm_sigs[0].signer_id));
        memcpy(sm_sigs[0].signature, sm_sig, 64);

        int ok = qosign_verify_script(root, signing_msg, signing_msg_len,
                                    sm_sigs, 1);
        if (ok) PASS(); else FAIL("signing msg verify should pass");
        qosign_script_node_free(root);
    }
}

// ========== Main ==========

int main(void) {
    printf("Qosign-C P1 Tests\n");
    printf("==============\n\n");

    test_json_parse_script();
    test_json_parse_signatures();
    test_signature_dispatch();
    test_signing_message();
    test_script_verification();
    test_end_to_end();

    printf("\n==============\n");
    printf("Results: %d passed, %d failed\n", tests_passed, tests_failed);

    return tests_failed > 0 ? 1 : 0;
}
