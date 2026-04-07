#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "qosign_record.h"
#include "keccak256.h"
#include "util.h"

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) do { printf("  %-55s ", name); } while(0)
#define PASS() do { printf("[PASS]\n"); tests_passed++; } while(0)
#define FAIL(msg) do { printf("[FAIL] %s\n", msg); tests_failed++; } while(0)

// ========== Version Encoding ==========

static void test_version_encode(void) {
    printf("=== Version Encoding ===\n");

    {
        TEST("Encode 0.0.0");
        uint64_t v = qosign_version_encode(0, 0, 0);
        if (v == 0) PASS(); else FAIL("expected 0");
    }

    {
        TEST("Encode 1.2.3");
        uint64_t v = qosign_version_encode(1, 2, 3);
        // (1 << 40) | (2 << 20) | 3 = 0x10000200003
        if (v == 0x10000200003ULL) PASS(); else FAIL("wrong value");
    }

    {
        TEST("Encode max values (16777215.1048575.1048575)");
        uint64_t v = qosign_version_encode(0xFFFFFF, 0xFFFFF, 0xFFFFF);
        // (0xFFFFFF << 40) | (0xFFFFF << 20) | 0xFFFFF = 0xFFFFFFFFFFFFFFFF
        if (v == 0xFFFFFFFFFFFFFFFFULL) PASS(); else FAIL("wrong value");
    }

    {
        TEST("Encode with major overflow returns 0");
        uint64_t v = qosign_version_encode(0x1000000, 0, 0);
        if (v == 0) PASS(); else FAIL("should return 0");
    }

    {
        TEST("Encode with minor overflow returns 0");
        uint64_t v = qosign_version_encode(0, 0x100000, 0);
        if (v == 0) PASS(); else FAIL("should return 0");
    }

    {
        TEST("Encode with patch overflow returns 0");
        uint64_t v = qosign_version_encode(0, 0, 0x100000);
        if (v == 0) PASS(); else FAIL("should return 0");
    }
}

// ========== Version Decode ==========

static void test_version_decode(void) {
    printf("\n=== Version Decode ===\n");

    {
        TEST("Decode round-trip 1.2.3");
        uint64_t v = qosign_version_encode(1, 2, 3);
        uint32_t maj, min, pat;
        int rc = qosign_version_decode(v, &maj, &min, &pat);
        if (rc != 0) { FAIL("decode failed"); return; }
        if (maj == 1 && min == 2 && pat == 3) PASS(); else FAIL("wrong components");
    }

    {
        TEST("Decode round-trip max values");
        uint64_t v = qosign_version_encode(0xFFFFFF, 0xFFFFF, 0xFFFFF);
        uint32_t maj, min, pat;
        int rc = qosign_version_decode(v, &maj, &min, &pat);
        if (rc != 0) { FAIL("decode failed"); return; }
        if (maj == 0xFFFFFF && min == 0xFFFFF && pat == 0xFFFFF) PASS();
        else FAIL("wrong components");
    }

    {
        TEST("Decode null pointer returns -1");
        int rc = qosign_version_decode(123, NULL, NULL, NULL);
        if (rc == -1) PASS(); else FAIL("should return -1");
    }
}

// ========== Version String Parsing ==========

static void test_version_from_string(void) {
    printf("\n=== Version String Parsing ===\n");

    {
        TEST("Parse \"1.2.3\"");
        uint64_t v;
        int rc = qosign_version_from_string("1.2.3", &v);
        if (rc != 0) { FAIL("parse failed"); return; }
        if (v == qosign_version_encode(1, 2, 3)) PASS(); else FAIL("wrong value");
    }

    {
        TEST("Parse \"0.0.0\"");
        uint64_t v;
        int rc = qosign_version_from_string("0.0.0", &v);
        if (rc != 0) { FAIL("parse failed"); return; }
        if (v == 0) PASS(); else FAIL("wrong value");
    }

    {
        TEST("Parse \"16777215.1048575.1048575\" (max)");
        uint64_t v;
        int rc = qosign_version_from_string("16777215.1048575.1048575", &v);
        if (rc != 0) { FAIL("parse failed"); return; }
        if (v == 0xFFFFFFFFFFFFFFFFULL) PASS(); else FAIL("wrong value");
    }

    {
        TEST("Missing dot returns -1");
        uint64_t v;
        int rc = qosign_version_from_string("1.2", &v);
        if (rc == -1) PASS(); else FAIL("should fail");
    }

    {
        TEST("Extra dot returns -1");
        uint64_t v;
        int rc = qosign_version_from_string("1.2.3.4", &v);
        if (rc == -1) PASS(); else FAIL("should fail");
    }

    {
        TEST("Letters in version returns -1");
        uint64_t v;
        int rc = qosign_version_from_string("1.2.abc", &v);
        if (rc == -1) PASS(); else FAIL("should fail");
    }

    {
        TEST("Major overflow returns -1");
        uint64_t v;
        int rc = qosign_version_from_string("16777216.0.0", &v);  /* 2^24 */
        if (rc == -1) PASS(); else FAIL("should fail");
    }
}

// ========== Version To String ==========

static void test_version_to_string(void) {
    printf("\n=== Version To String ===\n");

    {
        TEST("Format 1.2.3");
        uint64_t v = qosign_version_encode(1, 2, 3);
        char buf[32];
        int rc = qosign_version_to_string(v, buf, sizeof(buf));
        if (rc != 0) { FAIL("format failed"); return; }
        if (strcmp(buf, "1.2.3") == 0) PASS(); else FAIL(buf);
    }

    {
        TEST("Round-trip string -> encode -> string");
        uint64_t v;
        qosign_version_from_string("10.200.3000", &v);
        char buf[32];
        int rc = qosign_version_to_string(v, buf, sizeof(buf));
        if (rc != 0) { FAIL("format failed"); return; }
        if (strcmp(buf, "10.200.3000") == 0) PASS(); else FAIL(buf);
    }

    {
        TEST("Buffer too small returns -1");
        uint64_t v = qosign_version_encode(1, 2, 3);
        char buf[3];  /* too small for "1.2.3" */
        int rc = qosign_version_to_string(v, buf, sizeof(buf));
        if (rc == -1) PASS(); else FAIL("should fail");
    }
}

// ========== Record Hash ==========

static void test_record_hash(void) {
    printf("\n=== Record Hash ===\n");

    {
        TEST("All-zeros input produces valid hash");
        uint8_t pid[16], ch[32], mr[32], hash[32];
        memset(pid, 0, 16);
        memset(ch, 0, 32);
        memset(mr, 0, 32);
        int rc = qosign_compute_record_hash(pid, ch, mr, 0, hash);
        if (rc != 0) { FAIL("should succeed"); return; }
        /* Verify against one-shot keccak256 of 88 zero bytes */
        uint8_t expected[32];
        uint8_t zeros[88];
        memset(zeros, 0, 88);
        keccak256(zeros, 88, expected);
        if (memcmp(hash, expected, 32) == 0) PASS(); else FAIL("hash mismatch");
    }

    {
        TEST("Known input matches manual keccak256");
        /* Construct the 88-byte preimage manually and compare */
        uint8_t pid[16], ch[32], mr[32];
        memset(pid, 0xAA, 16);
        memset(ch, 0xBB, 32);
        memset(mr, 0xCC, 32);
        uint64_t version = qosign_version_encode(1, 2, 3);

        uint8_t hash[32];
        int rc = qosign_compute_record_hash(pid, ch, mr, version, hash);
        if (rc != 0) { FAIL("should succeed"); return; }

        /* Build expected preimage manually */
        uint8_t preimage[88];
        memset(preimage, 0xAA, 16);
        memset(preimage + 16, 0xBB, 32);
        memset(preimage + 48, 0xCC, 32);
        /* version = 0x10000200003 in big-endian */
        preimage[80] = 0x00;
        preimage[81] = 0x00;
        preimage[82] = 0x01;  /* major=1 at bit 40 */
        preimage[83] = 0x00;
        preimage[84] = 0x00;
        preimage[85] = 0x20;  /* minor=2 at bit 20: 2<<20 = 0x200000, byte[85]=0x20 */
        preimage[86] = 0x00;
        preimage[87] = 0x03;  /* patch=3 */

        uint8_t expected[32];
        keccak256(preimage, 88, expected);
        if (memcmp(hash, expected, 32) == 0) PASS(); else FAIL("hash mismatch");
    }

    {
        TEST("Version byte order is big-endian");
        uint8_t pid[16], ch[32], mr[32], hash1[32], hash2[32];
        memset(pid, 0, 16);
        memset(ch, 0, 32);
        memset(mr, 0, 32);

        /* version 1.0.0 = 0x10000000000 */
        qosign_compute_record_hash(pid, ch, mr, qosign_version_encode(1, 0, 0), hash1);
        /* version 0.0.1 = 0x1 */
        qosign_compute_record_hash(pid, ch, mr, qosign_version_encode(0, 0, 1), hash2);

        /* They should differ */
        if (memcmp(hash1, hash2, 32) != 0) PASS(); else FAIL("hashes should differ");
    }

    {
        TEST("Null pointers return -1");
        uint8_t hash[32];
        int rc = qosign_compute_record_hash(NULL, NULL, NULL, 0, hash);
        if (rc == -1) PASS(); else FAIL("should return -1");
    }
}

// ========== Integration ==========

static void test_integration(void) {
    printf("\n=== Integration ===\n");

    {
        TEST("String parse -> encode -> hash end-to-end");
        uint64_t version;
        int rc = qosign_version_from_string("2.5.10", &version);
        if (rc != 0) { FAIL("parse failed"); return; }

        uint8_t pid[16], ch[32], mr[32], hash[32];
        memset(pid, 0x11, 16);
        memset(ch, 0x22, 32);
        memset(mr, 0x33, 32);

        rc = qosign_compute_record_hash(pid, ch, mr, version, hash);
        if (rc != 0) { FAIL("hash failed"); return; }

        /* Verify round-trip: decode version back */
        uint32_t maj, min, pat;
        qosign_version_decode(version, &maj, &min, &pat);
        if (maj != 2 || min != 5 || pat != 10) { FAIL("decode mismatch"); return; }

        /* Hash should be non-zero */
        uint8_t zero[32];
        memset(zero, 0, 32);
        if (memcmp(hash, zero, 32) != 0) PASS(); else FAIL("hash is all zeros");
    }

    {
        TEST("Same inputs always produce same hash");
        uint8_t pid[16], ch[32], mr[32], hash1[32], hash2[32];
        memset(pid, 0x42, 16);
        memset(ch, 0x43, 32);
        memset(mr, 0x44, 32);
        uint64_t v = qosign_version_encode(3, 14, 159);

        qosign_compute_record_hash(pid, ch, mr, v, hash1);
        qosign_compute_record_hash(pid, ch, mr, v, hash2);
        if (memcmp(hash1, hash2, 32) == 0) PASS(); else FAIL("hashes should match");
    }
}

// ========== Main ==========

int main(void) {
    printf("Qosign-C P2 Tests\n");
    printf("==============\n\n");

    test_version_encode();
    test_version_decode();
    test_version_from_string();
    test_version_to_string();
    test_record_hash();
    test_integration();

    printf("\n==============\n");
    printf("Results: %d passed, %d failed\n", tests_passed, tests_failed);

    return tests_failed > 0 ? 1 : 0;
}
