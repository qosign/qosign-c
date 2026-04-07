#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "qosign_chain.h"
#include "qosign_record.h"
#include "keccak256.h"
#include "util.h"

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) do { printf("  %-55s ", name); } while(0)
#define PASS() do { printf("[PASS]\n"); tests_passed++; } while(0)
#define FAIL(msg) do { printf("[FAIL] %s\n", msg); tests_failed++; } while(0)

/* Helper: fill a chain link with deterministic data */
static void make_link(qosign_chain_link_t *link, uint32_t index,
                      const uint8_t prev_hash[32])
{
    memset(link, 0, sizeof(*link));
    link->record_index = index;

    /* Copy previous hash */
    if (prev_hash) {
        memcpy(link->previous_record_hash, prev_hash, 32);
    }

    /* Fill content_hash and merkle_root with index-derived data */
    memset(link->content_hash, (uint8_t)(index + 0x10), 32);
    memset(link->merkle_root, (uint8_t)(index + 0x20), 32);
    link->version = qosign_version_encode(1, 0, index);
    link->identity_script_version = 1;
    link->revoked = 0;

    /* Compute record hash from link data */
    uint8_t pkg_id[16];
    memset(pkg_id, 0xAA, 16);
    qosign_compute_record_hash(pkg_id, link->content_hash, link->merkle_root,
                             link->version, link->record_hash);
}

/* Helper: build a valid 3-record chain */
static void build_valid_chain(qosign_chain_link_t chain[3])
{
    uint8_t zero[32];
    memset(zero, 0, 32);

    make_link(&chain[0], 0, zero);
    make_link(&chain[1], 1, chain[0].record_hash);
    make_link(&chain[2], 2, chain[1].record_hash);
}

// ========== Chain Verification Tests ==========

static void test_empty_chain(void)
{
    printf("=== Empty Chain ===\n");

    {
        TEST("Empty chain with no count check");
        qosign_chain_result_t r = qosign_verify_chain(NULL, 0, -1);
        if (r.valid) PASS(); else FAIL("should be valid");
    }

    {
        TEST("Empty chain with expected_count=0");
        qosign_chain_result_t r = qosign_verify_chain(NULL, 0, 0);
        if (r.valid) PASS(); else FAIL("should be valid");
    }

    {
        TEST("Empty chain with expected_count=1 fails");
        qosign_chain_result_t r = qosign_verify_chain(NULL, 0, 1);
        if (!r.valid && strcmp(r.error_message, "count mismatch") == 0)
            PASS();
        else
            FAIL("should fail with count mismatch");
    }
}

static void test_single_record_chain(void)
{
    printf("=== Single Record Chain ===\n");

    {
        TEST("Single genesis record");
        qosign_chain_link_t link;
        uint8_t zero[32];
        memset(zero, 0, 32);
        make_link(&link, 0, zero);

        qosign_chain_result_t r = qosign_verify_chain(&link, 1, -1);
        if (r.valid) PASS(); else FAIL(r.error_message);
    }

    {
        TEST("Single genesis with count check");
        qosign_chain_link_t link;
        uint8_t zero[32];
        memset(zero, 0, 32);
        make_link(&link, 0, zero);

        qosign_chain_result_t r = qosign_verify_chain(&link, 1, 1);
        if (r.valid) PASS(); else FAIL(r.error_message);
    }
}

static void test_valid_chain(void)
{
    printf("=== Valid Chain (3 records) ===\n");

    {
        TEST("Three linked records");
        qosign_chain_link_t chain[3];
        build_valid_chain(chain);

        qosign_chain_result_t r = qosign_verify_chain(chain, 3, -1);
        if (r.valid) PASS(); else FAIL(r.error_message);
    }

    {
        TEST("Three records with count check");
        qosign_chain_link_t chain[3];
        build_valid_chain(chain);

        qosign_chain_result_t r = qosign_verify_chain(chain, 3, 3);
        if (r.valid) PASS(); else FAIL(r.error_message);
    }
}

static void test_genesis_non_zero_prev(void)
{
    printf("=== Genesis Non-Zero Previous ===\n");

    {
        TEST("Genesis with non-zero previous hash fails");
        qosign_chain_link_t link;
        uint8_t bad_prev[32];
        memset(bad_prev, 0xFF, 32);
        make_link(&link, 0, bad_prev);

        qosign_chain_result_t r = qosign_verify_chain(&link, 1, -1);
        if (!r.valid && r.error_index == 0 &&
            strcmp(r.error_message, "genesis previous hash not zero") == 0)
            PASS();
        else
            FAIL("should fail: genesis previous hash not zero");
    }
}

static void test_index_gap(void)
{
    printf("=== Index Gap ===\n");

    {
        TEST("Gap in record indices fails");
        qosign_chain_link_t chain[3];
        build_valid_chain(chain);

        /* Set index 2 to 5 to create a gap */
        chain[2].record_index = 5;

        qosign_chain_result_t r = qosign_verify_chain(chain, 3, -1);
        if (!r.valid && r.error_index == 2 &&
            strcmp(r.error_message, "index mismatch") == 0)
            PASS();
        else
            FAIL("should fail: index mismatch");
    }
}

static void test_swapped_records(void)
{
    printf("=== Swapped Records ===\n");

    {
        TEST("Wrong previous hash fails");
        qosign_chain_link_t chain[3];
        build_valid_chain(chain);

        /* Corrupt previous hash of record 2 */
        memset(chain[2].previous_record_hash, 0xBB, 32);

        qosign_chain_result_t r = qosign_verify_chain(chain, 3, -1);
        if (!r.valid && r.error_index == 2 &&
            strcmp(r.error_message, "previous hash mismatch") == 0)
            PASS();
        else
            FAIL("should fail: previous hash mismatch");
    }
}

static void test_count_mismatch(void)
{
    printf("=== Count Mismatch ===\n");

    {
        TEST("Expected count differs from actual");
        qosign_chain_link_t chain[3];
        build_valid_chain(chain);

        qosign_chain_result_t r = qosign_verify_chain(chain, 3, 5);
        if (!r.valid && strcmp(r.error_message, "count mismatch") == 0)
            PASS();
        else
            FAIL("should fail: count mismatch");
    }
}

static void test_null_links(void)
{
    printf("=== Null Pointer Handling ===\n");

    {
        TEST("Null links with count > 0 fails");
        qosign_chain_result_t r = qosign_verify_chain(NULL, 3, -1);
        if (!r.valid && strcmp(r.error_message, "null links pointer") == 0)
            PASS();
        else
            FAIL("should fail: null pointer");
    }
}

static void test_verify_record_basic(void)
{
    printf("=== Verify Record (basic checks) ===\n");

    {
        TEST("Null link returns 0");
        int ok = qosign_verify_record(NULL, NULL, NULL, 0, "pkg");
        if (ok == 0) PASS(); else FAIL("should return 0");
    }

    {
        TEST("Null package_id returns 0");
        qosign_chain_link_t link;
        memset(&link, 0, sizeof(link));
        link.version = qosign_version_encode(1, 0, 0);
        int ok = qosign_verify_record(&link, NULL, NULL, 0, NULL);
        if (ok == 0) PASS(); else FAIL("should return 0");
    }
}

// ========== Main ==========

int main(void)
{
    printf("Qosign-C P3 Tests (Chain Verification)\n");
    printf("===================================\n\n");

    test_empty_chain();
    test_single_record_chain();
    test_valid_chain();
    test_genesis_non_zero_prev();
    test_index_gap();
    test_swapped_records();
    test_count_mismatch();
    test_null_links();
    test_verify_record_basic();

    printf("\n===================================\n");
    printf("Results: %d passed, %d failed\n", tests_passed, tests_failed);

    return tests_failed > 0 ? 1 : 0;
}
