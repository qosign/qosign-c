#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "qosign_agent.h"
#include "qosign_chain.h"
#include "qosign_record.h"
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

    if (prev_hash) {
        memcpy(link->previous_record_hash, prev_hash, 32);
    }

    memset(link->content_hash, (uint8_t)(index + 0x10), 32);
    memset(link->merkle_root, (uint8_t)(index + 0x20), 32);
    link->version = qosign_version_encode(1, 0, index);
    link->identity_script_version = 1;
    link->revoked = 0;

    uint8_t pkg_id[16];
    memset(pkg_id, 0xAA, 16);
    qosign_compute_record_hash(pkg_id, link->content_hash, link->merkle_root,
                             link->version, link->record_hash);
}

// ========== Agent Init Tests ==========

static void test_agent_init(void)
{
    printf("=== Agent Initialization ===\n");

    {
        TEST("Init with package_id and trust_root");
        qosign_update_agent_t agent;
        qosign_agent_init(&agent, "test-pkg", NULL);
        if (agent.package_id != NULL &&
            strcmp(agent.package_id, "test-pkg") == 0 &&
            agent.has_latest == 0)
            PASS();
        else
            FAIL("agent not initialized correctly");
    }

    {
        TEST("Init with NULL agent does not crash");
        qosign_agent_init(NULL, "test-pkg", NULL);
        PASS();
    }
}

// ========== Agent Set Latest Tests ==========

static void test_agent_set_latest(void)
{
    printf("=== Agent Set Latest ===\n");

    {
        TEST("Set latest record");
        qosign_update_agent_t agent;
        qosign_agent_init(&agent, "test-pkg", NULL);

        uint8_t zero[32];
        memset(zero, 0, 32);
        qosign_chain_link_t link;
        make_link(&link, 0, zero);

        qosign_agent_set_latest(&agent, &link);
        if (agent.has_latest == 1 &&
            agent.latest_known.record_index == 0)
            PASS();
        else
            FAIL("latest not set correctly");
    }
}

// ========== Update Verification Tests ==========

static void test_verify_genesis(void)
{
    printf("=== Verify Genesis Update ===\n");

    {
        TEST("Verify genesis with no prior record");
        qosign_update_agent_t agent;
        qosign_agent_init(&agent, "test-pkg", NULL);

        uint8_t zero[32];
        memset(zero, 0, 32);
        qosign_chain_link_t genesis;
        make_link(&genesis, 0, zero);

        qosign_update_check_result_t r = qosign_agent_verify_update(
            &agent, &genesis, NULL, NULL, 0);
        if (r.valid && r.is_newer && r.chain_valid)
            PASS();
        else
            FAIL(r.error_message ? r.error_message : "unexpected failure");
    }

    {
        TEST("Reject non-genesis when no latest known");
        qosign_update_agent_t agent;
        qosign_agent_init(&agent, "test-pkg", NULL);

        uint8_t prev[32];
        memset(prev, 0xAA, 32);
        qosign_chain_link_t link;
        make_link(&link, 1, prev);

        qosign_update_check_result_t r = qosign_agent_verify_update(
            &agent, &link, NULL, NULL, 0);
        if (!r.valid && r.error_message != NULL &&
            strcmp(r.error_message, "no latest known and proposed is not genesis") == 0)
            PASS();
        else
            FAIL("should reject non-genesis without latest");
    }
}

static void test_verify_sequential_update(void)
{
    printf("=== Verify Sequential Update ===\n");

    {
        TEST("Valid sequential update (index 0 -> 1)");
        qosign_update_agent_t agent;
        qosign_agent_init(&agent, "test-pkg", NULL);

        uint8_t zero[32];
        memset(zero, 0, 32);
        qosign_chain_link_t link0;
        make_link(&link0, 0, zero);
        qosign_agent_set_latest(&agent, &link0);

        qosign_chain_link_t link1;
        make_link(&link1, 1, link0.record_hash);

        qosign_update_check_result_t r = qosign_agent_verify_update(
            &agent, &link1, NULL, NULL, 0);
        if (r.valid && r.is_newer && r.chain_valid)
            PASS();
        else
            FAIL(r.error_message ? r.error_message : "unexpected failure");
    }

    {
        TEST("Reject non-sequential index");
        qosign_update_agent_t agent;
        qosign_agent_init(&agent, "test-pkg", NULL);

        uint8_t zero[32];
        memset(zero, 0, 32);
        qosign_chain_link_t link0;
        make_link(&link0, 0, zero);
        qosign_agent_set_latest(&agent, &link0);

        qosign_chain_link_t link2;
        make_link(&link2, 2, link0.record_hash);  /* Skip index 1 */

        qosign_update_check_result_t r = qosign_agent_verify_update(
            &agent, &link2, NULL, NULL, 0);
        if (!r.valid && r.error_message != NULL &&
            strcmp(r.error_message, "record index not sequential") == 0)
            PASS();
        else
            FAIL("should reject non-sequential index");
    }

    {
        TEST("Reject wrong previous hash");
        qosign_update_agent_t agent;
        qosign_agent_init(&agent, "test-pkg", NULL);

        uint8_t zero[32];
        memset(zero, 0, 32);
        qosign_chain_link_t link0;
        make_link(&link0, 0, zero);
        qosign_agent_set_latest(&agent, &link0);

        uint8_t bad_prev[32];
        memset(bad_prev, 0xBB, 32);
        qosign_chain_link_t link1;
        make_link(&link1, 1, bad_prev);

        qosign_update_check_result_t r = qosign_agent_verify_update(
            &agent, &link1, NULL, NULL, 0);
        if (!r.valid && r.error_message != NULL &&
            strcmp(r.error_message, "previous hash does not match latest record hash") == 0)
            PASS();
        else
            FAIL("should reject wrong previous hash");
    }
}

static void test_version_check(void)
{
    printf("=== Version Check ===\n");

    {
        TEST("Reject same version (not newer)");
        qosign_update_agent_t agent;
        qosign_agent_init(&agent, "test-pkg", NULL);

        uint8_t zero[32];
        memset(zero, 0, 32);
        qosign_chain_link_t link0;
        make_link(&link0, 0, zero);
        qosign_agent_set_latest(&agent, &link0);

        /* Create a link with same version */
        qosign_chain_link_t same;
        make_link(&same, 1, link0.record_hash);
        same.version = link0.version;  /* Same version */

        qosign_update_check_result_t r = qosign_agent_verify_update(
            &agent, &same, NULL, NULL, 0);
        if (!r.valid && !r.is_newer &&
            strcmp(r.error_message, "proposed version is not newer") == 0)
            PASS();
        else
            FAIL("should reject same version");
    }

    {
        TEST("Reject older version");
        qosign_update_agent_t agent;
        qosign_agent_init(&agent, "test-pkg", NULL);

        uint8_t zero[32];
        memset(zero, 0, 32);
        qosign_chain_link_t link1;
        make_link(&link1, 0, zero);
        link1.version = qosign_version_encode(2, 0, 0);  /* v2.0.0 */
        qosign_agent_set_latest(&agent, &link1);

        qosign_chain_link_t older;
        make_link(&older, 1, link1.record_hash);
        older.version = qosign_version_encode(1, 0, 0);  /* v1.0.0 */

        qosign_update_check_result_t r = qosign_agent_verify_update(
            &agent, &older, NULL, NULL, 0);
        if (!r.valid && !r.is_newer)
            PASS();
        else
            FAIL("should reject older version");
    }
}

static void test_accept_update(void)
{
    printf("=== Accept Update ===\n");

    {
        TEST("Accept advances latest");
        qosign_update_agent_t agent;
        qosign_agent_init(&agent, "test-pkg", NULL);

        uint8_t zero[32];
        memset(zero, 0, 32);
        qosign_chain_link_t link0;
        make_link(&link0, 0, zero);
        qosign_agent_set_latest(&agent, &link0);

        qosign_chain_link_t link1;
        make_link(&link1, 1, link0.record_hash);

        qosign_agent_accept_update(&agent, &link1);

        if (agent.latest_known.record_index == 1 &&
            agent.has_latest == 1)
            PASS();
        else
            FAIL("latest not advanced");
    }
}

static void test_null_handling(void)
{
    printf("=== Null Handling ===\n");

    {
        TEST("Verify with NULL agent");
        qosign_update_check_result_t r = qosign_agent_verify_update(
            NULL, NULL, NULL, NULL, 0);
        if (!r.valid && r.error_message != NULL)
            PASS();
        else
            FAIL("should fail with null agent");
    }

    {
        TEST("Verify with NULL proposed");
        qosign_update_agent_t agent;
        qosign_agent_init(&agent, "test-pkg", NULL);

        qosign_update_check_result_t r = qosign_agent_verify_update(
            &agent, NULL, NULL, NULL, 0);
        if (!r.valid && r.error_message != NULL)
            PASS();
        else
            FAIL("should fail with null proposed");
    }

    {
        TEST("Accept with NULL does not crash");
        qosign_agent_accept_update(NULL, NULL);
        PASS();
    }

    {
        TEST("Set latest with NULL does not crash");
        qosign_agent_set_latest(NULL, NULL);
        PASS();
    }
}

// ========== Main ==========

int main(void)
{
    printf("Qosign-C P4 Tests (Update Agent)\n");
    printf("==============================\n\n");

    test_agent_init();
    test_agent_set_latest();
    test_verify_genesis();
    test_verify_sequential_update();
    test_version_check();
    test_accept_update();
    test_null_handling();

    printf("\n==============================\n");
    printf("Results: %d passed, %d failed\n", tests_passed, tests_failed);

    return tests_failed > 0 ? 1 : 0;
}
