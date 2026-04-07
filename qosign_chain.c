#include "qosign_chain.h"
#include "qosign_verify.h"
#include "qosign_record.h"
#include <string.h>

qosign_chain_result_t qosign_verify_chain(
    const qosign_chain_link_t *links,
    size_t link_count,
    int expected_count)
{
    qosign_chain_result_t result;
    result.valid = 1;
    result.error_index = -1;
    result.error_message = NULL;

    /* Empty chain is valid */
    if (link_count == 0) {
        if (expected_count > 0) {
            result.valid = 0;
            result.error_message = "count mismatch";
        }
        return result;
    }

    if (links == NULL) {
        result.valid = 0;
        result.error_message = "null links pointer";
        return result;
    }

    /* Count check */
    if (expected_count >= 0 && (size_t)expected_count != link_count) {
        result.valid = 0;
        result.error_message = "count mismatch";
        return result;
    }

    uint8_t zero[32];
    memset(zero, 0, 32);

    for (size_t i = 0; i < link_count; i++) {
        /* Check index matches position */
        if (links[i].record_index != (uint32_t)i) {
            result.valid = 0;
            result.error_index = (int)i;
            result.error_message = "index mismatch";
            return result;
        }

        /* Check previous hash */
        if (i == 0) {
            /* Genesis: previous must be zero */
            if (memcmp(links[i].previous_record_hash, zero, 32) != 0) {
                result.valid = 0;
                result.error_index = 0;
                result.error_message = "genesis previous hash not zero";
                return result;
            }
        } else {
            /* Non-genesis: previous must match prior record's hash */
            if (memcmp(links[i].previous_record_hash,
                       links[i - 1].record_hash, 32) != 0) {
                result.valid = 0;
                result.error_index = (int)i;
                result.error_message = "previous hash mismatch";
                return result;
            }
        }
    }

    return result;
}

int qosign_verify_record(
    const qosign_chain_link_t *link,
    const qosign_script_node_t *script_root,
    const qosign_signer_signature_t *signatures,
    size_t sig_count,
    const char *package_id)
{
    if (link == NULL || script_root == NULL || package_id == NULL) {
        return 0;
    }

    /* Decode version for signing message */
    uint32_t major, minor, patch;
    if (qosign_version_decode(link->version, &major, &minor, &patch) != 0) {
        return 0;
    }

    /* Format version string */
    char version_str[32];
    if (qosign_version_to_string(link->version, version_str, sizeof(version_str)) != 0) {
        return 0;
    }

    /* Construct signing message */
    uint8_t msg_buf[QOSIGN_MAX_SIGNING_MSG];
    size_t msg_len = 0;
    const uint8_t *sbom = link->has_sbom ? link->sbom_hash : NULL;
    if (qosign_create_signing_message(package_id, version_str, link->content_hash,
                                     sbom, msg_buf, sizeof(msg_buf), &msg_len) != 0) {
        return 0;
    }

    /* Verify signatures against identity script */
    return qosign_verify_script(script_root, msg_buf, msg_len, signatures, sig_count);
}
