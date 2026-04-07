#include "qosign_agent.h"
#include "qosign_chain.h"
#include "qosign_verify.h"
#include "qosign_record.h"
#include <string.h>

void qosign_agent_init(
    qosign_update_agent_t *agent,
    const char *package_id,
    const qosign_script_node_t *trust_root)
{
    if (agent == NULL) return;
    memset(agent, 0, sizeof(*agent));
    agent->package_id = package_id;
    agent->trust_root = trust_root;
    agent->has_latest = 0;
}

void qosign_agent_set_latest(
    qosign_update_agent_t *agent,
    const qosign_chain_link_t *latest)
{
    if (agent == NULL || latest == NULL) return;
    memcpy(&agent->latest_known, latest, sizeof(qosign_chain_link_t));
    agent->has_latest = 1;
}

void qosign_agent_set_trust_root(
    qosign_update_agent_t *agent,
    const qosign_script_node_t *trust_root)
{
    if (agent == NULL) return;
    agent->trust_root = trust_root;
}

qosign_update_check_result_t qosign_agent_verify_update(
    const qosign_update_agent_t *agent,
    const qosign_chain_link_t *proposed,
    const qosign_script_node_t *script,
    const qosign_signer_signature_t *sigs,
    size_t sig_count)
{
    qosign_update_check_result_t result;
    memset(&result, 0, sizeof(result));
    result.error_message = NULL;

    if (agent == NULL || proposed == NULL) {
        result.error_message = "null agent or proposed record";
        return result;
    }

    if (agent->package_id == NULL) {
        result.error_message = "agent not initialized (no package_id)";
        return result;
    }

    /* Use provided script or fall back to agent's trust root */
    const qosign_script_node_t *effective_script = script ? script : agent->trust_root;

    /* Check 1: Version comparison (proposed must be newer) */
    if (agent->has_latest) {
        if (proposed->version <= agent->latest_known.version) {
            result.is_newer = 0;
            result.error_message = "proposed version is not newer";
            return result;
        }
        result.is_newer = 1;

        /* Check 2: Chain linkage */
        if (proposed->record_index != agent->latest_known.record_index + 1) {
            result.error_message = "record index not sequential";
            return result;
        }

        if (memcmp(proposed->previous_record_hash,
                   agent->latest_known.record_hash, 32) != 0) {
            result.error_message = "previous hash does not match latest record hash";
            return result;
        }
        result.chain_valid = 1;
    } else {
        /* No latest known — this should be a genesis record (index 0) */
        uint8_t zero[32];
        memset(zero, 0, 32);

        if (proposed->record_index != 0) {
            result.error_message = "no latest known and proposed is not genesis";
            return result;
        }

        if (memcmp(proposed->previous_record_hash, zero, 32) != 0) {
            result.error_message = "genesis previous hash not zero";
            return result;
        }

        result.is_newer = 1;
        result.chain_valid = 1;
    }

    /* Check 3: Signature verification (if script and signatures provided) */
    if (effective_script != NULL && sigs != NULL && sig_count > 0) {
        int sig_ok = qosign_verify_record(
            proposed, effective_script, sigs, sig_count, agent->package_id);
        result.signatures_valid = sig_ok;
        if (!sig_ok) {
            result.error_message = "signature verification failed";
            return result;
        }
    } else {
        /* No script or signatures — skip signature check */
        result.signatures_valid = 1;
    }

    result.valid = 1;
    return result;
}

void qosign_agent_accept_update(
    qosign_update_agent_t *agent,
    const qosign_chain_link_t *proposed)
{
    if (agent == NULL || proposed == NULL) return;
    memcpy(&agent->latest_known, proposed, sizeof(qosign_chain_link_t));
    agent->has_latest = 1;
}
