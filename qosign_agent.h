#ifndef QOSIGN_AGENT_H
#define QOSIGN_AGENT_H

#include "qosign_core.h"
#include "qosign_chain.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Update agent state: tracks the latest known record for a package.
typedef struct {
    const char *package_id;           // Qosign package ID
    qosign_chain_link_t latest_known;   // Last verified chain link
    const qosign_script_node_t *trust_root;  // Current identity script root
    int has_latest;                   // 1 if latest_known is initialized, 0 otherwise
} qosign_update_agent_t;

// Result of an update verification check.
typedef struct {
    int valid;                    // 1 if update is valid, 0 otherwise
    int is_newer;                 // 1 if proposed version > current version
    int chain_valid;              // 1 if chain linkage from latest to proposed is valid
    int signatures_valid;         // 1 if signatures verify against script
    const char *error_message;    // NULL if valid, otherwise describes the error
} qosign_update_check_result_t;

// Initialize an update agent.
// package_id: Qosign package ID string
// trust_root: identity script root node (agent does NOT take ownership)
void qosign_agent_init(
    qosign_update_agent_t *agent,
    const char *package_id,
    const qosign_script_node_t *trust_root
);

// Set the latest known record on the agent.
// This should be called after initial verification of the chain.
void qosign_agent_set_latest(
    qosign_update_agent_t *agent,
    const qosign_chain_link_t *latest
);

// Update the trust root (e.g., after identity script rotation).
void qosign_agent_set_trust_root(
    qosign_update_agent_t *agent,
    const qosign_script_node_t *trust_root
);

// Verify a proposed update.
// Checks:
// 1. Proposed record's version > current version (using encoded version field)
// 2. Proposed record's previous_record_hash == latest_known.record_hash
// 3. Proposed record's record_index == latest_known.record_index + 1
// 4. Signatures verify against the identity script
//
// proposed: the new chain link to verify
// script: identity script root for the proposed record
//         (may differ from trust_root if script was rotated)
//         If NULL, uses agent's trust_root.
// sigs: signatures on the proposed record
// sig_count: number of signatures
//
// Returns result with valid=1 on success.
qosign_update_check_result_t qosign_agent_verify_update(
    const qosign_update_agent_t *agent,
    const qosign_chain_link_t *proposed,
    const qosign_script_node_t *script,
    const qosign_signer_signature_t *sigs,
    size_t sig_count
);

// Accept a verified update: updates latest_known to the proposed record.
// Only call this after qosign_agent_verify_update() returns valid=1.
void qosign_agent_accept_update(
    qosign_update_agent_t *agent,
    const qosign_chain_link_t *proposed
);

#ifdef __cplusplus
}
#endif

#endif // QOSIGN_AGENT_H
