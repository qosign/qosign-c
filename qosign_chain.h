#ifndef QOSIGN_CHAIN_H
#define QOSIGN_CHAIN_H

#include "qosign_core.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Result of chain verification
typedef struct {
    int valid;                  // 1 if chain is valid, 0 otherwise
    int error_index;            // -1 if valid, otherwise index of the bad link
    const char *error_message;  // NULL if valid, otherwise describes the error
} qosign_chain_result_t;

// Verify record chain integrity.
// Checks:
// 1. Record indices are sequential (0, 1, 2, ...)
// 2. Genesis record (index 0) has all-zero previous_record_hash
// 3. Non-genesis records have previous_record_hash matching prior record's record_hash
// 4. If expected_count >= 0, verifies link_count matches
//
// links: array of chain links ordered by record_index
// link_count: number of links
// expected_count: expected number of links, or -1 to skip count check
//
// Returns result with valid=1 on success.
qosign_chain_result_t qosign_verify_chain(
    const qosign_chain_link_t *links,
    size_t link_count,
    int expected_count
);

// Verify a single record's signature using its identity script.
// Reconstructs the signing message from the chain link data and
// verifies signatures against the script tree.
//
// Returns 1 if verification passes, 0 otherwise.
int qosign_verify_record(
    const qosign_chain_link_t *link,
    const qosign_script_node_t *script_root,
    const qosign_signer_signature_t *signatures,
    size_t sig_count,
    const char *package_id
);

#ifdef __cplusplus
}
#endif

#endif // QOSIGN_CHAIN_H
