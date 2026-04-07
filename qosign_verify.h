#ifndef QOSIGN_VERIFY_H
#define QOSIGN_VERIFY_H

#include "qosign_core.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef QOSIGN_MAX_SIGNERS
#define QOSIGN_MAX_SIGNERS    32
#endif
#ifndef QOSIGN_MAX_SIGNATURES
#define QOSIGN_MAX_SIGNATURES 32
#endif
#ifndef QOSIGN_MAX_SIGNING_MSG
#define QOSIGN_MAX_SIGNING_MSG 1024
#endif

// Dispatch single signature verification by algorithm.
// ED25519: pass raw message to ed25519_verify (it does SHA-512 internally)
// SECP256K1: compute keccak256(message) then pass 32-byte hash to secp256k1_verify
// SECP256R1: compute SHA-256(message) then pass 32-byte hash to secp256r1_verify
// Returns 1 on success, 0 on failure.
int qosign_verify_signature(qosign_sig_algorithm_t algorithm,
                          const uint8_t *pubkey, size_t pubkey_len,
                          const uint8_t *message, size_t message_len,
                          const uint8_t *signature);

// Verify signatures against an IdentityScript tree.
// 1. Collects signers from tree into flat map
// 2. For each signature: finds signer, verifies, tracks valid IDs
// 3. Recursively evaluates tree (KeyNode: signer has valid sig?
//    QuorumNode: >= threshold children satisfied?)
// Returns 1 if root satisfied, 0 otherwise.
int qosign_verify_script(const qosign_script_node_t *root,
                       const uint8_t *message, size_t message_len,
                       const qosign_signer_signature_t *signatures,
                       size_t sig_count);

// Construct signing message:
//   Base:     UTF-8(package_id) || UTF-8(version) || content_hash[32]
//   Extended: UTF-8(package_id) || UTF-8(version) || content_hash[32] || sbom_hash[32]
// Pass sbom_hash=NULL for records without SBOM binding.
// out_buf must be at least strlen(package_id) + strlen(version) + 32 [+32] bytes.
// *out_len is set to the total length written.
// Returns 0 on success, -1 on error (e.g., buffer too small).
int qosign_create_signing_message(const char *package_id,
                                const char *version,
                                const uint8_t content_hash[32],
                                const uint8_t *sbom_hash,
                                uint8_t *out_buf, size_t buf_size,
                                size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif // QOSIGN_VERIFY_H
