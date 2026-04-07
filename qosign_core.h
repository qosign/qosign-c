#ifndef QOSIGN_CORE_H
#define QOSIGN_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Signature algorithms supported by Qosign
typedef enum {
    SIG_ALGO_ED25519 = 0,
    SIG_ALGO_SECP256K1 = 1,
    SIG_ALGO_SECP256R1 = 2
} qosign_sig_algorithm_t;

// A signer identity
typedef struct {
    char id[65];                   // hex-encoded signer ID
    qosign_sig_algorithm_t algorithm;
    uint8_t public_key[65];        // raw public key bytes (max 65 for uncompressed EC)
    size_t public_key_len;
    char name[129];
    char email[257];
} qosign_signer_t;

// A signature bound to a signer
typedef struct {
    char signer_id[65];
    uint8_t signature[64];         // raw signature bytes
} qosign_signer_signature_t;

// IdentityScript node types
typedef enum {
    SCRIPT_NODE_KEY = 0,
    SCRIPT_NODE_QUORUM = 1
} qosign_script_node_type_t;

// Forward declaration
typedef struct qosign_script_node qosign_script_node_t;

// Key node: leaf node referencing a signer
typedef struct {
    qosign_signer_t signer;
} qosign_key_node_t;

// Quorum node: internal node requiring threshold-of-N children
typedef struct {
    int threshold;
    qosign_script_node_t **children;
    size_t children_count;
} qosign_quorum_node_t;

// Tagged union for script nodes
struct qosign_script_node {
    qosign_script_node_type_t type;
    char id[65];
    union {
        qosign_key_node_t key;
        qosign_quorum_node_t quorum;
    } data;
};

// Record chain link for chain verification
typedef struct {
    uint8_t record_hash[32];           // keccak256 record hash
    uint32_t record_index;             // 0-based position in chain
    uint8_t previous_record_hash[32];  // all zeros = genesis record
    uint8_t content_hash[32];
    uint8_t merkle_root[32];
    uint64_t version;                  // encoded semantic version
    uint32_t identity_script_version;
    int revoked;                       // 0 = active, 1 = revoked
    uint8_t sbom_hash[32];             // SHA-256 of SBOM document (zeros if none)
    int has_sbom;                      // 1 = sbom_hash is valid, 0 = no SBOM
} qosign_chain_link_t;

// Create a key node. Returns NULL on allocation failure.
qosign_script_node_t *qosign_key_node_create(const char *id,
                                         const qosign_signer_t *signer);

// Create a quorum node with given capacity. Returns NULL on allocation failure.
qosign_script_node_t *qosign_quorum_node_create(const char *id,
                                            int threshold,
                                            size_t children_count);

// Set a child at the given index. Does NOT take ownership of the child.
void qosign_quorum_node_set_child(qosign_script_node_t *quorum,
                                size_t index,
                                qosign_script_node_t *child);

// Free a script node tree recursively.
void qosign_script_node_free(qosign_script_node_t *node);

// Initialize a signer from hex public key string. Validates key length per algorithm.
// Returns 0 on success, -1 on error.
int qosign_signer_init(qosign_signer_t *signer,
                     const char *id,
                     qosign_sig_algorithm_t algorithm,
                     const char *pubkey_hex,
                     const char *name,
                     const char *email);

#ifdef __cplusplus
}
#endif

#endif // QOSIGN_CORE_H
