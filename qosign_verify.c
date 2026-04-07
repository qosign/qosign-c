#include "qosign_verify.h"
#include <string.h>

#if !defined(QOSIGN_DISABLE_ED25519)
#include "ed25519.h"
#endif

#if !defined(QOSIGN_DISABLE_SECP256K1)
#include "keccak256.h"
#include "libsecp256k1/secp256k1_ecdsa.h"
#endif

#if !defined(QOSIGN_DISABLE_SECP256R1)
#include "secp256r1_verify.h"
#include "libmincrypt/sha256.h"
#endif

// --- Signer map (flat array for lookup) ---

typedef struct {
    const qosign_signer_t *signers[QOSIGN_MAX_SIGNERS];
    size_t count;
} signer_map_t;

static void signer_map_init(signer_map_t *map) {
    map->count = 0;
}

static int signer_map_add(signer_map_t *map, const qosign_signer_t *signer) {
    if (map->count >= QOSIGN_MAX_SIGNERS) return -1;
    map->signers[map->count++] = signer;
    return 0;
}

static const qosign_signer_t *signer_map_find(const signer_map_t *map,
                                             const char *signer_id) {
    for (size_t i = 0; i < map->count; i++) {
        if (strcmp(map->signers[i]->id, signer_id) == 0)
            return map->signers[i];
    }
    return NULL;
}

// Recursive: collect all signers from key nodes in the tree.
static int collect_signers(const qosign_script_node_t *node, signer_map_t *map) {
    if (!node) return 0;

    if (node->type == SCRIPT_NODE_KEY) {
        return signer_map_add(map, &node->data.key.signer);
    } else if (node->type == SCRIPT_NODE_QUORUM) {
        for (size_t i = 0; i < node->data.quorum.children_count; i++) {
            if (collect_signers(node->data.quorum.children[i], map) < 0)
                return -1;
        }
    }
    return 0;
}

// Recursive: evaluate whether the node is satisfied given the set of valid signer IDs.
static int evaluate_node(const qosign_script_node_t *node,
                         const char valid_ids[][65], size_t valid_count) {
    if (!node) return 0;

    if (node->type == SCRIPT_NODE_KEY) {
        const char *sid = node->data.key.signer.id;
        for (size_t i = 0; i < valid_count; i++) {
            if (strcmp(valid_ids[i], sid) == 0) return 1;
        }
        return 0;
    } else if (node->type == SCRIPT_NODE_QUORUM) {
        int satisfied = 0;
        for (size_t i = 0; i < node->data.quorum.children_count; i++) {
            if (evaluate_node(node->data.quorum.children[i],
                              valid_ids, valid_count))
                satisfied++;
        }
        return satisfied >= node->data.quorum.threshold ? 1 : 0;
    }
    return 0;
}

// --- Public API ---

int qosign_verify_signature(qosign_sig_algorithm_t algorithm,
                          const uint8_t *pubkey, size_t pubkey_len,
                          const uint8_t *message, size_t message_len,
                          const uint8_t *signature) {
    switch (algorithm) {
#if !defined(QOSIGN_DISABLE_ED25519)
    case SIG_ALGO_ED25519:
        // ed25519_verify does SHA-512 internally on the message
        if (pubkey_len != 32) return 0;
        return ed25519_verify(signature, message, message_len, pubkey);
#endif

#if !defined(QOSIGN_DISABLE_SECP256K1)
    case SIG_ALGO_SECP256K1: {
        // SECP256K1: hash the message with keccak256 first
        uint8_t hash[32];
        keccak256(message, message_len, hash);
        return secp256k1_verify(pubkey, pubkey_len, hash, signature);
    }
#endif

#if !defined(QOSIGN_DISABLE_SECP256R1)
    case SIG_ALGO_SECP256R1: {
        // SECP256R1: hash the message with SHA-256 first
        uint8_t hash[32];
        SHA256_hash(message, message_len, hash);
        return secp256r1_verify(pubkey, pubkey_len, hash, signature);
    }
#endif

    default:
        break;
    }
    return 0;
}

int qosign_verify_script(const qosign_script_node_t *root,
                       const uint8_t *message, size_t message_len,
                       const qosign_signer_signature_t *signatures,
                       size_t sig_count) {
    if (!root || !message || !signatures) return 0;
    if (sig_count > QOSIGN_MAX_SIGNATURES) return 0;

    // Step 1: Collect signers from tree
    signer_map_t map;
    signer_map_init(&map);
    if (collect_signers(root, &map) < 0) return 0;

    // Step 2: Verify each signature, track valid signer IDs
    char valid_ids[QOSIGN_MAX_SIGNATURES][65];
    size_t valid_count = 0;

    for (size_t i = 0; i < sig_count; i++) {
        const qosign_signer_signature_t *sig = &signatures[i];
        const qosign_signer_t *signer = signer_map_find(&map, sig->signer_id);
        if (!signer) continue;

        int ok = qosign_verify_signature(signer->algorithm,
                                       signer->public_key,
                                       signer->public_key_len,
                                       message, message_len,
                                       sig->signature);
        if (ok) {
            strncpy(valid_ids[valid_count], signer->id,
                    sizeof(valid_ids[valid_count]) - 1);
            valid_ids[valid_count][64] = '\0';
            valid_count++;
        }
    }

    // Step 3: Evaluate tree
    return evaluate_node(root, valid_ids, valid_count);
}

int qosign_create_signing_message(const char *package_id,
                                const char *version,
                                const uint8_t content_hash[32],
                                const uint8_t *sbom_hash,
                                uint8_t *out_buf, size_t buf_size,
                                size_t *out_len) {
    if (!package_id || !version || !content_hash || !out_buf || !out_len)
        return -1;

    size_t pkg_len = strlen(package_id);
    size_t ver_len = strlen(version);
    size_t total = pkg_len + ver_len + 32;
    if (sbom_hash) total += 32;

    if (total > buf_size) return -1;

    memcpy(out_buf, package_id, pkg_len);
    memcpy(out_buf + pkg_len, version, ver_len);
    memcpy(out_buf + pkg_len + ver_len, content_hash, 32);
    if (sbom_hash)
        memcpy(out_buf + pkg_len + ver_len + 32, sbom_hash, 32);

    *out_len = total;
    return 0;
}
