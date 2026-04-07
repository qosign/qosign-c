#include "qosign_core.h"
#include "util.h"
#include <stdlib.h>
#include <string.h>

qosign_script_node_t *qosign_key_node_create(const char *id,
                                         const qosign_signer_t *signer) {
    qosign_script_node_t *node = (qosign_script_node_t *)calloc(1, sizeof(*node));
    if (!node) return NULL;

    node->type = SCRIPT_NODE_KEY;
    if (id) {
        strncpy(node->id, id, sizeof(node->id) - 1);
    }
    if (signer) {
        node->data.key.signer = *signer;
    }
    return node;
}

qosign_script_node_t *qosign_quorum_node_create(const char *id,
                                            int threshold,
                                            size_t children_count) {
    qosign_script_node_t *node = (qosign_script_node_t *)calloc(1, sizeof(*node));
    if (!node) return NULL;

    node->type = SCRIPT_NODE_QUORUM;
    if (id) {
        strncpy(node->id, id, sizeof(node->id) - 1);
    }
    node->data.quorum.threshold = threshold;
    node->data.quorum.children_count = children_count;

    if (children_count > 0) {
        node->data.quorum.children = (qosign_script_node_t **)calloc(
            children_count, sizeof(qosign_script_node_t *));
        if (!node->data.quorum.children) {
            free(node);
            return NULL;
        }
    }
    return node;
}

void qosign_quorum_node_set_child(qosign_script_node_t *quorum,
                                size_t index,
                                qosign_script_node_t *child) {
    if (!quorum || quorum->type != SCRIPT_NODE_QUORUM) return;
    if (index >= quorum->data.quorum.children_count) return;
    quorum->data.quorum.children[index] = child;
}

void qosign_script_node_free(qosign_script_node_t *node) {
    if (!node) return;

    if (node->type == SCRIPT_NODE_QUORUM) {
        for (size_t i = 0; i < node->data.quorum.children_count; i++) {
            qosign_script_node_free(node->data.quorum.children[i]);
        }
        free(node->data.quorum.children);
    }
    free(node);
}

int qosign_signer_init(qosign_signer_t *signer,
                     const char *id,
                     qosign_sig_algorithm_t algorithm,
                     const char *pubkey_hex,
                     const char *name,
                     const char *email) {
    int key_len;

    if (!signer || !id || !pubkey_hex) return -1;

    memset(signer, 0, sizeof(*signer));
    strncpy(signer->id, id, sizeof(signer->id) - 1);
    signer->algorithm = algorithm;

    if (name) strncpy(signer->name, name, sizeof(signer->name) - 1);
    if (email) strncpy(signer->email, email, sizeof(signer->email) - 1);

    key_len = hex_decode(pubkey_hex, signer->public_key, sizeof(signer->public_key));
    if (key_len < 0) return -1;
    signer->public_key_len = (size_t)key_len;

    // Validate key length per algorithm
    switch (algorithm) {
    case SIG_ALGO_ED25519:
        if (signer->public_key_len != 32) return -1;
        break;
    case SIG_ALGO_SECP256K1:
    case SIG_ALGO_SECP256R1:
        // 33 (compressed) or 65 (uncompressed)
        if (signer->public_key_len != 33 && signer->public_key_len != 65)
            return -1;
        break;
    }

    return 0;
}
