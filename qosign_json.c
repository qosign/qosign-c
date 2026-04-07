#define JSMN_STATIC
#include "jsmn.h"
#include "qosign_json.h"
#include "util.h"
#include <stdlib.h>
#include <string.h>

// --- Token helpers ---

static int json_tok_streq(const char *json, const jsmntok_t *tok,
                          const char *str) {
    int len = tok->end - tok->start;
    return (tok->type == JSMN_STRING &&
            (int)strlen(str) == len &&
            memcmp(json + tok->start, str, (size_t)len) == 0);
}

static int json_tok_strcpy(const char *json, const jsmntok_t *tok,
                           char *buf, size_t buf_len) {
    size_t len = (size_t)(tok->end - tok->start);
    if (len >= buf_len) return -1;
    memcpy(buf, json + tok->start, len);
    buf[len] = '\0';
    return 0;
}

static int json_tok_int(const char *json, const jsmntok_t *tok) {
    char buf[16];
    size_t len = (size_t)(tok->end - tok->start);
    if (len >= sizeof(buf)) return -1;
    memcpy(buf, json + tok->start, len);
    buf[len] = '\0';
    return atoi(buf);
}

static int json_tok_is_null(const char *json, const jsmntok_t *tok) {
    return (tok->type == JSMN_PRIMITIVE &&
            (tok->end - tok->start) == 4 &&
            memcmp(json + tok->start, "null", 4) == 0);
}

// Skip a token and all its children, return index of next sibling.
static int json_skip_token(const jsmntok_t *tokens, int pos, int total) {
    if (pos >= total) return total;

    const jsmntok_t *t = &tokens[pos];
    if (t->type == JSMN_OBJECT) {
        int next = pos + 1;
        for (int i = 0; i < t->size; i++) {
            next = json_skip_token(tokens, next, total);  // skip key
            next = json_skip_token(tokens, next, total);  // skip value
        }
        return next;
    } else if (t->type == JSMN_ARRAY) {
        int next = pos + 1;
        for (int i = 0; i < t->size; i++) {
            next = json_skip_token(tokens, next, total);
        }
        return next;
    } else {
        return pos + 1;
    }
}

// --- Algorithm string mapping ---

static int parse_algorithm(const char *json, const jsmntok_t *tok,
                           qosign_sig_algorithm_t *out) {
    if (json_tok_streq(json, tok, "ED25519")) {
        *out = SIG_ALGO_ED25519;
        return 0;
    } else if (json_tok_streq(json, tok, "SECP256K1")) {
        *out = SIG_ALGO_SECP256K1;
        return 0;
    } else if (json_tok_streq(json, tok, "SECP256R1")) {
        *out = SIG_ALGO_SECP256R1;
        return 0;
    }
    return -1;
}

// --- Signer parsing ---

// Parse a signer object at tokens[pos]. Returns next token index, or -1 on error.
static int parse_signer(const char *json, const jsmntok_t *tokens,
                        int pos, int total, qosign_signer_t *signer) {
    if (pos >= total || tokens[pos].type != JSMN_OBJECT)
        return -1;

    int obj_size = tokens[pos].size;
    int cur = pos + 1;

    char id[65] = {0};
    qosign_sig_algorithm_t algorithm = SIG_ALGO_ED25519;
    char pubkey_hex[256] = {0};
    char name[129] = {0};
    char email[257] = {0};
    int got_id = 0, got_algo = 0, got_key = 0;

    for (int i = 0; i < obj_size; i++) {
        if (cur + 1 >= total) return -1;

        const jsmntok_t *key_tok = &tokens[cur];
        const jsmntok_t *val_tok = &tokens[cur + 1];

        if (json_tok_streq(json, key_tok, "id")) {
            if (json_tok_strcpy(json, val_tok, id, sizeof(id)) < 0) return -1;
            got_id = 1;
            cur += 2;
        } else if (json_tok_streq(json, key_tok, "algorithm")) {
            if (parse_algorithm(json, val_tok, &algorithm) < 0) return -1;
            got_algo = 1;
            cur += 2;
        } else if (json_tok_streq(json, key_tok, "publicKeyHex") ||
                   json_tok_streq(json, key_tok, "publicKey")) {
            if (json_tok_strcpy(json, val_tok, pubkey_hex, sizeof(pubkey_hex)) < 0) return -1;
            got_key = 1;
            cur += 2;
        } else if (json_tok_streq(json, key_tok, "name")) {
            if (!json_tok_is_null(json, val_tok))
                json_tok_strcpy(json, val_tok, name, sizeof(name));
            cur += 2;
        } else if (json_tok_streq(json, key_tok, "email")) {
            if (!json_tok_is_null(json, val_tok))
                json_tok_strcpy(json, val_tok, email, sizeof(email));
            cur += 2;
        } else {
            // Skip unknown key-value pair
            cur = json_skip_token(tokens, cur + 1, total);  // skip value
        }
    }

    if (!got_id || !got_algo || !got_key) return -1;

    if (qosign_signer_init(signer, id, algorithm, pubkey_hex,
                         name[0] ? name : NULL,
                         email[0] ? email : NULL) < 0)
        return -1;

    return cur;
}

// --- Recursive script node parsing ---

// Parse a script node at tokens[pos]. Returns next token index, or -1 on error.
static int parse_script_node(const char *json, const jsmntok_t *tokens,
                             int pos, int total, int depth,
                             qosign_script_node_t **out) {
    *out = NULL;

    if (depth > QOSIGN_JSON_MAX_DEPTH) return -1;
    if (pos >= total || tokens[pos].type != JSMN_OBJECT) return -1;

    int obj_size = tokens[pos].size;
    int cur = pos + 1;

    // First pass: find "type" to know what we're parsing
    char type_str[16] = {0};
    char node_id[65] = {0};
    int threshold = 0;
    int signer_pos = -1;
    int children_pos = -1;
    int children_array_size = 0;

    int scan = cur;
    for (int i = 0; i < obj_size; i++) {
        if (scan + 1 >= total) return -1;
        const jsmntok_t *key_tok = &tokens[scan];
        const jsmntok_t *val_tok = &tokens[scan + 1];

        if (json_tok_streq(json, key_tok, "type")) {
            json_tok_strcpy(json, val_tok, type_str, sizeof(type_str));
        } else if (json_tok_streq(json, key_tok, "id")) {
            json_tok_strcpy(json, val_tok, node_id, sizeof(node_id));
        } else if (json_tok_streq(json, key_tok, "threshold")) {
            threshold = json_tok_int(json, val_tok);
        } else if (json_tok_streq(json, key_tok, "signer")) {
            signer_pos = scan + 1;
        } else if (json_tok_streq(json, key_tok, "children")) {
            children_pos = scan + 1;
            if (val_tok->type == JSMN_ARRAY) {
                children_array_size = val_tok->size;
            }
        }
        // Advance past key
        scan++;
        // Advance past value (may be compound)
        scan = json_skip_token(tokens, scan, total);
    }

    if (type_str[0] == '\0' || node_id[0] == '\0') return -1;

    if (strcmp(type_str, "key") == 0) {
        if (signer_pos < 0) return -1;

        qosign_signer_t signer;
        int next_after_signer = parse_signer(json, tokens, signer_pos, total, &signer);
        if (next_after_signer < 0) return -1;

        qosign_script_node_t *node = qosign_key_node_create(node_id, &signer);
        if (!node) return -1;

        *out = node;
        return scan;  // scan already points past the whole object
    } else if (strcmp(type_str, "quorum") == 0) {
        if (children_pos < 0) return -1;

        qosign_script_node_t *node = qosign_quorum_node_create(node_id, threshold,
                                                           (size_t)children_array_size);
        if (!node) return -1;

        // Parse children
        int child_cur = children_pos + 1;  // skip array token
        for (int i = 0; i < children_array_size; i++) {
            qosign_script_node_t *child = NULL;
            int next = parse_script_node(json, tokens, child_cur, total,
                                         depth + 1, &child);
            if (next < 0 || !child) {
                qosign_script_node_free(node);
                return -1;
            }
            qosign_quorum_node_set_child(node, (size_t)i, child);
            child_cur = next;
        }

        *out = node;
        return scan;
    }

    return -1;  // unknown type
}

// --- Public API ---

int qosign_json_parse_script(const char *json, size_t json_len,
                           qosign_script_node_t **out_node) {
    jsmn_parser parser;
    jsmntok_t tokens[QOSIGN_JSON_MAX_TOKENS];

    if (!json || !out_node) return QOSIGN_JSON_ERR_FORMAT;
    *out_node = NULL;

    jsmn_init(&parser);
    int ntokens = jsmn_parse(&parser, json, json_len,
                             tokens, QOSIGN_JSON_MAX_TOKENS);
    if (ntokens < 0) return QOSIGN_JSON_ERR_PARSE;
    if (ntokens == 0) return QOSIGN_JSON_ERR_FORMAT;

    qosign_script_node_t *node = NULL;
    int rc = parse_script_node(json, tokens, 0, ntokens, 0, &node);
    if (rc < 0 || !node) {
        qosign_script_node_free(node);
        return QOSIGN_JSON_ERR_FORMAT;
    }

    *out_node = node;
    return QOSIGN_JSON_OK;
}

int qosign_json_parse_signatures(const char *json, size_t json_len,
                               qosign_signer_signature_t **out_array,
                               size_t *out_count) {
    jsmn_parser parser;
    jsmntok_t tokens[QOSIGN_JSON_MAX_TOKENS];

    if (!json || !out_array || !out_count) return QOSIGN_JSON_ERR_FORMAT;
    *out_array = NULL;
    *out_count = 0;

    jsmn_init(&parser);
    int ntokens = jsmn_parse(&parser, json, json_len,
                             tokens, QOSIGN_JSON_MAX_TOKENS);
    if (ntokens < 0) return QOSIGN_JSON_ERR_PARSE;
    if (ntokens == 0 || tokens[0].type != JSMN_ARRAY)
        return QOSIGN_JSON_ERR_FORMAT;

    int count = tokens[0].size;
    if (count == 0) {
        return QOSIGN_JSON_OK;
    }

    qosign_signer_signature_t *arr = (qosign_signer_signature_t *)calloc(
        (size_t)count, sizeof(qosign_signer_signature_t));
    if (!arr) return QOSIGN_JSON_ERR_ALLOC;

    int cur = 1;  // skip array token
    for (int i = 0; i < count; i++) {
        if (cur >= ntokens || tokens[cur].type != JSMN_OBJECT) {
            free(arr);
            return QOSIGN_JSON_ERR_FORMAT;
        }

        int obj_size = tokens[cur].size;
        int obj_cur = cur + 1;
        char signer_id[65] = {0};
        char sig_hex[256] = {0};
        int got_id = 0, got_sig = 0;

        for (int j = 0; j < obj_size; j++) {
            if (obj_cur + 1 >= ntokens) {
                free(arr);
                return QOSIGN_JSON_ERR_FORMAT;
            }
            const jsmntok_t *key_tok = &tokens[obj_cur];
            const jsmntok_t *val_tok = &tokens[obj_cur + 1];

            if (json_tok_streq(json, key_tok, "signerId")) {
                json_tok_strcpy(json, val_tok, signer_id, sizeof(signer_id));
                got_id = 1;
                obj_cur += 2;
            } else if (json_tok_streq(json, key_tok, "signatureHex")) {
                json_tok_strcpy(json, val_tok, sig_hex, sizeof(sig_hex));
                got_sig = 1;
                obj_cur += 2;
            } else {
                obj_cur++;
                obj_cur = json_skip_token(tokens, obj_cur, ntokens);
            }
        }

        if (!got_id || !got_sig) {
            free(arr);
            return QOSIGN_JSON_ERR_FORMAT;
        }

        strncpy(arr[i].signer_id, signer_id, sizeof(arr[i].signer_id) - 1);

        int sig_len = hex_decode(sig_hex, arr[i].signature, sizeof(arr[i].signature));
        if (sig_len < 0) {
            free(arr);
            return QOSIGN_JSON_ERR_VALUE;
        }

        cur = json_skip_token(tokens, cur, ntokens);
    }

    *out_array = arr;
    *out_count = (size_t)count;
    return QOSIGN_JSON_OK;
}
