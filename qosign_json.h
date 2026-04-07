#ifndef QOSIGN_JSON_H
#define QOSIGN_JSON_H

#include "qosign_core.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define QOSIGN_JSON_OK          0
#define QOSIGN_JSON_ERR_PARSE  -1
#define QOSIGN_JSON_ERR_FORMAT -2
#define QOSIGN_JSON_ERR_ALLOC  -3
#define QOSIGN_JSON_ERR_DEPTH  -4
#define QOSIGN_JSON_ERR_VALUE  -5

#ifndef QOSIGN_JSON_MAX_TOKENS
#define QOSIGN_JSON_MAX_TOKENS 512
#endif
#ifndef QOSIGN_JSON_MAX_DEPTH
#define QOSIGN_JSON_MAX_DEPTH    8
#endif

// Parse an IdentityScript JSON string into a tree of qosign_script_node_t.
// Caller frees with qosign_script_node_free().
// Returns QOSIGN_JSON_OK on success, negative error code on failure.
int qosign_json_parse_script(const char *json, size_t json_len,
                           qosign_script_node_t **out_node);

// Parse a JSON array of signature objects into a malloc'd array.
// Each element: {"signerId":"...","signatureHex":"0x..."}
// Caller frees the array with free().
// Returns QOSIGN_JSON_OK on success, negative error code on failure.
int qosign_json_parse_signatures(const char *json, size_t json_len,
                               qosign_signer_signature_t **out_array,
                               size_t *out_count);

#ifdef __cplusplus
}
#endif

#endif // QOSIGN_JSON_H
