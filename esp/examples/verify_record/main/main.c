/*
 * Qosign-C ESP-IDF Example: Verify a Qosign update record
 *
 * Demonstrates the full verification flow on ESP32:
 * 1. Parse an IdentityScript JSON
 * 2. Parse a signatures JSON array
 * 3. Construct the signing message
 * 4. Verify signatures against the IdentityScript tree
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "qosign.h"

void app_main(void)
{
    printf("=== Qosign-C Verification Example ===\n\n");

    /*
     * In a real application, these values would come from a Qosign server
     * response or be embedded in a firmware update manifest.
     *
     * This example uses a simple IdentityScript with a single Ed25519
     * key node. Replace the public key and signature with real values
     * from your Qosign deployment.
     */

    /* IdentityScript JSON — a single key node with Ed25519 signer */
    const char *script_json =
        "{\"type\":\"key\",\"id\":\"k1\","
        "\"signer\":{\"id\":\"signer1\",\"algorithm\":\"ED25519\","
        "\"publicKeyHex\":\"<YOUR_PUBLIC_KEY_HEX>\","
        "\"name\":\"Release Signer\",\"email\":null}}";

    /* Signatures JSON array */
    const char *sigs_json =
        "[{\"signerId\":\"signer1\","
        "\"signatureHex\":\"0x<YOUR_SIGNATURE_HEX>\"}]";

    /* Record fields for signing message construction */
    const char *package_id = "com.example.firmware";
    const char *version = "1.0.0";
    uint8_t content_hash[32];
    memset(content_hash, 0, sizeof(content_hash)); /* Replace with real hash */

    /* Step 1: Parse IdentityScript */
    printf("1. Parsing IdentityScript... ");
    qosign_script_node_t *root = NULL;
    int rc = qosign_json_parse_script(script_json, strlen(script_json), &root);
    if (rc != QOSIGN_JSON_OK || !root) {
        printf("FAILED (rc=%d)\n", rc);
        printf("\nReplace the placeholder values in main.c with real\n"
               "public keys and signatures from your Qosign deployment.\n");
        return;
    }
    printf("OK\n");

    /* Step 2: Parse signatures */
    printf("2. Parsing signatures...     ");
    qosign_signer_signature_t *sigs = NULL;
    size_t sig_count = 0;
    rc = qosign_json_parse_signatures(sigs_json, strlen(sigs_json), &sigs, &sig_count);
    if (rc != QOSIGN_JSON_OK) {
        printf("FAILED (rc=%d)\n", rc);
        qosign_script_node_free(root);
        return;
    }
    printf("OK (%zu signatures)\n", sig_count);

    /* Step 3: Construct signing message */
    printf("3. Building signing message. ");
    uint8_t signing_msg[QOSIGN_MAX_SIGNING_MSG];
    size_t signing_msg_len = 0;
    rc = qosign_create_signing_message(package_id, version, content_hash,
                                     NULL, signing_msg, sizeof(signing_msg),
                                     &signing_msg_len);
    if (rc != 0) {
        printf("FAILED\n");
        qosign_script_node_free(root);
        free(sigs);
        return;
    }
    printf("OK (%zu bytes)\n", signing_msg_len);

    /* Step 4: Verify */
    printf("4. Verifying signatures...   ");
    int ok = qosign_verify_script(root, signing_msg, signing_msg_len,
                                sigs, sig_count);
    printf("%s\n", ok ? "VALID" : "INVALID");

    /* Cleanup */
    qosign_script_node_free(root);
    free(sigs);

    printf("\n=== Done ===\n");
}
