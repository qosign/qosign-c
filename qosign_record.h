#ifndef QOSIGN_RECORD_H
#define QOSIGN_RECORD_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Encode semantic version components into a uint64 using Qosign's 24|20|20 bit layout.
// major: 0..16777215 (2^24 - 1), minor: 0..1048575 (2^20 - 1), patch: 0..1048575 (2^20 - 1)
// Returns the encoded uint64 on success, 0 on error (overflow).
uint64_t qosign_version_encode(uint32_t major, uint32_t minor, uint32_t patch);

// Decode a uint64 version back into major, minor, patch components.
// Returns 0 on success, -1 on error (null pointers).
int qosign_version_decode(uint64_t version, uint32_t *major, uint32_t *minor, uint32_t *patch);

// Parse a semver string "M.m.p" into a uint64. No leading zeros validation.
// Returns 0 on success, -1 on parse error or overflow.
int qosign_version_from_string(const char *str, uint64_t *out);

// Format a uint64 version as "M.m.p" string.
// out_buf must be large enough (max "16777215.1048575.1048575" = 25 chars + null).
// Returns 0 on success, -1 on error.
int qosign_version_to_string(uint64_t version, char *out_buf, size_t buf_size);

// Compute record hash: keccak256(packageId[16] || contentHash[32] || merkleRoot[32] || version_be[8])
// package_id: 16 raw bytes (UUID without dashes)
// content_hash: 32-byte hash
// merkle_root: 32-byte hash
// version: uint64 semantic version (encoded via qosign_version_encode)
// out_hash: 32-byte output buffer
// Returns 0 on success, -1 on error (null pointers).
int qosign_compute_record_hash(const uint8_t package_id[16],
                             const uint8_t content_hash[32],
                             const uint8_t merkle_root[32],
                             uint64_t version,
                             uint8_t out_hash[32]);

#ifdef __cplusplus
}
#endif

#endif // QOSIGN_RECORD_H
