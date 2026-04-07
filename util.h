#ifndef QOSIGN_UTIL_H
#define QOSIGN_UTIL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Decode hex string to bytes. Handles optional "0x" prefix.
// Returns number of bytes written, or -1 on error.
int hex_decode(const char *hex, uint8_t *out, size_t out_len);

// Returns the decoded byte length of a hex string (handles "0x" prefix).
// Returns -1 on error (odd length, invalid chars).
int hex_decode_len(const char *hex);

// Encode bytes to lowercase hex string, null-terminated, no prefix.
// out_len must be >= data_len*2+1.
// Returns number of hex chars written (excluding null), or -1 on error.
int hex_encode(const uint8_t *data, size_t data_len, char *out, size_t out_len);

// Constant-time memory comparison. Returns 1 if equal, 0 if not.
int consttime_memequal(const void *a, const void *b, size_t len);

#ifdef __cplusplus
}
#endif

#endif // QOSIGN_UTIL_H
