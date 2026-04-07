#include "qosign_record.h"
#include "keccak256.h"
#include <string.h>
#include <stdio.h>
#include <inttypes.h>

#define VERSION_MAJOR_MAX 0xFFFFFF    /* 2^24 - 1 */
#define VERSION_MINOR_MAX 0xFFFFF     /* 2^20 - 1 */
#define VERSION_PATCH_MAX 0xFFFFF     /* 2^20 - 1 */

uint64_t qosign_version_encode(uint32_t major, uint32_t minor, uint32_t patch) {
    if (major > VERSION_MAJOR_MAX || minor > VERSION_MINOR_MAX || patch > VERSION_PATCH_MAX)
        return 0;
    return ((uint64_t)major << 40) | ((uint64_t)minor << 20) | (uint64_t)patch;
}

int qosign_version_decode(uint64_t version, uint32_t *major, uint32_t *minor, uint32_t *patch) {
    if (!major || !minor || !patch)
        return -1;
    *major = (uint32_t)((version >> 40) & 0xFFFFFF);
    *minor = (uint32_t)((version >> 20) & 0xFFFFF);
    *patch = (uint32_t)(version & 0xFFFFF);
    return 0;
}

int qosign_version_from_string(const char *str, uint64_t *out) {
    if (!str || !out)
        return -1;

    uint32_t parts[3] = {0, 0, 0};
    int part = 0;

    for (const char *p = str; *p; p++) {
        if (*p == '.') {
            part++;
            if (part > 2)
                return -1;  /* too many dots */
        } else if (*p >= '0' && *p <= '9') {
            uint64_t val = (uint64_t)parts[part] * 10 + (uint64_t)(*p - '0');
            if (val > 0xFFFFFFFF)
                return -1;  /* overflow during parsing */
            parts[part] = (uint32_t)val;
        } else {
            return -1;  /* invalid character */
        }
    }

    if (part != 2)
        return -1;  /* need exactly M.m.p */

    if (parts[0] > VERSION_MAJOR_MAX || parts[1] > VERSION_MINOR_MAX || parts[2] > VERSION_PATCH_MAX)
        return -1;

    *out = qosign_version_encode(parts[0], parts[1], parts[2]);
    return 0;
}

int qosign_version_to_string(uint64_t version, char *out_buf, size_t buf_size) {
    if (!out_buf || buf_size == 0)
        return -1;

    uint32_t major, minor, patch;
    if (qosign_version_decode(version, &major, &minor, &patch) != 0)
        return -1;

    int n = snprintf(out_buf, buf_size, "%" PRIu32 ".%" PRIu32 ".%" PRIu32, major, minor, patch);
    if (n < 0 || (size_t)n >= buf_size)
        return -1;

    return 0;
}

int qosign_compute_record_hash(const uint8_t package_id[16],
                             const uint8_t content_hash[32],
                             const uint8_t merkle_root[32],
                             uint64_t version,
                             uint8_t out_hash[32]) {
    if (!package_id || !content_hash || !merkle_root || !out_hash)
        return -1;

    /* Assemble 88-byte preimage: packageId[16] || contentHash[32] || merkleRoot[32] || version_be[8] */
    uint8_t buf[88];
    memcpy(buf, package_id, 16);
    memcpy(buf + 16, content_hash, 32);
    memcpy(buf + 48, merkle_root, 32);

    /* version in big-endian (matches Java ByteBuffer.putLong() default) */
    buf[80] = (uint8_t)(version >> 56);
    buf[81] = (uint8_t)(version >> 48);
    buf[82] = (uint8_t)(version >> 40);
    buf[83] = (uint8_t)(version >> 32);
    buf[84] = (uint8_t)(version >> 24);
    buf[85] = (uint8_t)(version >> 16);
    buf[86] = (uint8_t)(version >> 8);
    buf[87] = (uint8_t)(version);

    keccak256(buf, 88, out_hash);
    return 0;
}
