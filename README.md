# Qosign C

Lightweight C verification library for the [Qosign](https://qosign.dev) protocol. Designed for constrained environments like ESP32.

Qosign-C verifies software update records locally on resource-limited hardware without requiring a blockchain node. Given an IdentityScript (tree of signers with threshold quorums), a set of signatures, and a record, Qosign-C validates the record's authenticity using Ed25519, SECP256K1, or SECP256R1 (P-256).

## Features

- **Three signature algorithms**: Ed25519, SECP256K1 (Keccak-256 pre-hash), SECP256R1/P-256 (SHA-256 pre-hash)
- **IdentityScript evaluation**: Recursive n-of-m threshold quorum verification
- **Record chain validation**: Sequential indexing, genesis verification, hash chain continuity
- **Update agent**: Tracks latest known record, verifies proposed updates (version monotonicity, chain linkage, signatures)
- **Zero external dependencies**: All cryptography is vendored
- **ESP32 ready**: ESP-IDF component with Kconfig, ~150-200KB flash for all algorithms

## Quick Start

### Desktop (Linux/macOS)

```bash
make
make test_p0 && ./test_p0   # 27 tests: crypto primitives
make test_p1 && ./test_p1   # 24 tests: JSON parsing, verification
make test_p2 && ./test_p2   # 25 tests: semver encoding, record hash
make test_p3 && ./test_p3   # 14 tests: chain verification
make test_p4 && ./test_p4   # 15 tests: update agent
```

### ESP32 (ESP-IDF)

```bash
source $IDF_PATH/export.sh
cd esp
idf.py set-target esp32
idf.py build
idf.py -p /dev/ttyUSB0 flash monitor
```

To run tests on ESP32, enable `QOSIGN_BUILD_TESTS` in menuconfig:

```bash
idf.py menuconfig
# Component config -> Qosign Configuration -> Build Qosign test suite
idf.py build && idf.py -p /dev/ttyUSB0 flash monitor
```

## Usage

```c
#include "qosign.h"

// Parse IdentityScript JSON
qosign_script_node_t *root = NULL;
qosign_json_parse_script(json, json_len, &root);

// Parse signatures JSON
qosign_signer_signature_t *sigs = NULL;
size_t sig_count = 0;
qosign_json_parse_signatures(sigs_json, sigs_json_len, &sigs, &sig_count);

// Build signing message and verify
uint8_t msg[QOSIGN_MAX_SIGNING_MSG];
size_t msg_len = 0;
qosign_create_signing_message(pkg_id, version, content_hash, NULL,
                              msg, sizeof(msg), &msg_len);
int valid = qosign_verify_script(root, msg, msg_len, sigs, sig_count);

// Cleanup
qosign_script_node_free(root);
free(sigs);
```

## ESP-IDF Configuration

Available under `Component config -> Qosign Configuration`:

| Option | Default | Description |
|--------|---------|-------------|
| `QOSIGN_ENABLE_ED25519` | y | Enable Ed25519 verification |
| `QOSIGN_ENABLE_SECP256K1` | y | Enable SECP256K1 verification |
| `QOSIGN_ENABLE_SECP256R1` | y | Enable SECP256R1 (P-256) verification |
| `QOSIGN_JSON_MAX_TOKENS` | 512 | Max JSON tokens (N * 16 bytes stack) |
| `QOSIGN_JSON_MAX_DEPTH` | 8 | Max IdentityScript tree depth |
| `QOSIGN_BUILD_TESTS` | n | Build test suite instead of app |

Disable unused algorithms to reduce flash size. Reduce `JSON_MAX_TOKENS` to lower stack usage.

## Memory Budget (ESP32)

- **Stack:** 16KB recommended (JSON parsing ~8KB, crypto ops ~2-3KB)
- **Flash:** ~150-200KB for all three algorithms
- **Heap:** Minimal (only IdentityScript tree node allocation)

## Architecture

Qosign-C vendors established cryptographic implementations with zero external dependencies:

- **Ed25519** from [orlp/ed25519](https://github.com/orlp/ed25519) (zlib license)
- **libmincrypt** from AOSP (BSD license) for P-256 ECDSA
- **libsecp256k1** (Qosign-authored, built on libmincrypt's `p256_int`) for secp256k1 ECDSA
- **Keccak-256** for SECP256K1 message pre-hashing and on-chain record hash computation
- **jsmn** (MIT) for lightweight JSON tokenization

## License

[MIT](LICENSE)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.
