# Qosign-C ESP-IDF Port

ESP-IDF component for running Qosign-C on ESP32 (Xtensa LX6/LX7).

## Prerequisites

- [ESP-IDF v5.x](https://docs.espressif.com/projects/esp-idf/en/latest/esp32/get-started/)
- ESP32 development board (ESP32, ESP32-S2, or ESP32-S3)

## Project Structure

```
esp/
  CMakeLists.txt              # Top-level ESP-IDF project
  sdkconfig.defaults          # Default config (16KB stack, overflow detection)
  main/
    main.c                    # Minimal app_main() stub
    test_runner.c             # Unified test runner (all P0-P4 suites)
    CMakeLists.txt            # Switches between main.c and test_runner.c
  components/
    qosign/
      CMakeLists.txt          # Component registration (references ../../../*.c)
      Kconfig                 # Menuconfig options
      include/
        qosign.h              # Umbrella public header
  examples/
    verify_record/            # Standalone example app
```

## Quick Start

```bash
source $IDF_PATH/export.sh
cd esp
idf.py set-target esp32
idf.py build
idf.py -p /dev/ttyUSB0 flash monitor
```

## Running Tests on ESP32

```bash
cd esp
idf.py set-target esp32
idf.py menuconfig
# Navigate to: Component config -> Qosign Configuration -> Build Qosign test suite
idf.py build
idf.py -p /dev/ttyUSB0 flash monitor
```

All 108 tests (P0-P4) will run and output results via UART.

## Using Qosign-C in Your Own ESP-IDF Project

Copy or symlink the `components/qosign/` directory into your project's `components/` folder, then use:

```c
#include "qosign.h"

// Parse IdentityScript
qosign_script_node_t *root = NULL;
qosign_json_parse_script(json, json_len, &root);

// Parse signatures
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
