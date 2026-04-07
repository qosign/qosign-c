# Contributing to Qosign-C

Thanks for your interest in contributing to Qosign-C.

## Getting Started

1. Fork the repository
2. Create a feature branch from `main`
3. Make your changes
4. Run all tests: `make test_p0 && ./test_p0 && make test_p1 && ./test_p1 && make test_p2 && ./test_p2 && make test_p3 && ./test_p3 && make test_p4 && ./test_p4`
5. Submit a pull request

## Guidelines

- All code must compile cleanly with `gcc -Wall` (no warnings)
- New features need tests in the appropriate test phase (P0-P4)
- Crypto-critical code must use constant-time operations (no branching on secret data)
- Zero dynamic allocation in the crypto core (stack-allocated fixed-size arrays only)
- No external dependencies — all cryptography is vendored

## ESP32

If your change affects the ESP-IDF build, test on ESP32 hardware (or at minimum verify the IDF build compiles):

```bash
cd esp && idf.py set-target esp32 && idf.py build
```

## Reporting Issues

Please include: platform (Linux/macOS/ESP32), compiler version, and a minimal reproduction case.
