#!/bin/sh
# Runs the tests with coverage and prints the library's per-file line coverage.
set -e
swift test --enable-code-coverage --no-parallel "$@"
BIN=$(swift build --show-bin-path)
xcrun llvm-cov report "$BIN/ComposeSecretClaimKitTests.xctest/Contents/MacOS/ComposeSecretClaimKitTests" \
    -instr-profile "$BIN/codecov/default.profdata" -ignore-filename-regex '(Tests|\.build|ComposeSecretClaimDemo)/'
