#!/bin/bash
set -e

echo "[+] Running integration test for ret2libc exploit..."

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR/ret2libc"

# Compile vuln.c with -no-pie
gcc -fno-stack-protector -z noexecstack -no-pie -o vuln vuln.c

# Run exploit and test shell execution
OUTPUT=$( (echo "echo RET2LIBC_OK"; echo "exit") | python3 exploit.py 2>&1 || true )

if echo "$OUTPUT" | grep -q "RET2LIBC_OK"; then
    echo "[SUCCESS] Integration test passed! RET2LIBC_OK received."
else
    echo "[FAIL] Integration test failed. Output was:"
    echo "$OUTPUT"
    exit 1
fi
