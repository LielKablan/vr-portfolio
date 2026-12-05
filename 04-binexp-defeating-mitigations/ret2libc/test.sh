#!/bin/bash
set -e

echo "[+] Running integration test for ret2libc exploit..."

# Navigate to script directory
cd "$(dirname "$0")"

# 1. Compile vuln.c with -no-pie
gcc -fno-stack-protector -z noexecstack -no-pie -o vuln vuln.c

# 2. Run exploit and pass test command to shell
OUTPUT=$( (echo "echo RET2LIBC_OK"; echo "exit") | python3 exploit.py 2>&1 || true )

# 3. Verify shell response
if echo "$OUTPUT" | grep -q "RET2LIBC_OK"; then
    echo "[SUCCESS] Integration test passed! RET2LIBC_OK received."
else
    echo "[FAIL] Integration test failed. Output was:"
    echo "$OUTPUT"
    exit 1
fi
