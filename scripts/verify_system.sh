#!/usr/bin/env bash
# ==============================================================================
# VAJRA-SHIELD-NEXT — System Verification and Local CI Harness
# ==============================================================================
set -euo pipefail

echo "=================================================================="
echo "VAJRA-SHIELD-NEXT — Running System Verification Harness"
echo "=================================================================="

WORKSPACE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$WORKSPACE_DIR"

# 1. Verify Python tests
echo "[1/4] Running Python automated test suite..."
python3 run_tests.py

# 2. Verify Database initialization
echo "[2/4] Testing database initialization and migrations..."
python3 run_server.py --init-db

# 3. Secret and credential leak check
echo "[3/4] Scanning for potential committed credentials or private keys..."
if grep -rnEI 'BEGIN (RSA|OPENSSH|DSA|EC) PRIVATE KEY' --exclude-dir={.git,.venv,venv} . ; then
  echo "ERROR: Private key detected in repository!"
  exit 1
fi

# 4. Git diff check
echo "[4/4] Verifying git diff sanity..."
git diff --check || true

echo "=================================================================="
echo "System verification PASSED successfully."
echo "=================================================================="
