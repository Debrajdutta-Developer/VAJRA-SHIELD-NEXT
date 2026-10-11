#!/usr/bin/env node
/**
 * VAJRA-SHIELD-NEXT — Storage Test Runner for CI layer checks
 */

const { spawnSync } = require('child_process');
const path = require('path');

console.log('[VAJRA STORAGE TEST] Executing storage upload/download, size limits, token expiry, and tenant isolation tests...');

const pythonBin = process.env.PYTHON || 'python3';
const testFile = path.resolve(__dirname, '..', 'tests', 'test_storage.py');

const result = spawnSync(pythonBin, ['-m', 'unittest', testFile], {
  stdio: 'inherit',
  env: { ...process.env, PYTHONPATH: path.resolve(__dirname, '..') }
});

if (result.status !== 0) {
  console.error('[VAJRA STORAGE TEST FAILED] Storage test suite exited with error.');
  process.exit(result.status || 1);
}

console.log('[VAJRA STORAGE TEST SUCCESS] All storage checks passed.');
process.exit(0);
