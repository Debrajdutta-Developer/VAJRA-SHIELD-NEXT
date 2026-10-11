#!/usr/bin/env node
/**
 * VAJRA-SHIELD-NEXT — Database Test Runner for CI layer checks
 */

const { spawnSync } = require('child_process');
const path = require('path');

console.log('[VAJRA DB TEST] Executing database migration, transaction, schema, and rollback tests...');

const pythonBin = process.env.PYTHON || 'python3';
const testFile = path.resolve(__dirname, '..', 'tests', 'test_database.py');

const result = spawnSync(pythonBin, ['-m', 'unittest', testFile], {
  stdio: 'inherit',
  env: { ...process.env, PYTHONPATH: path.resolve(__dirname, '..') }
});

if (result.status !== 0) {
  console.error('[VAJRA DB TEST FAILED] Database test suite exited with error.');
  process.exit(result.status || 1);
}

console.log('[VAJRA DB TEST SUCCESS] All database checks passed.');
process.exit(0);
